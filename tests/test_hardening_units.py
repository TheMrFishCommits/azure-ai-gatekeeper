"""Unit tests for the defensive checks that need no running proxy.

Covers: the PID-reuse check, the agent's refusal to guess at an unidentifiable
client, the bounded pipe exchange, path / Origin classification, log
redaction, configuration validation and configuration-file trust.
"""

from __future__ import annotations

import contextlib
import io
import logging
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
import uuid

from azure_ai_gatekeeper import __main__ as cli
from azure_ai_gatekeeper import config as config_mod
from azure_ai_gatekeeper import pipe_ipc
from azure_ai_gatekeeper.config import (
    AppConfig,
    AuthConfig,
    ConfigError,
    ConfigTrustError,
    ProxyConfig,
    find_config_path,
    load_trusted_config,
    normalize_listen_host,
    parse_config_dict,
    validate_service_config,
)
from azure_ai_gatekeeper.logsafe import (
    REDACTED,
    SecretRedactingFilter,
    install_log_protection,
    redact,
    safe_request_target,
)
from azure_ai_gatekeeper.pipe_ipc import (
    PipeTimeoutError,
    UserNamedPipeServer,
    call_user_agent_pipe,
)
from azure_ai_gatekeeper.proxy_service import (
    MultiUserProxyServer,
    _build_ssl_context,
    has_dot_segment,
    origin_allowed,
)
from azure_ai_gatekeeper.win_acl import admin_control_problem
from azure_ai_gatekeeper.win_security import (
    ERROR_ACCESS_DENIED,
    ProcessIdentity,
    SecurityLookupError,
    TcpClientConnection,
    get_current_process_identity,
    lookup_tcp_client_connection,
    lookup_tcp_client_pid,
    resolve_socket_peer_identity,
    verify_connection_owner,
)

HTTPS_UPSTREAM = "https://gateway.example.com"


def _identity(pid: int = 4242, creation_time: int = 1_000) -> ProcessIdentity:
    return ProcessIdentity(
        pid=pid,
        sid="S-1-5-21-1-2-3-1001",
        username="EXAMPLE\\user",
        session_id=2,
        creation_time=creation_time,
    )


def _low_integrity_sddl(user_sid: str) -> str | None:
    """Relaxed pipe access list for Low-Integrity sandboxes only (as in test_pipe_ipc)."""
    try:
        lookup_tcp_client_pid("127.0.0.1", 1, "127.0.0.1", 2)
    except SecurityLookupError as exc:
        if "code 5" in str(exc):
            return f"D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})(A;;GA;;;AC)S:(ML;;NW;;;LW)"
    return None


class TestPidReuseCheck(unittest.TestCase):
    def test_owner_older_than_connection_is_accepted(self) -> None:
        verify_connection_owner(
            _identity(creation_time=1_000), TcpClientConnection(pid=4242, created_at=2_000)
        )

    def test_owner_created_at_the_same_instant_is_accepted(self) -> None:
        verify_connection_owner(
            _identity(creation_time=2_000), TcpClientConnection(pid=4242, created_at=2_000)
        )

    def test_owner_younger_than_connection_is_refused(self) -> None:
        with self.assertRaises(SecurityLookupError) as ctx:
            verify_connection_owner(
                _identity(creation_time=3_000), TcpClientConnection(pid=4242, created_at=2_000)
            )
        self.assertIn("reused", str(ctx.exception))

    def test_missing_process_creation_time_is_refused(self) -> None:
        with self.assertRaises(SecurityLookupError):
            verify_connection_owner(
                _identity(creation_time=0), TcpClientConnection(pid=4242, created_at=2_000)
            )

    def test_missing_connection_creation_time_is_refused(self) -> None:
        with self.assertRaises(SecurityLookupError):
            verify_connection_owner(
                _identity(creation_time=1_000), TcpClientConnection(pid=4242, created_at=0)
            )

    def test_pid_mismatch_is_refused(self) -> None:
        with self.assertRaises(SecurityLookupError):
            verify_connection_owner(
                _identity(pid=1), TcpClientConnection(pid=2, created_at=2_000)
            )

    def test_resolver_applies_the_check(self) -> None:
        # The resolver must refuse when the process it finds is younger than the connection.
        fake_sock = mock.Mock()
        fake_sock.getpeername.return_value = ("127.0.0.1", 50000)
        fake_sock.getsockname.return_value = ("127.0.0.1", 4000)
        with (
            mock.patch(
                "azure_ai_gatekeeper.win_security.lookup_tcp_client_connection",
                return_value=TcpClientConnection(pid=4242, created_at=2_000),
            ),
            mock.patch(
                "azure_ai_gatekeeper.win_security.get_process_identity",
                return_value=_identity(creation_time=9_000),
            ),
            self.assertRaises(SecurityLookupError),
        ):
            resolve_socket_peer_identity(fake_sock)

    def test_live_connection_reports_a_creation_time_after_process_start(self) -> None:
        me = get_current_process_identity()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        cli_sock = socket.create_connection(srv.getsockname(), timeout=5)
        accepted, _ = srv.accept()
        try:
            try:
                conn = lookup_tcp_client_connection(
                    *cli_sock.getsockname()[:2], *srv.getsockname()[:2]
                )
            except SecurityLookupError as exc:
                if "code 5" in str(exc):
                    self.skipTest("GetExtendedTcpTable requires Medium+ integrity")
                raise
            self.assertEqual(conn.pid, os.getpid())
            self.assertGreaterEqual(conn.created_at, me.creation_time)
            verify_connection_owner(me, conn)
        finally:
            accepted.close()
            cli_sock.close()
            srv.close()

    def test_lookup_error_carries_the_win32_code(self) -> None:
        exc = SecurityLookupError("OpenProcess failed", win32_error=ERROR_ACCESS_DENIED)
        self.assertEqual(exc.win32_error, ERROR_ACCESS_DENIED)
        self.assertIsNone(SecurityLookupError("no code").win32_error)


class _FakeKernel32:
    """Stands in for kernel32 so the session lookup can be scripted."""

    def __init__(self, session_id: int | None) -> None:
        self._session_id = session_id

        self.handles: list[int] = []

    def GetNamedPipeClientSessionId(self, handle: int, out: object) -> bool:  # noqa: N802
        self.handles.append(handle)
        if self._session_id is None:
            return False
        out._obj.value = self._session_id  # type: ignore[attr-defined]
        return True


class TestAgentClientInference(unittest.TestCase):
    """The agent treats an uninspectable client as SYSTEM only when nothing is guessed.

    The client's session is taken from the pipe connection, never from the
    client process (which an unprivileged agent cannot open).
    """

    PIPE_HANDLE = 0x1234

    def setUp(self) -> None:
        self.prefix = f"AIGatekeeperUnit_{uuid.uuid4().hex[:8]}"
        self.denied = SecurityLookupError("OpenProcess failed", win32_error=ERROR_ACCESS_DENIED)

    def _server(self, sddl_override: str | None = None) -> UserNamedPipeServer:
        srv = UserNamedPipeServer(self.prefix, lambda req, c: {"ok": True}, sddl_override=sddl_override)
        self.addCleanup(srv._executor.shutdown, wait=False)
        return srv

    def test_accepted_when_every_condition_holds(self) -> None:
        srv = self._server()
        fake = _FakeKernel32(0)
        with mock.patch.object(pipe_ipc, "_kernel32", fake):
            self.assertTrue(srv._infer_system_client(self.PIPE_HANDLE, self.denied))
        # The session was asked of the pipe handle itself.
        self.assertEqual(fake.handles, [self.PIPE_HANDLE])

    def test_no_process_lookup_is_involved(self) -> None:
        # The fake offers nothing but the pipe-handle query; anything that tried to
        # resolve the session through the client process would fail here.
        srv = self._server()
        with (
            mock.patch.object(pipe_ipc, "_kernel32", _FakeKernel32(0)),
            mock.patch.object(pipe_ipc, "get_process_identity", side_effect=AssertionError),
        ):
            self.assertTrue(srv._infer_system_client(self.PIPE_HANDLE, self.denied))

    def test_refused_outside_session_zero(self) -> None:
        srv = self._server()
        with mock.patch.object(pipe_ipc, "_kernel32", _FakeKernel32(3)):
            self.assertFalse(srv._infer_system_client(self.PIPE_HANDLE, self.denied))

    def test_refused_when_session_is_unknown(self) -> None:
        srv = self._server()
        with mock.patch.object(pipe_ipc, "_kernel32", _FakeKernel32(None)):
            self.assertIsNone(pipe_ipc.get_pipe_client_session_id(self.PIPE_HANDLE))
            self.assertFalse(srv._infer_system_client(self.PIPE_HANDLE, self.denied))

    def test_refused_for_any_other_lookup_failure(self) -> None:
        srv = self._server()
        other = SecurityLookupError("Process 1234 has already exited")
        with mock.patch.object(pipe_ipc, "_kernel32", _FakeKernel32(0)):
            self.assertFalse(srv._infer_system_client(self.PIPE_HANDLE, other))

    def test_refused_when_the_pipe_access_list_is_not_the_builtin_one(self) -> None:
        me = get_current_process_identity()
        srv = self._server(sddl_override=f"D:P(A;;GA;;;SY)(A;;GA;;;{me.sid})(A;;GA;;;AC)")
        with mock.patch.object(pipe_ipc, "_kernel32", _FakeKernel32(0)):
            self.assertFalse(srv._infer_system_client(self.PIPE_HANDLE, self.denied))

    def test_real_pipe_connection_reports_the_clients_session(self) -> None:
        # A real local pipe, client and server in this process: the wrapper must
        # return this session without opening any process. (The service-to-agent
        # case, a session 0 client of another account, needs a second account
        # and is not exercised here.)
        me = get_current_process_identity()
        k32 = pipe_ipc._kernel32
        name = rf"\\.\pipe\{self.prefix}-session"
        server = k32.CreateNamedPipeW(
            name,
            pipe_ipc.PIPE_ACCESS_DUPLEX | pipe_ipc.FILE_FLAG_FIRST_PIPE_INSTANCE,
            pipe_ipc.PIPE_TYPE_BYTE | pipe_ipc.PIPE_WAIT | pipe_ipc.PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            None,
        )
        self.assertNotEqual(server, pipe_ipc.INVALID_HANDLE_VALUE)
        self.addCleanup(k32.CloseHandle, server)
        client = k32.CreateFileW(
            name,
            pipe_ipc.GENERIC_READ | pipe_ipc.GENERIC_WRITE,
            0,
            None,
            pipe_ipc.OPEN_EXISTING,
            pipe_ipc.SECURITY_SQOS_PRESENT | pipe_ipc.SECURITY_ANONYMOUS,
            None,
        )
        self.assertNotEqual(client, pipe_ipc.INVALID_HANDLE_VALUE)
        self.addCleanup(k32.CloseHandle, client)

        self.assertEqual(pipe_ipc.get_pipe_client_session_id(server), me.session_id)

        # With every other condition met, a client in this (non-zero) session is
        # still not taken for the service; in session 0 it would be.
        srv = self._server()
        expected = me.session_id == 0
        self.assertEqual(srv._infer_system_client(server, self.denied), expected)

    def test_invalid_handle_fails_closed(self) -> None:
        self.assertIsNone(pipe_ipc.get_pipe_client_session_id(0))
        srv = self._server()
        self.assertFalse(srv._infer_system_client(0, self.denied))


class TestPipeExchangeTimeout(unittest.TestCase):
    def setUp(self) -> None:
        self.prefix = f"AIGatekeeperUnit_{uuid.uuid4().hex[:8]}"
        self.me = get_current_process_identity()
        self.sddl = _low_integrity_sddl(self.me.sid)

    def test_slow_agent_times_out_and_fast_agent_still_answers(self) -> None:
        release = threading.Event()

        def handler(req, _client):
            if req.get("action") == "slow":
                release.wait(timeout=10)
            return {"ok": True, "action": req.get("action")}

        srv = UserNamedPipeServer(self.prefix, handler, sddl_override=self.sddl)
        srv.start_background()
        try:
            started = time.monotonic()
            with self.assertRaises(PipeTimeoutError):
                call_user_agent_pipe(
                    self.prefix, self.me.sid, {"action": "slow"}, io_timeout_seconds=0.3
                )
            self.assertLess(time.monotonic() - started, 5.0)

            resp = call_user_agent_pipe(
                self.prefix, self.me.sid, {"action": "fast"}, io_timeout_seconds=5.0
            )
            self.assertEqual(resp, {"ok": True, "action": "fast"})
        finally:
            release.set()
            srv.stop()

    def test_timeout_error_is_a_timeout(self) -> None:
        self.assertTrue(issubclass(PipeTimeoutError, TimeoutError))


class TestPathAndOriginClassification(unittest.TestCase):
    def test_ordinary_paths_have_no_dot_segments(self) -> None:
        for path in (
            "/",
            "/v1/chat/completions",
            "/openai/deployments/gpt-4.1/chat/completions",
            "/v1/files/report.v2.json",
            "/v1/models/a..b",
            "/v1/.well-known",
        ):
            with self.subTest(path=path):
                self.assertFalse(has_dot_segment(path))

    def test_dot_segments_are_detected_in_every_spelling(self) -> None:
        for path in (
            "/v1/../models",
            "/v1/./models",
            "/v1/..",
            "/v1/%2e%2e/models",
            "/v1/%2E%2e/models",
            "/v1/.%2e/models",
            "/v1/%252e%252e/models",
            "/v1/%25252e%25252e/models",
            "/v1/..%2fmodels",
            "/v1/..%5cmodels",
            "/v1\\..\\models",
            "/v1/..;x=1/models",
        ):
            with self.subTest(path=path):
                self.assertTrue(has_dot_segment(path))

    def test_web_origins_are_refused(self) -> None:
        for origin in (
            "https://example.com",
            "http://localhost:3000",
            "HTTPS://EXAMPLE.COM",
            "null",
            "",
            "file://",
            "chrome-extension://abcdefghijklmnop",
            "moz-extension://1234",
            "example.com",
        ):
            with self.subTest(origin=origin):
                self.assertFalse(origin_allowed(origin))

    def test_desktop_webview_schemes_are_accepted(self) -> None:
        self.assertTrue(origin_allowed("vscode-webview://1a2b3c"))
        self.assertTrue(origin_allowed("app://local"))


class TestLogRedaction(unittest.TestCase):
    def test_request_target_drops_query(self) -> None:
        self.assertEqual(safe_request_target("/v1/models?key=abc123"), "/v1/models")
        self.assertEqual(safe_request_target("/v1/models"), "/v1/models")
        self.assertEqual(safe_request_target(""), "/")

    def test_redact_masks_keys_and_tokens(self) -> None:
        jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
        samples = {
            '"GET /v1/models?key=test-key-value-123 HTTP/1.1" 200 -': "test-key-value-123",
            "GET /x?api-key=test-key-value-123&model=m": "test-key-value-123",
            "Authorization: Bearer test-key-value-123": "test-key-value-123",
            f"token was {jwt}": jwt,
            "{'x-api-key': 'test-key-value-123'}": "test-key-value-123",
            "Ocp-Apim-Subscription-Key=test-key-value-123": "test-key-value-123",
            "Invalid header value b'Bearer test-key-value-123'": "test-key-value-123",
        }
        for text, secret in samples.items():
            with self.subTest(text=text):
                out = redact(text)
                self.assertNotIn(secret, out)
                self.assertIn(REDACTED, out)

    def test_redact_leaves_ordinary_messages_alone(self) -> None:
        for text in (
            "user=EXAMPLE\\user sid=S-1-5-21-1 method=POST path=/v1/chat/completions status=200",
            "Is another instance of the agent already running for this user?",
            "Auth agent did not answer within 180 s",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_handler_filter_redacts_message_args_and_traceback(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        install_log_protection([handler])
        install_log_protection([handler])  # idempotent
        self.assertEqual(
            sum(isinstance(f, SecretRedactingFilter) for f in handler.filters), 1
        )
        log = logging.getLogger(f"gatekeeper-test-{uuid.uuid4().hex[:6]}")
        log.propagate = False
        log.addHandler(handler)
        log.setLevel(logging.DEBUG)
        try:
            log.debug("request %s", "/v1/models?key=test-key-value-123")
            try:
                raise ValueError("Invalid header value b'Bearer test-key-value-123'")
            except ValueError:
                log.exception("forwarding failed")
        finally:
            log.removeHandler(handler)
        out = stream.getvalue()
        self.assertNotIn("test-key-value-123", out)
        self.assertIn("forwarding failed", out)


class TestServiceConfigValidation(unittest.TestCase):
    def _cfg(self, **proxy_overrides: object) -> AppConfig:
        values: dict[str, object] = {"upstream_base_url": HTTPS_UPSTREAM}
        values.update(proxy_overrides)
        return AppConfig(proxy=ProxyConfig(**values))  # type: ignore[arg-type]

    def test_defaults_with_https_upstream_are_valid(self) -> None:
        validate_service_config(self._cfg())

    def test_defaults_are_bounded(self) -> None:
        p = ProxyConfig()
        self.assertGreater(p.max_request_body_mb, 0)
        self.assertGreater(p.client_timeout_seconds, 0)
        self.assertGreater(p.client_body_timeout_seconds, 0)
        self.assertGreater(p.token_request_timeout_seconds, 0)
        self.assertGreater(p.max_connections_per_user, 0)
        self.assertEqual(p.max_connections, 512)
        self.assertEqual(p.max_requests_per_user, 16)
        # One user's share of the global request slots is a minority of them.
        self.assertLess(p.max_requests_per_user, p.max_concurrent_requests // 2)
        self.assertTrue(p.verify_tls)

    def test_plain_http_upstream_is_refused(self) -> None:
        for url in ("http://gateway.example.com", "http://127.0.0.1:8080", "http://localhost"):
            with self.subTest(url=url), self.assertRaises(ConfigError):
                validate_service_config(self._cfg(upstream_base_url=url))

    def test_http_loopback_upstream_needs_the_code_level_test_switch(self) -> None:
        cfg = self._cfg(upstream_base_url="http://127.0.0.1:8080")
        validate_service_config(cfg, allow_http_loopback_upstream=True)
        # The switch never extends to a non-loopback host.
        with self.assertRaises(ConfigError):
            validate_service_config(
                self._cfg(upstream_base_url="http://gateway.example.com"),
                allow_http_loopback_upstream=True,
            )

    def test_malformed_upstream_urls_are_refused(self) -> None:
        for url in (
            "",
            "gateway.example.com",
            "ftp://gateway.example.com",
            "https://",
            "https://user:secret@gateway.example.com",
            "https://gateway.example.com/?x=1",
            "https://gateway.example.com/#frag",
            "https://gateway.example.com:notaport",
            "https://gateway.example.com/a b",
        ):
            with self.subTest(url=url), self.assertRaises(ConfigError):
                validate_service_config(self._cfg(upstream_base_url=url))

    def test_disabling_tls_verification_is_refused(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            validate_service_config(self._cfg(verify_tls=False))
        self.assertIn("ca_bundle", str(ctx.exception))
        with self.assertRaises(ConfigError):
            MultiUserProxyServer(self._cfg(verify_tls=False))

    def test_tls_context_always_verifies(self) -> None:
        ctx = _build_ssl_context(self._cfg())
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_listen_host_must_be_ipv4_loopback(self) -> None:
        self.assertEqual(normalize_listen_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(normalize_listen_host("localhost"), "127.0.0.1")
        self.assertEqual(normalize_listen_host(" LocalHost "), "127.0.0.1")
        for host in ("0.0.0.0", "", "::", "::1", "192.168.1.10", "example.com"):  # noqa: S104
            with self.subTest(host=host), self.assertRaises(ConfigError):
                validate_service_config(self._cfg(listen_host=host))

    def test_other_loopback_addresses_are_refused(self) -> None:
        # The Host header check admits 127.0.0.1, localhost and [::1] only, so a
        # listener on another 127.x.y.z address could never be used.
        for host in ("127.0.0.2", "127.1.2.3", "127.255.255.254", "127.1", "2130706433"):
            with self.subTest(host=host):
                with self.assertRaises(ConfigError):
                    normalize_listen_host(host)
                with self.assertRaises(ConfigError):
                    MultiUserProxyServer(self._cfg(listen_host=host))

    def test_limits_must_be_positive_and_finite(self) -> None:
        for field_name, value in (
            ("max_request_body_mb", 0),
            ("max_request_body_mb", -1),
            ("client_timeout_seconds", 0.0),
            ("client_body_timeout_seconds", float("inf")),
            ("token_request_timeout_seconds", float("nan")),
            ("token_request_timeout_seconds", -5.0),
            ("read_timeout_seconds", 0.0),
            ("connect_timeout_seconds", -1.0),
            ("max_concurrent_requests", 0),
            ("max_connections_per_user", 0),
            ("max_connections", 0),
            ("max_connections", -1),
            ("max_connections", 70000),
            ("max_requests_per_user", 0),
            ("max_requests_per_user", 70000),
            ("listen_port", 70000),
        ):
            with self.subTest(field=field_name, value=value), self.assertRaises(ConfigError):
                validate_service_config(self._cfg(**{field_name: value}))

    def test_new_limits_are_read_from_the_config_file_table(self) -> None:
        cfg = parse_config_dict(
            {
                "proxy": {
                    "upstream_base_url": HTTPS_UPSTREAM,
                    "max_request_body_mb": 8,
                    "client_timeout_seconds": 15,
                    "client_body_timeout_seconds": 45,
                    "max_connections_per_user": 12,
                    "max_connections": 100,
                    "max_requests_per_user": 4,
                    "token_request_timeout_seconds": 90,
                }
            }
        )
        self.assertEqual(cfg.proxy.max_connections, 100)
        self.assertEqual(cfg.proxy.max_requests_per_user, 4)
        self.assertEqual(cfg.proxy.max_request_body_mb, 8)
        self.assertEqual(cfg.proxy.client_timeout_seconds, 15.0)
        self.assertEqual(cfg.proxy.client_body_timeout_seconds, 45.0)
        self.assertEqual(cfg.proxy.max_connections_per_user, 12)
        self.assertEqual(cfg.proxy.token_request_timeout_seconds, 90.0)
        validate_service_config(cfg)


class TestConfigTrust(unittest.TestCase):
    def setUp(self) -> None:
        self.me = get_current_process_identity()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.cfg_path = self.dir / "config.toml"
        self.cfg_path.write_text(
            f'[proxy]\nupstream_base_url = "{HTTPS_UPSTREAM}"\n', encoding="utf-8"
        )

    def test_windows_system_file_is_admin_controlled(self) -> None:
        services = Path(os.environ["SYSTEMROOT"]) / "System32" / "drivers" / "etc" / "services"
        self.assertIsNone(admin_control_problem(services))

    def _let_everyone_modify(self, path: Path) -> None:
        """Make ``path`` plainly untrusted, whoever owns it.

        A file created by an elevated process is owned by Administrators, so the owner
        alone does not make a temporary file untrusted on every machine.
        """
        icacls = Path(os.environ["SYSTEMROOT"]) / "System32" / "icacls.exe"
        subprocess.run(  # noqa: S603 - fixed system tool, test-owned temporary file
            [str(icacls), str(path), "/grant", "*S-1-1-0:(M)", "/Q"],
            check=True,
            capture_output=True,
        )

    def test_file_in_a_user_controlled_folder_is_not_admin_controlled(self) -> None:
        self._let_everyone_modify(self.cfg_path)
        problem = admin_control_problem(self.cfg_path)
        self.assertIsNotNone(problem)
        # Still refused when the owner is trusted (as it is for an elevated process, or
        # for a reader that trusts itself): the entry for Everyone decides.
        problem = admin_control_problem(self.cfg_path, frozenset({self.me.sid}))
        self.assertIsNotNone(problem)
        self.assertIn("S-1-1-0", str(problem))

    def test_file_only_the_reader_and_administrators_control_is_accepted_for_that_reader(
        self,
    ) -> None:
        # A file this account created in its own temporary folder: trusted by this
        # account (and loadable), though not by a reader that trusts administrators only.
        self.assertIsNone(admin_control_problem(self.cfg_path, frozenset({self.me.sid})))
        cfg = load_trusted_config(self.cfg_path)
        self.assertEqual(cfg.proxy.upstream_base_url, HTTPS_UPSTREAM)

    def test_missing_file_fails_closed(self) -> None:
        self.assertIsNotNone(admin_control_problem(self.dir / "nope" / "config.toml"))
        self.assertIsNotNone(
            admin_control_problem(self.dir / "nope.toml", frozenset({self.me.sid}))
        )

    def test_another_users_sid_does_not_make_the_file_trusted(self) -> None:
        # Trusting some unrelated account must not change the verdict for this file.
        self._let_everyone_modify(self.cfg_path)
        self.assertIsNotNone(
            admin_control_problem(self.cfg_path, frozenset({"S-1-5-21-1-2-3-99999"}))
        )

    def test_trusted_loader_refuses_a_file_that_fails_the_check(self) -> None:
        with (
            mock.patch.object(
                config_mod, "config_trust_problem", return_value="S-1-1-0 is allowed to modify it"
            ),
            self.assertRaises(ConfigTrustError) as ctx,
        ):
            load_trusted_config(self.cfg_path)
        message = str(ctx.exception)
        self.assertIn("Refusing to use configuration file", message)
        self.assertIn("allowed to modify it", message)

    def test_trusted_loader_checks_as_the_current_account(self) -> None:
        seen: list[tuple[Path, str]] = []

        def _record(path: Path, reader_sid: str) -> None:
            seen.append((path, reader_sid))

        with mock.patch.object(config_mod, "config_trust_problem", side_effect=_record):
            cfg = load_trusted_config(self.cfg_path)
        self.assertEqual(cfg.proxy.upstream_base_url, HTTPS_UPSTREAM)
        self.assertEqual(seen, [(self.cfg_path.absolute(), self.me.sid)])

    def test_trusted_loader_also_checks_the_ca_bundle(self) -> None:
        bundle = self.dir / "ca.pem"
        bundle.write_text("placeholder", encoding="utf-8")
        self.cfg_path.write_text(
            f'[proxy]\nupstream_base_url = "{HTTPS_UPSTREAM}"\nca_bundle = \'{bundle}\'\n',
            encoding="utf-8",
        )

        def _only_config_is_fine(path: Path, _sid: str) -> str | None:
            return None if path.name == "config.toml" else "it is owned by S-1-5-21-0-0-0-1"

        with (
            mock.patch.object(config_mod, "config_trust_problem", side_effect=_only_config_is_fine),
            self.assertRaises(ConfigTrustError) as ctx,
        ):
            load_trusted_config(self.cfg_path)
        self.assertIn("ca_bundle", str(ctx.exception))

    def test_service_start_is_refused_with_a_clear_message(self) -> None:
        stderr = io.StringIO()
        with (
            mock.patch.object(
                config_mod, "config_trust_problem", return_value="S-1-1-0 is allowed to modify it"
            ),
            contextlib.redirect_stderr(stderr),
        ):
            rc = cli.main(["--config", str(self.cfg_path), "service"])
        self.assertEqual(rc, 2)
        self.assertIn("configuration refused", stderr.getvalue())
        self.assertIn("allowed to modify it", stderr.getvalue())

    def test_service_start_is_refused_for_an_unsafe_setting(self) -> None:
        self.cfg_path.write_text(
            '[proxy]\nupstream_base_url = "http://gateway.example.com"\n', encoding="utf-8"
        )
        stderr = io.StringIO()
        with (
            mock.patch.object(config_mod, "config_trust_problem", return_value=None),
            contextlib.redirect_stderr(stderr),
        ):
            rc = cli.main(["--config", str(self.cfg_path), "service"])
        self.assertEqual(rc, 2)
        self.assertIn("https://", stderr.getvalue())

    def _refused(self, text: str | bytes, command: str = "service") -> str:
        """Run the CLI on a config file with this content; return its one-line refusal."""
        if isinstance(text, str):
            text = text.encode("utf-8")
        self.cfg_path.write_bytes(text)
        stderr = io.StringIO()
        with (
            mock.patch.object(config_mod, "config_trust_problem", return_value=None),
            contextlib.redirect_stderr(stderr),
        ):
            rc = cli.main(["--config", str(self.cfg_path), command])
        self.assertEqual(rc, 2)
        out = stderr.getvalue()
        self.assertTrue(out.startswith("azure-ai-gatekeeper: configuration refused: "), out)
        self.assertEqual(out.count("\n"), 1, out)
        self.assertNotIn("Traceback", out)
        return out

    def test_toml_syntax_error_is_a_one_line_refusal(self) -> None:
        for command in ("service", "agent", "status", "whoami"):
            with self.subTest(command=command):
                out = self._refused('[proxy]\nupstream_base_url = "unterminated\n', command)
                self.assertIn("not valid TOML", out)
        self.assertIn("not valid TOML", self._refused(b"\xff\xfe[proxy]\n"))

    def test_wrong_typed_values_are_a_one_line_refusal_naming_the_setting(self) -> None:
        cases = {
            "proxy.listen_port": '[proxy]\nlisten_port = "four thousand"\n',
            "proxy.verify_tls": '[proxy]\nverify_tls = "false"\n',
            "proxy.listen_ipv6": "[proxy]\nlisten_ipv6 = 0\n",
            "proxy.read_timeout_seconds": '[proxy]\nread_timeout_seconds = "long"\n',
            "proxy.max_connections": "[proxy]\nmax_connections = 12.5\n",
            "proxy.upstream_base_url": "[proxy]\nupstream_base_url = 5\n",
            "headers.extract_api_key_headers": "[headers]\nextract_api_key_headers = 5\n",
            "auth.scopes": "[auth]\nscopes = [1, 2]\n",
            "[proxy] must be a table": 'proxy = "x"\n',
        }
        for expected, text in cases.items():
            with self.subTest(setting=expected):
                self.assertIn(expected, self._refused(text))

    def test_wrong_typed_values_raise_config_error(self) -> None:
        with self.assertRaises(ConfigError):
            parse_config_dict({"proxy": {"verify_tls": "false"}})
        with self.assertRaises(ConfigError):
            parse_config_dict({"proxy": {"listen_port": True}})
        with self.assertRaises(ConfigError):
            parse_config_dict({"auth": []})
        # Whole numbers are accepted where a number of seconds is expected.
        cfg = parse_config_dict({"proxy": {"client_timeout_seconds": 15}})
        self.assertEqual(cfg.proxy.client_timeout_seconds, 15.0)

    def test_example_config_parses_and_documents_the_limits(self) -> None:
        import tomllib

        example = Path(__file__).resolve().parent.parent / "config.example.toml"
        with example.open("rb") as f:
            raw = tomllib.load(f)
        cfg = parse_config_dict(raw)
        validate_service_config(cfg)
        defaults = ProxyConfig()
        for key in ("max_connections", "max_requests_per_user", "max_connections_per_user"):
            self.assertEqual(raw["proxy"][key], getattr(defaults, key))

    def test_working_directory_config_is_skipped_on_request(self) -> None:
        old_cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("AZURE_AI_GATEKEEPER_CONFIG", None)
                self.assertEqual(find_config_path().resolve(), self.cfg_path.resolve())
                self.assertEqual(
                    find_config_path(search_cwd=False), config_mod.DEFAULT_PROGRAM_DATA_CONFIG
                )
        finally:
            os.chdir(old_cwd)

    def test_service_accounts_never_search_the_working_directory(self) -> None:
        system = ProcessIdentity(
            pid=4, sid="S-1-5-18", username="NT AUTHORITY\\SYSTEM", session_id=0, creation_time=1
        )
        calls: list[bool] = []

        def _find(path: object = None, *, search_cwd: bool = True) -> Path:
            calls.append(search_cwd)
            return self.cfg_path

        with (
            mock.patch(
                "azure_ai_gatekeeper.win_security.get_current_process_identity",
                return_value=system,
            ),
            mock.patch.object(config_mod, "find_config_path", side_effect=_find),
            mock.patch.object(config_mod, "config_trust_problem", return_value=None),
        ):
            load_trusted_config()
        # The first call is the discovery step; it must not look in the working directory.
        self.assertIs(calls[0], False)


class TestAgentTraySetting(unittest.TestCase):
    """``auth.enable_tray`` decides whether the agent shows a tray icon; ``--no-tray`` overrides it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg_path = Path(tmp.name) / "config.toml"

    def _use_tray_passed(self, enable_tray: str, *extra: str) -> object:
        self.cfg_path.write_text(
            f'[proxy]\nupstream_base_url = "{HTTPS_UPSTREAM}"\n'
            f'[auth]\nclient_id = "c"\nscopes = ["api://x/.default"]\nenable_tray = {enable_tray}\n',
            encoding="utf-8",
        )
        with (
            mock.patch.object(config_mod, "config_trust_problem", return_value=None),
            mock.patch("azure_ai_gatekeeper.agent.UserSessionAgent") as agent_cls,
            mock.patch.object(cli, "_configure_logging"),
        ):
            rc = cli.main(["--config", str(self.cfg_path), "agent", *extra])
        self.assertEqual(rc, 0)
        return agent_cls.return_value.run_forever.call_args.kwargs["use_tray"]

    def test_without_no_tray_the_configuration_decides(self) -> None:
        self.assertIsNone(self._use_tray_passed("false"))
        self.assertIsNone(self._use_tray_passed("true"))

    def test_no_tray_turns_the_tray_off(self) -> None:
        self.assertIs(self._use_tray_passed("true", "--no-tray"), False)

    def test_agent_without_tray_in_its_configuration_does_not_start_one(self) -> None:
        from azure_ai_gatekeeper.agent import UserSessionAgent

        cfg = AppConfig(auth=AuthConfig(enable_tray=False))
        agent = UserSessionAgent.__new__(UserSessionAgent)
        agent.cfg = cfg
        agent._stop_event = threading.Event()
        agent._stop_event.set()
        with (
            mock.patch.object(UserSessionAgent, "start_background"),
            mock.patch.object(UserSessionAgent, "stop"),
            mock.patch.object(UserSessionAgent, "_try_run_tray") as tray,
        ):
            agent.run_forever(use_tray=None)
        tray.assert_not_called()


if __name__ == "__main__":
    unittest.main()
