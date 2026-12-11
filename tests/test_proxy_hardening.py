"""Request-level tests for the proxy's defensive gates and resource limits.

A real ``MultiUserProxyServer`` runs on a loopback port in front of a local mock
gateway. The caller-identity resolver and the agent pipe call are replaced by
controllable fakes, so every test can assert both the HTTP answer and that no
token was requested and nothing was forwarded when a request is refused.
"""

from __future__ import annotations

import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import socket
import threading
import time
import unittest
from unittest import mock

from azure_ai_gatekeeper import proxy_service
from azure_ai_gatekeeper.config import (
    AppConfig,
    AuthConfig,
    ConfigError,
    HeaderConfig,
    ProxyConfig,
)
from azure_ai_gatekeeper.pipe_ipc import PipeTimeoutError
from azure_ai_gatekeeper.proxy_service import MultiUserProxyServer
from azure_ai_gatekeeper.win_security import ProcessIdentity, SecurityLookupError

USER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
TEST_API_KEY = "test-gateway-key-0001"
TEST_TOKEN = "test.entra.token-0001"


class _RecordingGateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    received: list[dict] = []

    def log_message(self, format, *args) -> None:
        pass

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.received.append(
            {
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "body": body,
            }
        )
        payload = json.dumps({"ok": True, "received_bytes": len(body)}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _answer
    do_POST = _answer


def _handler_threads() -> int:
    """Worker threads of the threading HTTP servers in this process (proxy and gateway)."""
    return sum("process_request_thread" in t.name for t in threading.enumerate())


def _read_until_closed(sock: socket.socket) -> bytes:
    """Everything the peer sends until it closes (or resets) the connection."""
    chunks: list[bytes] = []
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    except ConnectionError:
        pass
    return b"".join(chunks)


class _ProxyHarness(unittest.TestCase):
    """Starts gateway + proxy; subclasses tune ``proxy_overrides``."""

    proxy_overrides: dict[str, object] = {}
    gateway_handler: type[BaseHTTPRequestHandler] = _RecordingGateway

    def setUp(self) -> None:
        _RecordingGateway.received.clear()
        self.gateway = ThreadingHTTPServer(("127.0.0.1", 0), self.gateway_handler)
        threading.Thread(target=self.gateway.serve_forever, daemon=True).start()
        self.addCleanup(self.gateway.server_close)
        self.addCleanup(self.gateway.shutdown)

        self.identity: ProcessIdentity | None = ProcessIdentity(
            pid=4242, sid=USER_SID, username="EXAMPLE\\user", session_id=2, creation_time=1
        )
        self.pipe_calls: list[dict] = []
        self.pipe_result: object = {"ok": True, "access_token": TEST_TOKEN}

        def _resolver(_sock: socket.socket) -> ProcessIdentity:
            if self.identity is None:
                raise SecurityLookupError("no owner found")
            return self.identity

        def _pipe_call(prefix: str, sid: str, request: dict, **kwargs: object) -> dict:
            self.pipe_calls.append({"sid": sid, "request": request, **kwargs})
            if isinstance(self.pipe_result, BaseException):
                raise self.pipe_result
            return self.pipe_result  # type: ignore[return-value]

        for name, fake in (
            ("resolve_socket_peer_identity", _resolver),
            ("call_user_agent_pipe", _pipe_call),
        ):
            patcher = mock.patch.object(proxy_service, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

        values: dict[str, object] = {
            "listen_port": 0,
            "listen_ipv6": False,
            "upstream_base_url": f"http://127.0.0.1:{self.gateway.server_address[1]}",
        }
        values.update(self.proxy_overrides)
        self.cfg = AppConfig(
            proxy=ProxyConfig(**values),  # type: ignore[arg-type]
            headers=HeaderConfig(),
            auth=AuthConfig(enable_tray=False),
        )
        self.proxy = MultiUserProxyServer(self.cfg, allow_http_loopback_upstream=True)
        self.proxy.start()
        self.addCleanup(self.proxy.stop)
        self.port = self.proxy.bound_port

    # -- helpers ---------------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        host: str | None = None,
    ) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            if host is None:
                host = f"127.0.0.1:{self.port}"
            if host:
                conn.putheader("Host", host)
            all_headers = {"Authorization": f"Bearer {TEST_API_KEY}"}
            all_headers.update(headers or {})
            if body is not None and "Content-Length" not in all_headers:
                all_headers["Content-Length"] = str(len(body))
            for k, v in all_headers.items():
                conn.putheader(k, v)
            conn.endheaders(body)
            resp = conn.getresponse()
            raw = resp.read()
            try:
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except ValueError:
                data = {"raw": raw.decode("utf-8", "replace")}
            return resp.status, data
        finally:
            conn.close()

    def _raw_exchange(self, payload: bytes, *, read_timeout: float = 10.0) -> bytes:
        """Send raw bytes and return everything the proxy answers until it closes."""
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=read_timeout)
        try:
            sock.sendall(payload)
            chunks: list[bytes] = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)
        finally:
            sock.close()

    def _host(self) -> bytes:
        return f"Host: 127.0.0.1:{self.port}\r\n".encode("ascii")

    def assertNothingForwarded(self) -> None:
        self.assertEqual(self.pipe_calls, [], "a token was requested for a refused request")
        self.assertEqual(_RecordingGateway.received, [], "a refused request reached the gateway")

    def assertCountersReturnToZero(self) -> None:
        """Total connections, per-user connections and per-user requests are all released."""
        limits = self.proxy._limits
        deadline = time.monotonic() + 5.0
        # (A slot is returned just after the connection is torn down, hence the short wait.)
        while time.monotonic() < deadline:
            if (
                limits.open_connections == 0
                and not limits._connections_by_user
                and not limits._requests_by_user
            ):
                break
            time.sleep(0.02)
        self.assertEqual(limits.open_connections, 0)
        self.assertEqual(limits._connections_by_user, {})
        self.assertEqual(limits._requests_by_user, {})


class TestRequestGates(_ProxyHarness):
    def test_well_formed_request_is_forwarded_with_the_callers_token(self) -> None:
        status, data = self._request("POST", "/v1/chat/completions", body=b'{"a":1}')
        self.assertEqual(status, 200)
        self.assertEqual(data["received_bytes"], 7)
        self.assertEqual(len(self.pipe_calls), 1)
        # The token is requested for the SID the connection resolved to, and no other.
        self.assertEqual(self.pipe_calls[0]["sid"], USER_SID)
        self.assertEqual(_RecordingGateway.received[0]["authorization"], f"Bearer {TEST_TOKEN}")

    def test_localhost_and_ipv6_literal_host_names_are_accepted(self) -> None:
        for host in (f"localhost:{self.port}", f"LOCALHOST:{self.port}", f"[::1]:{self.port}"):
            with self.subTest(host=host):
                status, _ = self._request("POST", "/v1/x", body=b"{}", host=host)
                self.assertEqual(status, 200)

    def test_unexpected_host_header_is_refused(self) -> None:
        for host in (
            "gateway.example.com",
            f"gateway.example.com:{self.port}",
            "127.0.0.1",
            f"127.0.0.1:{self.port + 1}",
            f"127.0.0.1.example.com:{self.port}",
        ):
            with self.subTest(host=host):
                status, data = self._request("POST", "/v1/x", body=b"{}", host=host)
                self.assertEqual(status, 403)
                self.assertEqual(data["error"]["code"], "host_not_allowed")
        self.assertNothingForwarded()

    def test_missing_host_header_is_refused(self) -> None:
        status, data = self._request("GET", "/_proxy/health", host="")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"]["code"], "host_not_allowed")

    def test_host_gate_also_covers_local_endpoints(self) -> None:
        for path in ("/_proxy/health", "/_proxy/whoami"):
            with self.subTest(path=path):
                status, data = self._request("GET", path, host="gateway.example.com")
                self.assertEqual(status, 403)
                self.assertEqual(data["error"]["code"], "host_not_allowed")
        self.assertNothingForwarded()

    def test_web_origins_are_refused(self) -> None:
        for origin in ("https://example.com", "http://localhost:3000", "null"):
            with self.subTest(origin=origin):
                status, data = self._request(
                    "POST", "/v1/x", body=b"{}", headers={"Origin": origin}
                )
                self.assertEqual(status, 403)
                self.assertEqual(data["error"]["code"], "origin_not_allowed")
        self.assertNothingForwarded()

    def test_cors_preflight_from_a_web_origin_is_refused(self) -> None:
        status, data = self._request(
            "OPTIONS",
            "/v1/x",
            headers={
                "Origin": "https://example.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"]["code"], "origin_not_allowed")
        self.assertNothingForwarded()

    def test_browser_request_without_origin_is_refused_by_fetch_metadata(self) -> None:
        for site in ("cross-site", "same-site"):
            with self.subTest(site=site):
                status, data = self._request(
                    "GET", "/v1/models", headers={"Sec-Fetch-Site": site}
                )
                self.assertEqual(status, 403)
                self.assertEqual(data["error"]["code"], "origin_not_allowed")
        self.assertNothingForwarded()

    def test_non_web_origin_is_accepted(self) -> None:
        status, _ = self._request(
            "POST", "/v1/x", body=b"{}", headers={"Origin": "vscode-webview://panel-1"}
        )
        self.assertEqual(status, 200)

    def test_paths_with_dot_segments_are_refused(self) -> None:
        for path in (
            "/v1/../models",
            "/v1/./models",
            "/v1/%2e%2e/models",
            "/v1/%252e%252e/models",
            "/v1/..%5Cmodels",
            "/v1/..%2Fmodels",
        ):
            with self.subTest(path=path):
                status, data = self._request("POST", path, body=b"{}")
                self.assertEqual(status, 400)
                self.assertEqual(data["error"]["code"], "invalid_path")
        self.assertNothingForwarded()

    def test_non_origin_form_request_target_is_refused(self) -> None:
        status, data = self._request("GET", "http://gateway.example.com/v1/models")
        self.assertEqual(status, 400)
        self.assertEqual(data["error"]["code"], "invalid_request_target")
        self.assertNothingForwarded()

    def test_unverified_caller_is_refused(self) -> None:
        self.identity = None
        status, data = self._request("POST", "/v1/x", body=b"{}")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"]["code"], "peer_identity_unverified")
        self.assertNothingForwarded()

    def test_service_account_caller_is_refused(self) -> None:
        self.identity = ProcessIdentity(
            pid=4, sid="S-1-5-18", username="NT AUTHORITY\\SYSTEM", session_id=0, creation_time=1
        )
        status, data = self._request("POST", "/v1/x", body=b"{}")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"]["code"], "service_caller_rejected")
        self.assertNothingForwarded()

    def test_token_is_requested_only_for_the_connections_own_user(self) -> None:
        other_sid = "S-1-5-21-1111111111-2222222222-3333333333-1002"
        self.identity = ProcessIdentity(
            pid=5151, sid=other_sid, username="EXAMPLE\\other", session_id=3, creation_time=1
        )
        status, _ = self._request("POST", "/v1/x", body=b"{}")
        self.assertEqual(status, 200)
        self.assertEqual([c["sid"] for c in self.pipe_calls], [other_sid])


class TestAgentExchange(_ProxyHarness):
    proxy_overrides = {"token_request_timeout_seconds": 7.0}

    def test_configured_token_timeout_is_passed_to_the_agent_call(self) -> None:
        status, _ = self._request("POST", "/v1/x", body=b"{}")
        self.assertEqual(status, 200)
        self.assertEqual(self.pipe_calls[0]["io_timeout_seconds"], 7.0)

    def test_agent_timeout_becomes_a_504_and_nothing_is_forwarded(self) -> None:
        self.pipe_result = PipeTimeoutError("timed out")
        status, data = self._request("POST", "/v1/x", body=b"{}")
        self.assertEqual(status, 504)
        self.assertEqual(data["error"]["code"], "agent_timeout")
        self.assertEqual(_RecordingGateway.received, [])

    def test_broken_agent_reply_becomes_a_502(self) -> None:
        for failure in (ValueError("Invalid IPC frame length: 0"), EOFError("closed")):
            with self.subTest(failure=type(failure).__name__):
                self.pipe_result = failure
                status, data = self._request("POST", "/v1/x", body=b"{}")
                self.assertEqual(status, 502)
                self.assertEqual(data["error"]["code"], "agent_ipc_error")
        self.assertEqual(_RecordingGateway.received, [])

    def test_token_that_is_not_token_shaped_is_never_forwarded(self) -> None:
        for token in ("two words", "line\r\nbreak", 12345, ["list"]):
            with self.subTest(token=token):
                self.pipe_result = {"ok": True, "access_token": token}
                status, data = self._request("POST", "/v1/x", body=b"{}")
                self.assertEqual(status, 502)
                self.assertEqual(data["error"]["code"], "agent_bad_token")
        self.assertEqual(_RecordingGateway.received, [])


class TestBodyLimits(_ProxyHarness):
    proxy_overrides = {"max_request_body_mb": 1}

    def test_body_within_the_cap_is_forwarded_intact(self) -> None:
        body = b"x" * (512 * 1024)
        status, data = self._request("POST", "/v1/x", body=body)
        self.assertEqual(status, 200)
        self.assertEqual(data["received_bytes"], len(body))
        self.assertEqual(_RecordingGateway.received[0]["body"], body)

    def test_declared_length_over_the_cap_is_refused_before_reading(self) -> None:
        answer = self._raw_exchange(
            b"POST /v1/x HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Content-Length: 2097152\r\n\r\n"
        )
        self.assertTrue(answer.startswith(b"HTTP/1.1 413 "))
        self.assertIn(b"request_too_large", answer)
        self.assertNothingForwarded()

    def test_chunked_body_over_the_cap_is_refused(self) -> None:
        chunk = b"80000\r\n" + b"x" * 0x80000 + b"\r\n"
        answer = self._raw_exchange(
            b"POST /v1/x HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Transfer-Encoding: chunked\r\n\r\n" + chunk * 3 + b"0\r\n\r\n"
        )
        self.assertTrue(answer.startswith(b"HTTP/1.1 413 "))
        self.assertNothingForwarded()

    def test_chunked_body_within_the_cap_is_forwarded(self) -> None:
        answer = self._raw_exchange(
            b"POST /v1/x HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Connection: close\r\n"
            + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        )
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 "))
        self.assertEqual(_RecordingGateway.received[0]["body"], b"hello world")

    def test_malformed_framing_is_refused(self) -> None:
        cases = {
            "negative length": b"Content-Length: -1\r\n\r\n",
            "non-numeric length": b"Content-Length: 1e3\r\n\r\n",
            "conflicting lengths": b"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
            "length and chunked": b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "unknown transfer coding": b"Transfer-Encoding: gzip\r\n\r\n",
            "bad chunk size": b"Transfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n",
            "missing chunk terminator": b"Transfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
        }
        for name, tail in cases.items():
            with self.subTest(case=name):
                answer = self._raw_exchange(
                    b"POST /v1/x HTTP/1.1\r\n" + self._host()
                    + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n" + tail
                )
                self.assertTrue(answer.startswith(b"HTTP/1.1 400 "), answer[:80])
                self.assertIn(b"bad_request_body", answer)
        self.assertNothingForwarded()


class TestClientTimeouts(_ProxyHarness):
    proxy_overrides = {"client_timeout_seconds": 0.5, "client_body_timeout_seconds": 0.5}

    def test_silent_connection_is_closed(self) -> None:
        started = time.monotonic()
        answer = self._raw_exchange(b"")
        self.assertEqual(answer, b"")
        self.assertLess(time.monotonic() - started, 5.0)

    def test_unfinished_request_head_is_dropped(self) -> None:
        started = time.monotonic()
        answer = self._raw_exchange(b"POST /v1/x HTTP/1.1\r\n" + self._host())
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertNotIn(b" 200 ", answer)
        self.assertNothingForwarded()

    def test_head_deadline_covers_a_client_that_sends_a_little_at_a_time(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(b"POST /v1/x HTTP/1.1\r\n")
            started = time.monotonic()
            closed = False
            # Keep the connection active with header lines sent more often than the
            # per-read limit; the overall limit must still end it.
            for i in range(40):
                try:
                    sock.sendall(f"X-Filler-{i}: 1\r\n".encode("ascii"))
                except OSError:
                    closed = True
                    break
                time.sleep(0.2)
            self.assertTrue(closed, "connection stayed open past the request-head limit")
            self.assertLess(time.monotonic() - started, 6.0)
        finally:
            sock.close()
        self.assertNothingForwarded()

    def test_incomplete_body_times_out_with_408(self) -> None:
        started = time.monotonic()
        answer = self._raw_exchange(
            b"POST /v1/x HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Content-Length: 100\r\n\r\npartial"
        )
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertTrue(answer.startswith(b"HTTP/1.1 408 "), answer[:80])
        self.assertIn(b"request_timeout", answer)
        self.assertNothingForwarded()


class TestPerUserConnectionLimit(_ProxyHarness):
    proxy_overrides = {"max_connections_per_user": 2}

    def _open(self) -> http.client.HTTPConnection:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        return conn

    def _health(self, conn: http.client.HTTPConnection) -> tuple[int, dict]:
        conn.request("GET", "/_proxy/health")
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_connections_over_the_limit_are_refused_and_slots_are_returned(self) -> None:
        first, second, third = self._open(), self._open(), self._open()
        self.assertEqual(self._health(first)[0], 200)
        self.assertEqual(self._health(second)[0], 200)
        status, data = self._health(third)
        self.assertEqual(status, 429)
        self.assertEqual(data["error"]["code"], "too_many_connections")

        first.close()
        deadline = time.monotonic() + 5.0
        status = 0
        while time.monotonic() < deadline:
            status = self._health(self._open())[0]
            if status == 200:
                break
            time.sleep(0.1)
        self.assertEqual(status, 200)

    def test_one_users_connections_do_not_count_against_another(self) -> None:
        first, second = self._open(), self._open()
        self.assertEqual(self._health(first)[0], 200)
        self.assertEqual(self._health(second)[0], 200)
        self.identity = ProcessIdentity(
            pid=5151,
            sid="S-1-5-21-1111111111-2222222222-3333333333-1002",
            username="EXAMPLE\\other",
            session_id=3,
            creation_time=1,
        )
        self.assertEqual(self._health(self._open())[0], 200)

    def _silent(self) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(sock.close)
        return sock

    def _wait_for(self, condition, what: str, seconds: float = 5.0) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.02)
        self.fail(f"timed out waiting for {what}")

    def test_silent_connections_over_the_limit_are_refused_without_waiting(self) -> None:
        # The idle timeout is the 60 s default here: only an immediate refusal can
        # make this test finish in time.
        self.assertGreaterEqual(self.cfg.proxy.client_timeout_seconds, 60.0)
        limits = self.proxy._limits
        for _ in range(2):
            self._silent()
        self._wait_for(
            lambda: limits._connections_by_user.get(USER_SID) == 2, "both held connections"
        )
        threads_before = _handler_threads()

        started = time.monotonic()
        extra = [self._silent() for _ in range(20)]
        # The clients never send a byte and never close; the service must do both.
        for sock in extra:
            answer = _read_until_closed(sock)
            self.assertTrue(answer.startswith(b"HTTP/1.1 429 "), answer[:60])
            self.assertIn(b"too_many_connections", answer)
            self.assertEqual(answer.count(b"HTTP/1.1 "), 1)
        self.assertLess(time.monotonic() - started, 10.0)

        self._wait_for(
            lambda: _handler_threads() <= threads_before, "refused connections' workers to end"
        )
        self._wait_for(lambda: limits.open_connections == 2, "refused connections to be released")
        self.assertEqual(limits._connections_by_user.get(USER_SID), 2)
        self.assertNothingForwarded()

    def test_a_request_on_a_connection_over_the_limit_is_not_processed(self) -> None:
        for _ in range(2):
            self._silent()
        self._wait_for(
            lambda: self.proxy._limits._connections_by_user.get(USER_SID) == 2,
            "both held connections",
        )
        answer = self._raw_exchange(
            b"POST /v1/x HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Content-Length: 2\r\n\r\n{}"
        )
        self.assertTrue(answer.startswith(b"HTTP/1.1 429 "), answer[:60])
        self.assertNothingForwarded()


class TestGlobalConnectionLimit(_ProxyHarness):
    proxy_overrides = {"max_connections": 3}

    _wait_for = TestPerUserConnectionLimit._wait_for
    _silent = TestPerUserConnectionLimit._silent

    def test_connections_over_the_total_limit_are_closed_as_they_are_accepted(self) -> None:
        limits = self.proxy._limits
        holders = [self._silent() for _ in range(3)]
        self._wait_for(lambda: limits.open_connections == 3, "the held connections")
        self._wait_for(lambda: _handler_threads() >= 3, "the held connections' workers")
        threads_before = _handler_threads()

        started = time.monotonic()
        with self.assertLogs("azure_ai_gatekeeper.proxy_service", level="WARNING") as logs:
            for _ in range(20):
                sock = self._silent()
                # Closed by the service with nothing sent, and no worker started for it.
                self.assertEqual(_read_until_closed(sock), b"")
                self.assertLessEqual(_handler_threads(), threads_before)
                self.assertEqual(limits.open_connections, 3)
        self.assertLess(time.monotonic() - started, 10.0)
        # The condition is reported once, not once per refused connection.
        self.assertEqual(sum("max_connections" in line for line in logs.output), 1)

        # A released connection makes room again.
        holders[0].close()
        self._wait_for(lambda: limits.open_connections == 2, "the released connection")
        status, _ = self._request("GET", "/_proxy/health")
        self.assertEqual(status, 200)

    def test_limit_is_shared_by_every_listener_of_the_service(self) -> None:
        self.assertGreaterEqual(len(self.proxy._servers), 1)
        for srv in self.proxy._servers:
            self.assertIs(srv.limits, self.proxy._limits)


class TestUnreadBodyClosesConnection(_ProxyHarness):
    """A local endpoint that ignores a declared body must not leave it in the stream."""

    proxy_overrides = {"max_concurrent_requests": 1}

    def _smuggled(self) -> bytes:
        return (
            b"POST /v1/smuggled HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Content-Length: 2\r\n\r\n{}"
        )

    def _assert_single_answer(self, answer: bytes, status: bytes) -> None:
        self.assertTrue(answer.startswith(b"HTTP/1.1 " + status + b" "), answer[:60])
        self.assertEqual(answer.count(b"HTTP/1.1 "), 1, "the unread body was parsed as a request")
        self.assertIn(b"Connection: close", answer)
        self.assertNothingForwarded()

    def test_health_and_whoami_with_a_content_length_body(self) -> None:
        inner = self._smuggled()
        for path in (b"/_proxy/health", b"/_proxy/whoami"):
            with self.subTest(path=path):
                self.pipe_calls.clear()
                started = time.monotonic()
                answer = self._raw_exchange(
                    b"GET " + path + b" HTTP/1.1\r\n" + self._host()
                    + b"Content-Length: " + str(len(inner)).encode() + b"\r\n\r\n" + inner
                )
                self.assertLess(time.monotonic() - started, 5.0)
                self.assertTrue(answer.startswith(b"HTTP/1.1 200 "), answer[:60])
                self.assertEqual(answer.count(b"HTTP/1.1 "), 1)
                self.assertIn(b"Connection: close", answer)
                self.assertEqual(_RecordingGateway.received, [])
                self.assertFalse(any(c["request"].get("action") == "get_token" for c in self.pipe_calls))

    def test_health_with_a_chunked_body(self) -> None:
        inner = self._smuggled()
        answer = self._raw_exchange(
            b"GET /_proxy/health HTTP/1.1\r\n" + self._host()
            + b"Transfer-Encoding: chunked\r\n\r\n"
            + f"{len(inner):x}\r\n".encode() + inner + b"\r\n0\r\n\r\n"
        )
        self._assert_single_answer(answer, b"200")

    def test_overload_answer_with_a_body(self) -> None:
        inner = self._smuggled()
        self.assertTrue(self.proxy._sem.acquire(timeout=1))
        self.addCleanup(self.proxy._sem.release)
        with mock.patch.object(proxy_service, "_CONCURRENCY_WAIT_SECONDS", 0.2):
            answer = self._raw_exchange(
                b"POST /v1/x HTTP/1.1\r\n" + self._host()
                + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
                + b"Content-Length: " + str(len(inner)).encode() + b"\r\n\r\n" + inner
            )
        self.assertIn(b"proxy_overloaded", answer)
        self._assert_single_answer(answer, b"503")

    def test_requests_without_a_body_keep_the_connection(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        for headers in ({}, {"Content-Length": "0"}):
            for _ in range(2):
                conn.request("GET", "/_proxy/health", headers=headers)
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 200)
                self.assertIsNone(resp.getheader("Connection"))
        # All four were served on the one connection.
        self.assertEqual(self.proxy._limits.open_connections, 1)


class TestPerUserRequestLimit(_ProxyHarness):
    proxy_overrides = {"max_requests_per_user": 2, "max_concurrent_requests": 8}

    def setUp(self) -> None:
        super().setUp()
        self.gate = threading.Event()
        self.addCleanup(self.gate.set)
        self.waiting = threading.Semaphore(0)

        def _slow_pipe_call(prefix: str, sid: str, request: dict, **kwargs: object) -> dict:
            self.pipe_calls.append({"sid": sid, "request": request, **kwargs})
            if sid == USER_SID:
                self.waiting.release()
                self.gate.wait(timeout=20)
            return {"ok": True, "access_token": TEST_TOKEN}

        patcher = mock.patch.object(proxy_service, "call_user_agent_pipe", _slow_pipe_call)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_one_user_cannot_exceed_the_in_flight_limit(self) -> None:
        results: list[int] = []

        def _held() -> None:
            results.append(self._request("POST", "/v1/x", body=b"{}")[0])

        workers = [threading.Thread(target=_held, daemon=True) for _ in range(2)]
        for w in workers:
            w.start()
        # Both requests are now waiting for a token, each holding a global slot.
        for _ in workers:
            self.assertTrue(self.waiting.acquire(timeout=10))

        started = time.monotonic()
        status, data = self._request("POST", "/v1/x", body=b"{}")
        self.assertEqual(status, 429)
        self.assertEqual(data["error"]["code"], "too_many_requests")
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertEqual(len(self.pipe_calls), 2, "the refused request asked for a token")

        # The local endpoints are not requests in this sense and still answer.
        self.assertEqual(self._request("GET", "/_proxy/health")[0], 200)

        # Another user is unaffected.
        mine = self.identity
        self.identity = ProcessIdentity(
            pid=5151,
            sid="S-1-5-21-1111111111-2222222222-3333333333-1002",
            username="EXAMPLE\\other",
            session_id=3,
            creation_time=1,
        )
        self.assertEqual(self._request("POST", "/v1/x", body=b"{}")[0], 200)
        self.identity = mine

        self.gate.set()
        for w in workers:
            w.join(timeout=10)
        self.assertEqual(results, [200, 200])
        # The slots were returned.
        self.assertEqual(self._request("POST", "/v1/x", body=b"{}")[0], 200)
        # (A slot is returned just after its response is written, hence the short wait.)
        deadline = time.monotonic() + 5.0
        while self.proxy._limits._requests_by_user and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.proxy._limits._requests_by_user, {})


class _FailingGateway(BaseHTTPRequestHandler):
    """Sends a response head and part of a body, then drops the connection."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args) -> None:
        pass

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        if self.path.startswith("/short-length"):
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"data: partial\n\n")
        else:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"f\r\ndata: partial\n\n\r\n")
        self.wfile.flush()
        time.sleep(0.2)
        self.close_connection = True
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)


class TestUpstreamFailureAfterHead(_ProxyHarness):
    gateway_handler = _FailingGateway

    def _exchange(self, path: bytes) -> tuple[bytes, float]:
        started = time.monotonic()
        answer = self._raw_exchange(
            b"POST " + path + b" HTTP/1.1\r\n" + self._host()
            + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
            + b"Content-Length: 2\r\n\r\n{}"
        )
        return answer, time.monotonic() - started

    def _raw_exchange(self, payload: bytes, *, read_timeout: float = 10.0) -> bytes:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=read_timeout)
        try:
            sock.sendall(payload)
            return _read_until_closed(sock)
        finally:
            sock.close()

    def test_no_second_response_head_and_the_connection_is_dropped(self) -> None:
        for path in (b"/short-chunked", b"/short-length"):
            with self.subTest(path=path), self.assertLogs(
                "azure_ai_gatekeeper.proxy_service", level="WARNING"
            ) as logs:
                answer, elapsed = self._exchange(path)
                # The keep-alive connection was ended by the proxy, promptly.
                self.assertLess(elapsed, 5.0)
                self.assertLessEqual(answer.count(b"HTTP/1.1 "), 1, answer[:200])
                self.assertNotIn(b"upstream_error", answer)
                self.assertNotIn(b" 502 ", answer)
                # Whatever arrived is not a complete response.
                self.assertFalse(answer.endswith(b"0\r\n\r\n"))
                self.assertLess(len(answer.partition(b"\r\n\r\n")[2]), 1000)
                self.assertTrue(
                    any("after its headers were sent" in line for line in logs.output), logs.output
                )

    def test_counters_return_to_zero_after_an_aborted_response(self) -> None:
        for path in (b"/short-chunked", b"/short-length"):
            with self.subTest(path=path):
                with self.assertLogs("azure_ai_gatekeeper.proxy_service", level="WARNING") as logs:
                    self._exchange(path)
                self.assertTrue(
                    any("after its headers were sent" in line for line in logs.output), logs.output
                )
                self.assertCountersReturnToZero()

    def test_http_client_sees_a_failed_response(self) -> None:
        for path in ("/short-chunked", "/short-length"):
            with self.subTest(path=path):
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
                try:
                    conn.request(
                        "POST", path, body=b"{}", headers={"Authorization": f"Bearer {TEST_API_KEY}"}
                    )
                    with self.assertRaises((http.client.HTTPException, ConnectionError)):
                        resp = conn.getresponse()
                        resp.read()
                finally:
                    conn.close()


class TestClientDisconnectMidBody(_ProxyHarness):
    def test_counters_return_to_zero_when_the_client_leaves_mid_body(self) -> None:
        # The body timeout is the default here (far longer than this test waits), so
        # only the disconnect itself can release the slots in time.
        self.assertGreaterEqual(self.cfg.proxy.client_body_timeout_seconds, 30.0)
        limits = self.proxy._limits
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(
                b"POST /v1/x HTTP/1.1\r\n" + self._host()
                + b"Authorization: Bearer " + TEST_API_KEY.encode() + b"\r\n"
                + b"Content-Length: 100\r\n\r\npartial"
            )
            # The request is in progress and counted before the client goes away.
            deadline = time.monotonic() + 5.0
            while limits._requests_by_user.get(USER_SID) != 1 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(limits._requests_by_user.get(USER_SID), 1)
            self.assertEqual(limits._connections_by_user.get(USER_SID), 1)
            self.assertEqual(limits.open_connections, 1)
        finally:
            sock.close()
        self.assertCountersReturnToZero()
        self.assertNothingForwarded()


class _ChunkedWithLengthGateway(BaseHTTPRequestHandler):
    """Declares both chunked encoding and a (wrong) length, then sends a complete chunked body."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args) -> None:
        pass

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", "1000")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.write(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        self.wfile.flush()


class TestUpstreamChunkedWithLength(_ProxyHarness):
    gateway_handler = _ChunkedWithLengthGateway

    def test_response_is_forwarded_as_chunked_without_the_stale_length(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        # Twice on one connection: the response is complete, so the connection is kept.
        for _ in range(2):
            conn.request(
                "POST", "/v1/x", body=b"{}", headers={"Authorization": f"Bearer {TEST_API_KEY}"}
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIsNone(resp.getheader("Content-Length"))
            self.assertEqual(resp.getheader("Transfer-Encoding"), "chunked")
            self.assertEqual(resp.read(), b"hello world")
        self.assertEqual(self.proxy._limits.open_connections, 1)


class TestListener(_ProxyHarness):
    def test_port_cannot_be_bound_by_a_second_socket(self) -> None:
        for reuse in (False, True):
            with self.subTest(so_reuseaddr=reuse):
                other = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    if reuse:
                        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    with self.assertRaises(OSError):
                        other.bind(("127.0.0.1", self.port))
                finally:
                    other.close()

    def test_listener_does_not_enable_address_reuse(self) -> None:
        self.assertFalse(proxy_service._ProxyHTTPServer.allow_reuse_address)
        self.assertFalse(proxy_service._ProxyHTTPServer.allow_reuse_port)
        for srv in self.proxy._servers:
            self.assertEqual(
                srv.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE), 1
            )
            self.assertEqual(srv.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 0)
            self.assertEqual(srv.server_address[0], "127.0.0.1")

    def test_non_loopback_listen_host_is_refused(self) -> None:
        cfg = AppConfig(
            proxy=ProxyConfig(
                listen_host="0.0.0.0",  # noqa: S104
                listen_port=0,
                upstream_base_url="https://gateway.example.com",
            )
        )
        with self.assertRaises(ConfigError):
            MultiUserProxyServer(cfg)


class TestIpv6ListenerConflict(unittest.TestCase):
    def test_start_is_refused_when_the_ipv6_loopback_port_is_taken(self) -> None:
        if not socket.has_ipv6:
            self.skipTest("IPv6 not supported")
        holder = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            try:
                holder.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                holder.bind(("::1", 0))
            except OSError:
                self.skipTest("IPv6 loopback ::1 unavailable on host")
            holder.listen(1)
            port = holder.getsockname()[1]
            cfg = AppConfig(
                proxy=ProxyConfig(
                    listen_port=port,
                    listen_ipv6=True,
                    upstream_base_url="https://gateway.example.com",
                )
            )
            proxy = MultiUserProxyServer(cfg)
            try:
                with self.assertRaises(OSError) as ctx:
                    proxy.start()
            except AssertionError:
                proxy.stop()
                raise
            if "already in use" not in str(ctx.exception):
                # The IPv4 port happened to be taken too; that is refused as well.
                self.assertIsInstance(ctx.exception, OSError)
            self.assertEqual(proxy._servers, [])
        finally:
            holder.close()


class TestLogsCarryNoSecrets(_ProxyHarness):
    def test_debug_logs_never_contain_keys_or_tokens(self) -> None:
        query_key = "test-query-key-0002"
        with self.assertLogs("azure_ai_gatekeeper", level="DEBUG") as captured:
            status, _ = self._request(
                "POST",
                f"/v1/models?key={query_key}&alt=json",
                headers={"Authorization": ""},
                body=b"{}",
            )
            self.assertEqual(status, 200)
            status, _ = self._request("POST", "/v1/chat/completions", body=b"{}")
            self.assertEqual(status, 200)
            # A request line the HTTP layer itself rejects is logged by the standard
            # library; it must be redacted too.
            answer = self._raw_exchange(
                f"GET /v1/models?key={query_key} HTTP/9.9\r\n\r\n".encode("ascii")
            )
            # (Older Python versions answer this without a status line, so only the
            # error code is checked.)
            self.assertIn(b"505", answer)
            logging.getLogger("azure_ai_gatekeeper.proxy_service").debug("end of test")

        text = "\n".join(captured.output)
        self.assertIn("/v1/models", text)
        for secret in (query_key, TEST_API_KEY, TEST_TOKEN):
            self.assertNotIn(secret, text)
        # The key in the query string was used for the gateway, not forwarded in the URL.
        self.assertEqual(_RecordingGateway.received[0]["path"], "/v1/models?alt=json")


if __name__ == "__main__":
    unittest.main()
