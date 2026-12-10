"""Multi-user Windows Terminal Server HTTP/1.1 streaming reverse proxy.

Listens on localhost (127.0.0.1 and ::1). For every incoming TCP connection:
1. Resolves the connecting process's Windows SID via ``GetExtendedTcpTable`` +
   ``OpenProcessToken(TokenUser)`` (fail-closed).
2. Requests a fresh Microsoft Entra ID JWT from THAT user's own session auth
   agent over a mutually-authenticated Named Pipe.
3. Extracts the harness-supplied API key and remaps it to Azure AI Gateway
   headers alongside ``Authorization: Bearer <user_jwt>``.
4. Streams requests and responses (including SSE ``text/event-stream``) with
   zero response buffering.

Runs using Python stdlib only (no third-party packages required in SYSTEM).
"""

from __future__ import annotations

import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
import re
import signal
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .config import AppConfig
from .headers import (
    HOP_BY_HOP_HEADERS,
    MissingApiKeyError,
    build_upstream_headers,
    extract_api_key,
)
from .pipe_ipc import PipeNotAvailableError, PipeSecurityError, call_user_agent_pipe
from .win_security import (
    ProcessIdentity,
    SecurityLookupError,
    resolve_socket_peer_identity,
)

logger = logging.getLogger(__name__)

_CLAIMS_RE = re.compile(r'claims="([^"]+)"')
_STREAM_CHUNK_SIZE = 16384


def _openai_error_body(message: str, error_type: str, code: str) -> bytes:
    payload = {
        "error": {
            "message": message,
            "type": error_type,
            "code": code,
        }
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _extract_claims_challenge(www_authenticate: str | None) -> str | None:
    if not www_authenticate:
        return None
    m = _CLAIMS_RE.search(www_authenticate)
    return m.group(1) if m else None


def _build_ssl_context(cfg: AppConfig) -> ssl.SSLContext:
    if not cfg.proxy.verify_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if cfg.proxy.ca_bundle:
        return ssl.create_default_context(cafile=cfg.proxy.ca_bundle)
    # On Windows, Python's default SSLContext automatically loads Windows
    # Enterprise Root/Intermediate CA certificates from the OS certificate store.
    return ssl.create_default_context()


def _resolve_outbound_proxy(cfg: AppConfig, upstream_scheme: str) -> str:
    if cfg.proxy.outbound_proxy:
        return cfg.proxy.outbound_proxy
    if upstream_scheme == "https":
        return os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
    return os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or ""


class _ProxyHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        address_family: int,
        app_config: AppConfig,
        ssl_context: ssl.SSLContext,
        concurrency_sem: threading.BoundedSemaphore,
    ) -> None:
        self.address_family = address_family
        self.app_config = app_config
        self.ssl_context = ssl_context
        self.concurrency_sem = concurrency_sem
        self.upstream_parts = urlsplit(app_config.proxy.upstream_base_url)
        if self.upstream_parts.scheme not in ("http", "https") or not self.upstream_parts.netloc:
            raise ValueError(
                f"Invalid proxy.upstream_base_url: {app_config.proxy.upstream_base_url!r}"
            )
        super().__init__(server_address, _ProxyRequestHandler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            with contextlib.suppress(OSError):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class _ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _ProxyHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr access logging; we emit structured logs without secrets.
        logger.debug("http: " + format, *args)

    def setup(self) -> None:
        """Capture and verify the local peer's Windows SID immediately on TCP accept.

        Doing this before reading HTTP headers ensures the peer socket is still
        in ``MIB_TCP_STATE_ESTAB`` and binds the entire HTTP/1.1 connection to
        one immutable ``ProcessIdentity`` (fail-closed if unresolved).
        """
        super().setup()
        self.caller_identity: ProcessIdentity | None = None
        self.caller_error: str | None = None
        try:
            self.caller_identity = resolve_socket_peer_identity(self.connection)
        except SecurityLookupError as exc:
            self.caller_error = str(exc)
            logger.warning("Failed to verify local peer identity: %s", exc)

    # Support all HTTP verbs transparently
    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def _send_json(self, status: int, body: bytes, extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()

    def _dispatch(self) -> None:
        cfg = self.server.app_config
        path_only = urlsplit(self.path).path

        # 1. Local health endpoint (no secrets exposed)
        if path_only == "/_proxy/health" and self.command in ("GET", "HEAD"):
            body = json.dumps(
                {
                    "status": "ok",
                    "version": __version__,
                    "upstream": cfg.proxy.upstream_base_url,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            self._send_json(200, body)
            return

        # 2. Enforce verified Windows peer identity (fail-closed)
        caller = self.caller_identity
        if caller is None:
            self.close_connection = True
            self._send_json(
                403,
                _openai_error_body(
                    f"Could not verify local Windows user identity: {self.caller_error}",
                    "permission_error",
                    "peer_identity_unverified",
                ),
            )
            return

        if cfg.proxy.reject_system_callers and caller.is_service_account:
            self.close_connection = True
            self._send_json(
                403,
                _openai_error_body(
                    f"Service account callers ({caller.username}) are not permitted to use user proxy tokens.",
                    "permission_error",
                    "service_caller_rejected",
                ),
            )
            return

        # 3. Local per-user diagnostic endpoint (NEVER returns tokens)
        if path_only == "/_proxy/whoami" and self.command in ("GET", "HEAD"):
            self._handle_whoami(caller)
            return

        # 4. Proxy request upstream with concurrency cap
        acquired = self.server.concurrency_sem.acquire(timeout=30.0)
        if not acquired:
            self._send_json(
                503,
                _openai_error_body(
                    "Proxy concurrency limit reached; please retry.",
                    "server_error",
                    "proxy_overloaded",
                ),
            )
            return
        try:
            self._proxy_request(caller)
        finally:
            self.server.concurrency_sem.release()

    def _handle_whoami(self, caller: ProcessIdentity) -> None:
        """Return diagnostic caller & agent login info (never includes JWTs or API keys)."""
        cfg = self.server.app_config
        agent_status: dict[str, Any] = {"connected": False}
        try:
            resp = call_user_agent_pipe(
                cfg.proxy.pipe_prefix,
                caller.sid,
                {"action": "status"},
                wait_timeout_ms=min(cfg.proxy.pipe_wait_timeout_ms, 2000),
            )
            agent_status = {
                "connected": True,
                "signed_in": bool(resp.get("signed_in", False)),
                "account": resp.get("account"),
                "token_expires_in_seconds": resp.get("token_expires_in_seconds"),
                "auth_flow": resp.get("auth_flow"),
            }
        except PipeNotAvailableError as exc:
            agent_status = {"connected": False, "reason": str(exc)}
        except PipeSecurityError as exc:
            agent_status = {"connected": False, "security_error": str(exc)}
        except Exception as exc:
            agent_status = {"connected": False, "error": str(exc)}

        body = json.dumps(
            {
                "windows_user": caller.username,
                "sid": caller.sid,
                "session_id": caller.session_id,
                "caller_pid": caller.pid,
                "agent": agent_status,
            },
            indent=2,
        ).encode("utf-8")
        self._send_json(200, body)

    def _read_request_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            return self._read_chunked_body()
        cl = self.headers.get("Content-Length")
        if cl is not None:
            length = int(cl)
            if length > 0:
                return self.rfile.read(length)
        return b""

    def _read_chunked_body(self) -> bytes:
        chunks: list[bytes] = []
        while True:
            line = self.rfile.readline(65536)
            if not line:
                break
            size_hex = line.split(b";", 1)[0].strip()
            size = int(size_hex, 16)
            if size == 0:
                # Consume trailing headers up to blank line
                while True:
                    trailer = self.rfile.readline(65536)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            chunks.append(self.rfile.read(size))
            self.rfile.read(2)  # trailing CRLF
        return b"".join(chunks)

    def _fetch_user_jwt(
        self,
        caller: ProcessIdentity,
        *,
        force_refresh: bool = False,
        claims_challenge: str | None = None,
    ) -> tuple[str | None, int, bytes]:
        """Request a fresh Entra ID JWT from ``caller.sid``'s session agent over Named Pipe."""
        cfg = self.server.app_config
        req: dict[str, Any] = {
            "action": "get_token",
            "force_refresh": force_refresh,
        }
        if claims_challenge:
            req["claims_challenge"] = claims_challenge

        try:
            resp = call_user_agent_pipe(
                cfg.proxy.pipe_prefix,
                caller.sid,
                req,
                wait_timeout_ms=cfg.proxy.pipe_wait_timeout_ms,
            )
        except PipeNotAvailableError:
            return (
                None,
                401,
                _openai_error_body(
                    f"Microsoft auth agent is not running for your Windows session "
                    f"({caller.username}). Start the AI Gateway Proxy tray agent or run "
                    f"'azure-ai-gatekeeper agent'.",
                    "authentication_error",
                    "agent_not_running",
                ),
            )
        except PipeSecurityError as exc:
            logger.error(
                "SECURITY ALERT: Pipe SID verification failed for %s: %s",
                caller.username,
                exc,
            )
            return (
                None,
                403,
                _openai_error_body(
                    "Security verification of your user auth agent failed. Contact your administrator.",
                    "permission_error",
                    "pipe_security_violation",
                ),
            )
        except OSError as exc:
            logger.error("Named pipe I/O error for %s: %s", caller.username, exc)
            return (
                None,
                502,
                _openai_error_body(
                    f"Failed communicating with user auth agent: {exc}",
                    "server_error",
                    "agent_ipc_error",
                ),
            )

        if not resp.get("ok") or not resp.get("access_token"):
            msg = str(resp.get("error") or "Microsoft authentication failed.")
            code = str(resp.get("error_code") or "auth_failed")
            return (
                None,
                401,
                _openai_error_body(msg, "authentication_error", code),
            )

        return str(resp["access_token"]), 200, b""

    def _open_upstream_connection(self) -> http.client.HTTPConnection:
        cfg = self.server.app_config
        parts = self.server.upstream_parts
        scheme = parts.scheme
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        timeout = cfg.proxy.connect_timeout_seconds

        outbound_proxy = _resolve_outbound_proxy(cfg, scheme)
        if outbound_proxy:
            p = urlsplit(outbound_proxy)
            p_host = p.hostname or ""
            p_port = p.port or (443 if p.scheme == "https" else 8080)
            if scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    p_host, p_port, timeout=timeout, context=self.server.ssl_context
                )
                conn.set_tunnel(host, port)
                return conn
            return http.client.HTTPConnection(p_host, p_port, timeout=timeout)

        if scheme == "https":
            return http.client.HTTPSConnection(
                host, port, timeout=timeout, context=self.server.ssl_context
            )
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _build_upstream_target(self, remapped_path_and_query: str) -> str:
        base_path = self.server.upstream_parts.path.rstrip("/")
        if not remapped_path_and_query.startswith("/"):
            remapped_path_and_query = "/" + remapped_path_and_query
        if base_path:
            return base_path + remapped_path_and_query
        return remapped_path_and_query

    def _proxy_request(self, caller: ProcessIdentity) -> None:
        """Forward a single HTTP request to Azure AI Gateway with caller's JWT + harness key.

        Order of operations:
        1. Buffer incoming request body (supports Content-Length and chunked uploads).
        2. Fail fast with 401 if require_api_key=True and harness sent no API key.
        3. Fetch caller's Entra ID JWT from their SID-matched Named Pipe agent.
        4. Remap headers (harness key -> APIM header(s), Authorization -> Bearer JWT).
        5. Send upstream; on upstream 401 (if enabled), force-refresh once with any
           WWW-Authenticate claims challenge and replay.
        6. Stream the upstream response back to the harness with zero buffering.
        """
        cfg = self.server.app_config
        started = time.monotonic()

        try:
            body = self._read_request_body()
        except Exception as exc:
            self._send_json(
                400,
                _openai_error_body(
                    f"Malformed request body: {exc}",
                    "invalid_request_error",
                    "bad_request_body",
                ),
            )
            return

        incoming_headers = list(self.headers.items())
        # Fail fast before contacting the user's auth agent (avoids triggering
        # an interactive Microsoft login popup if the harness omitted its API key).
        if cfg.headers.require_api_key:
            api_key, _, _ = extract_api_key(incoming_headers, self.path, cfg.headers)
            if not api_key:
                self._send_json(
                    401,
                    _openai_error_body(
                        "No API key was provided by the client harness. Configure an API key "
                        "in your harness (Authorization, x-api-key, api-key, or Ocp-Apim-Subscription-Key).",
                        "authentication_error",
                        "missing_api_key",
                    ),
                )
                return

        # Fetch this user's Entra ID JWT from their own session agent
        jwt_token, err_status, err_body = self._fetch_user_jwt(caller)
        if jwt_token is None:
            self._send_json(err_status, err_body)
            return

        upstream_host = self.server.upstream_parts.netloc

        def _send_once(token: str) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
            remapped = build_upstream_headers(
                incoming_headers=incoming_headers,
                path_and_query=self.path,
                jwt_token=token,
                upstream_host_header=upstream_host,
                cfg=cfg.headers,
            )
            target = self._build_upstream_target(remapped.target_path_and_query)
            conn = self._open_upstream_connection()
            try:
                conn.connect()
                if conn.sock is not None:
                    conn.sock.settimeout(cfg.proxy.read_timeout_seconds)

                header_dict: dict[str, str] = {}
                for k, v in remapped.headers:
                    if k.lower() == "content-length":
                        continue
                    header_dict[k] = v
                if body or self.command in ("POST", "PUT", "PATCH"):
                    header_dict["Content-Length"] = str(len(body))

                conn.request(self.command, target, body=body, headers=header_dict)
                resp = conn.getresponse()
                return conn, resp
            except Exception:
                conn.close()
                raise

        conn: http.client.HTTPConnection | None = None
        try:
            conn, resp = _send_once(jwt_token)

            # Optional single retry if Azure AI Gateway rejects an expired/challenged JWT
            if resp.status == 401 and cfg.proxy.retry_on_upstream_401:
                claims = _extract_claims_challenge(resp.getheader("WWW-Authenticate"))
                resp.read()
                conn.close()
                conn = None

                refreshed_jwt, r_status, r_body = self._fetch_user_jwt(
                    caller,
                    force_refresh=True,
                    claims_challenge=claims,
                )
                if refreshed_jwt is None:
                    self._send_json(r_status, r_body)
                    return
                conn, resp = _send_once(refreshed_jwt)

            self._forward_upstream_response(resp)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            logger.info(
                "user=%s sid=%s method=%s path=%s status=%d elapsed_ms=%d",
                caller.username,
                caller.sid,
                self.command,
                urlsplit(self.path).path,
                resp.status,
                elapsed_ms,
            )
        except MissingApiKeyError as exc:
            self._send_json(
                401,
                _openai_error_body(str(exc), "authentication_error", "missing_api_key"),
            )
        except (OSError, http.client.HTTPException) as exc:
            logger.warning(
                "Upstream error for user=%s path=%s: %s",
                caller.username,
                urlsplit(self.path).path,
                exc,
            )
            self._send_json(
                502,
                _openai_error_body(
                    f"Upstream Azure AI Gateway request failed: {exc}",
                    "server_error",
                    "upstream_error",
                ),
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError as exc:
                    logger.debug("Ignoring upstream socket close error: %s", exc)

    def _forward_upstream_response(self, resp: http.client.HTTPResponse) -> None:
        """Stream an upstream HTTP response back to the harness without buffering.

        Uses ``resp.read1()`` so Server-Sent Events (SSE) token chunks are flushed
        to the client socket as soon as they arrive from Azure AI Gateway.
        Responses without a ``Content-Length`` header are framed using HTTP/1.1
        ``Transfer-Encoding: chunked`` so keep-alive clients detect end-of-stream.
        """
        raw_headers = resp.getheaders()
        dynamic_hop = set(HOP_BY_HOP_HEADERS)
        for k, v in raw_headers:
            if k.lower() == "connection":
                for tok in v.split(","):
                    t = tok.strip().lower()
                    if t:
                        dynamic_hop.add(t)

        content_length = resp.getheader("Content-Length")
        no_body = (
            self.command == "HEAD"
            or (100 <= resp.status < 200)
            or resp.status in (204, 304)
        )
        use_chunked = (not no_body) and (content_length is None)

        self.send_response(resp.status, resp.reason)
        for k, v in raw_headers:
            kl = k.lower()
            if kl in dynamic_hop:
                continue
            if kl == "content-length" and use_chunked:
                continue
            self.send_header(k, v)

        if use_chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        if no_body:
            self.wfile.flush()
            return

        if use_chunked:
            try:
                while True:
                    chunk = resp.read1(_STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                    self.wfile.write(chunk)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                self.close_connection = True
        else:
            try:
                while True:
                    chunk = resp.read1(_STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                self.close_connection = True


class MultiUserProxyServer:
    """Runs dual-stack (IPv4 + optional IPv6) localhost listeners for the proxy."""

    def __init__(self, cfg: AppConfig) -> None:
        self.cfg = cfg
        self._ssl_ctx = _build_ssl_context(cfg)
        self._sem = threading.BoundedSemaphore(cfg.proxy.max_concurrent_requests)
        self._servers: list[_ProxyHTTPServer] = []
        self._threads: list[threading.Thread] = []
        self._stop_event = threading.Event()

    @property
    def bound_port(self) -> int:
        if not self._servers:
            return self.cfg.proxy.listen_port
        return int(self._servers[0].server_address[1])

    def start(self) -> None:
        port = self.cfg.proxy.listen_port
        v4 = _ProxyHTTPServer(
            (self.cfg.proxy.listen_host, port),
            socket.AF_INET,
            self.cfg,
            self._ssl_ctx,
            self._sem,
        )
        self._servers.append(v4)
        actual_port = int(v4.server_address[1])

        if self.cfg.proxy.listen_ipv6 and self.cfg.proxy.listen_host in ("127.0.0.1", "localhost"):
            try:
                v6 = _ProxyHTTPServer(
                    ("::1", actual_port),
                    socket.AF_INET6,
                    self.cfg,
                    self._ssl_ctx,
                    self._sem,
                )
                self._servers.append(v6)
            except OSError as exc:
                logger.info("IPv6 loopback listener (::1:%d) unavailable: %s", actual_port, exc)

        for idx, srv in enumerate(self._servers):
            t = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.25},
                name=f"proxy-listener-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)
            logger.info(
                "Azure AI Gatekeeper listening on http://%s:%d -> %s",
                srv.server_address[0],
                srv.server_address[1],
                self.cfg.proxy.upstream_base_url,
            )

    def stop(self) -> None:
        self._stop_event.set()
        for srv in self._servers:
            try:
                srv.shutdown()
                srv.server_close()
            except OSError as exc:
                logger.debug("Ignoring listener shutdown error: %s", exc)
        for t in self._threads:
            t.join(timeout=3.0)
        self._servers.clear()
        self._threads.clear()

    def serve_forever(self) -> None:
        self.start()

        def _sig(_signum, _frame):
            self._stop_event.set()

        try:
            signal.signal(signal.SIGINT, _sig)
            signal.signal(signal.SIGTERM, _sig)
        except (ValueError, OSError) as exc:
            logger.debug("Could not register signal handlers: %s", exc)

        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=0.5)
        finally:
            self.stop()
