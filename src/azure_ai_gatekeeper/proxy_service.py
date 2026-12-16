"""Multi-user Windows Terminal Server HTTP/1.1 streaming reverse proxy.

Listens on localhost only (127.0.0.1 and ::1), with the port bound exclusively.
For every incoming TCP connection:
1. Resolves the connecting process's Windows SID via ``GetExtendedTcpTable`` +
   ``OpenProcessToken(TokenUser)`` (fail-closed, with a PID-reuse check).
2. Requests a fresh Microsoft Entra ID JWT from THAT user's own session auth
   agent over a mutually-authenticated Named Pipe.
3. Extracts the harness-supplied API key and remaps it to Azure AI Gateway
   headers alongside ``Authorization: Bearer <user_jwt>``.
4. Streams requests and responses (including SSE ``text/event-stream``) with
   zero response buffering.

Connections are limited before anything is read from them: beyond the total
connection limit a new connection is closed as it is accepted, and beyond the
per-user connection limit it is answered with 429 and closed at once.

Before any token is requested, each request must pass these gates, in order:
origin-form request target, ``Host`` header (loopback name with the listening
port), ``Origin`` / ``Sec-Fetch-Site`` (no web pages), a path without ``.`` /
``..`` segments, and the per-user limit on requests in progress. Request bodies
are size-capped and every client read, agent call and upstream call is bounded
by a timeout.

Runs using Python stdlib only (no third-party packages required in SYSTEM).
"""

from __future__ import annotations

import base64
import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import os
import re
import signal
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any
from urllib.parse import unquote, urlsplit

from . import __version__
from .config import AppConfig, normalize_listen_host, validate_service_config
from .headers import (
    HOP_BY_HOP_HEADERS,
    MissingApiKeyError,
    build_upstream_headers,
    extract_api_key,
)
from .logsafe import redact, safe_request_target
from .pipe_ipc import (
    PipeNotAvailableError,
    PipeSecurityError,
    PipeTimeoutError,
    call_user_agent_pipe,
)
from .win_security import (
    ProcessIdentity,
    SecurityLookupError,
    resolve_socket_peer_identity,
)

logger = logging.getLogger(__name__)

_CLAIMS_RE = re.compile(r'claims="([^"]+)"')
# Longest base64 claims challenge that is decoded and passed on.
_MAX_CLAIMS_CHALLENGE_CHARS = 8192
_STREAM_CHUNK_SIZE = 16384

# Host names a local harness may legitimately use to reach the loopback listener.
_LOCAL_HOST_NAMES = ("127.0.0.1", "localhost", "[::1]")
# Origin schemes that mean "a web page" or "a browser extension".
_WEB_ORIGIN_SCHEMES = frozenset(
    {
        "",
        "http",
        "https",
        "file",
        "chrome-extension",
        "moz-extension",
        "safari-web-extension",
        "ms-browser-extension",
        "extension",
    }
)
# A bearer token is base64url segments and dots; anything else never goes in a header.
_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]+")
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_MAX_CHUNK_SIZE_LINE = 1024
_MAX_TRAILER_LINES = 100
_UNVERIFIED_CONNECTION_KEY = "unverified"
# Bounds for discarding the unread remainder of a refused request.
_DRAIN_MAX_BYTES = 8 * 1024 * 1024
_DRAIN_MAX_SECONDS = 2.0
_DRAIN_READ_TIMEOUT_SECONDS = 0.25
# The same, for a connection refused before anything was read from it.
_REFUSED_CONNECTION_DRAIN_SECONDS = 0.5
# Seconds a request waits for a free global slot before it is answered with 503.
_CONCURRENCY_WAIT_SECONDS = 30.0
# At most one log line per this many seconds about connections closed at the limit.
_LIMIT_LOG_INTERVAL_SECONDS = 30.0
# Winsock: the address is already in use / is held exclusively by someone else.
_WSAEACCES = 10013
_WSAEADDRINUSE = 10048


def has_dot_segment(raw_path: str) -> bool:
    r"""True if the path could be read as containing a ``.`` or ``..`` segment.

    The path is forwarded as received, so how it is finally normalised is up to
    the gateway and the backend behind it. To leave them nothing to traverse
    with, this also catches the usual disguises: percent-encoding (up to three
    layers), encoded ``/`` and ``\`` separators, and ``;parameter`` suffixes.
    """
    decoded = raw_path
    for _ in range(4):
        for piece in re.split(r"[/\\]", decoded):
            if piece.partition(";")[0] in (".", ".."):
                return True
        further = unquote(decoded)
        if further == decoded:
            break
        decoded = further
    return False


def origin_allowed(origin: str) -> bool:
    """Refuse browser-originated calls: web pages, sandboxed pages and extensions.

    Native harnesses and SDKs do not send ``Origin``. Web pages do on
    cross-origin requests, and sandboxed pages send ``null``. Desktop webviews
    that use their own scheme are not web origins and are accepted.
    """
    normalized = origin.strip().lower()
    if not normalized or normalized == "null":
        return False
    try:
        scheme = urlsplit(normalized).scheme
    except ValueError:
        return False  # unparseable Origin
    return scheme not in _WEB_ORIGIN_SCHEMES


class _RequestRejected(Exception):
    """A client request the proxy refuses to read or forward."""

    def __init__(self, status: int, message: str, code: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


class _UpstreamBodyTruncated(http.client.HTTPException):
    """The upstream response body ended before the length it announced."""


class _DeadlineSocketReader(io.RawIOBase):
    """Raw reader over the client socket that enforces a per-read and an overall limit.

    ``op_timeout`` bounds every single read. ``deadline`` (a ``time.monotonic()``
    value, or None) additionally bounds a whole phase such as "receive the
    request head" or "receive the body", so a client cannot keep a worker busy
    by sending a little at a time.
    """

    def __init__(self, sock: socket.socket, op_timeout: float) -> None:
        super().__init__()
        self._sock = sock
        self._op_timeout = op_timeout
        self.deadline: float | None = None

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        timeout = self._op_timeout
        if self.deadline is not None:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("client took too long to send its request")
            timeout = min(timeout, remaining)
        self._sock.settimeout(timeout)
        try:
            return self._sock.recv_into(buffer)
        finally:
            self._sock.settimeout(self._op_timeout)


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
    """Return the claims challenge of a ``WWW-Authenticate`` header as JSON text, or None.

    Microsoft Entra ID and the resources it protects send the challenge
    base64-encoded (``claims="eyJ..."``). MSAL's ``claims_challenge`` and the
    ``claims`` parameter of the token request take the decoded JSON object, so
    the value is decoded here. A value that is not base64 of a JSON object is
    ignored: the token is still refreshed once, without claims, instead of
    sending the sign-in service a parameter it would reject.
    """
    if not www_authenticate:
        return None
    m = _CLAIMS_RE.search(www_authenticate)
    if not m:
        return None
    raw = m.group(1).strip()
    if not raw or len(raw) > _MAX_CLAIMS_CHALLENGE_CHARS:
        return None
    # Both base64 alphabets are in use; padding is often left out.
    standard = raw.replace("-", "+").replace("_", "/")
    standard += "=" * (-len(standard) % 4)
    try:
        parsed = json.loads(base64.b64decode(standard, validate=True).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    return json.dumps(parsed, separators=(",", ":"))


def _build_ssl_context(cfg: AppConfig) -> ssl.SSLContext:
    # Certificate and host name verification are always on. There is no setting
    # that turns them off (``validate_service_config`` refuses verify_tls=false).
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


class _Limits:
    """Connection and request counters shared by every listener of one service."""

    def __init__(self, proxy_cfg: Any) -> None:
        self._lock = threading.Lock()
        self._max_connections = int(proxy_cfg.max_connections)
        self._max_connections_per_user = int(proxy_cfg.max_connections_per_user)
        self._max_requests_per_user = int(proxy_cfg.max_requests_per_user)
        self._connections = 0
        self._connections_by_user: dict[str, int] = {}
        self._requests_by_user: dict[str, int] = {}
        self._last_limit_log = 0.0

    @staticmethod
    def _take(counts: dict[str, int], key: str, limit: int) -> bool:
        current = counts.get(key, 0)
        if current >= limit:
            return False
        counts[key] = current + 1
        return True

    @staticmethod
    def _give_back(counts: dict[str, int], key: str) -> None:
        current = counts.get(key, 0)
        if current <= 1:
            counts.pop(key, None)
        else:
            counts[key] = current - 1

    def open_connection(self) -> bool:
        """Count one more open connection; False if the service-wide limit is reached."""
        with self._lock:
            if self._connections >= self._max_connections:
                now = time.monotonic()
                log_it = now - self._last_limit_log >= _LIMIT_LOG_INTERVAL_SECONDS
                if log_it:
                    self._last_limit_log = now
            else:
                self._connections += 1
                return True
        if log_it:
            logger.warning(
                "Connection limit reached (proxy.max_connections = %d); closing new "
                "connections until some are released.",
                self._max_connections,
            )
        return False

    def close_connection(self) -> None:
        with self._lock:
            self._connections = max(0, self._connections - 1)

    @property
    def open_connections(self) -> int:
        with self._lock:
            return self._connections

    def register_user_connection(self, key: str) -> bool:
        """Count one more open connection for ``key``; False if that exceeds the limit."""
        with self._lock:
            return self._take(self._connections_by_user, key, self._max_connections_per_user)

    def release_user_connection(self, key: str) -> None:
        with self._lock:
            self._give_back(self._connections_by_user, key)

    def begin_user_request(self, key: str) -> bool:
        """Count one more request in progress for ``key``; False if that exceeds the limit."""
        with self._lock:
            return self._take(self._requests_by_user, key, self._max_requests_per_user)

    def end_user_request(self, key: str) -> None:
        with self._lock:
            self._give_back(self._requests_by_user, key)


class _ProxyHTTPServer(ThreadingHTTPServer):
    # The port is never shared: no SO_REUSEADDR / SO_REUSEPORT, and on Windows
    # the socket is bound with SO_EXCLUSIVEADDRUSE (see ``server_bind``).
    allow_reuse_address = False
    allow_reuse_port = False
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        address_family: int,
        app_config: AppConfig,
        ssl_context: ssl.SSLContext,
        concurrency_sem: threading.BoundedSemaphore,
        limits: _Limits,
    ) -> None:
        self.address_family = address_family
        self.app_config = app_config
        self.ssl_context = ssl_context
        self.concurrency_sem = concurrency_sem
        self.limits = limits
        self.upstream_parts = urlsplit(app_config.proxy.upstream_base_url)
        if self.upstream_parts.scheme not in ("http", "https") or not self.upstream_parts.netloc:
            raise ValueError(
                f"Invalid proxy.upstream_base_url: {app_config.proxy.upstream_base_url!r}"
            )
        self._counted_lock = threading.Lock()
        self._counted_sockets: set[Any] = set()
        super().__init__(server_address, _ProxyRequestHandler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            with contextlib.suppress(OSError):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            # No other process, whatever account it runs as, can bind this
            # address and port while the service holds it.
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        elif sys.platform == "win32":
            raise OSError("SO_EXCLUSIVEADDRUSE is unavailable; refusing a shareable bind")
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # The standard library prints the traceback to stderr. Route it through
        # logging instead so the redacting filter applies to it.
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError)):
            logger.debug("Client connection ended: %s", type(exc).__name__)
            return
        logger.warning("Unhandled error while serving a local client", exc_info=True)

    def verify_request(self, request: Any, client_address: Any) -> bool:
        """Apply the service-wide connection limit as a connection is accepted.

        This runs on the accept loop, before a worker thread exists. A
        connection over the limit is closed there and then (the caller does
        that when False is returned), so it costs no thread and no waiting.
        """
        if not self.limits.open_connection():
            return False
        with self._counted_lock:
            self._counted_sockets.add(request)
        return True

    def shutdown_request(self, request: Any) -> None:
        # Called exactly once for every accepted connection, served or refused.
        with self._counted_lock:
            counted = request in self._counted_sockets
            self._counted_sockets.discard(request)
        try:
            super().shutdown_request(request)
        finally:
            if counted:
                self.limits.close_connection()


class _ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _ProxyHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr access logging; we emit structured logs without secrets.
        # The standard library passes raw request lines here (for example when it
        # rejects a malformed request), so the text is redacted before it is logged.
        if not logger.isEnabledFor(logging.DEBUG):
            return
        try:
            text = format % args
        except (TypeError, ValueError):
            text = format
        logger.debug("http: %s", redact(text))

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        # Method, path and status only: the query string can carry an API key.
        if not logger.isEnabledFor(logging.DEBUG):
            return
        status = getattr(code, "value", code)
        logger.debug(
            "http: %s %s -> %s",
            getattr(self, "command", None) or "-",
            safe_request_target(getattr(self, "path", "") or ""),
            status,
        )

    def setup(self) -> None:
        """Capture and verify the local peer's Windows SID immediately on TCP accept.

        Doing this before reading HTTP headers ensures the peer socket is still
        in ``MIB_TCP_STATE_ESTAB`` and binds the entire HTTP/1.1 connection to
        one immutable ``ProcessIdentity`` (fail-closed if unresolved).

        Also puts time limits on the client socket and counts the connection
        against its user's connection limit. A connection over that limit is
        marked here and refused by ``handle`` without reading from it.
        """
        proxy_cfg = self.server.app_config.proxy
        super().setup()
        # Limit for every single read from and write to the client socket.
        self.connection.settimeout(proxy_cfg.client_timeout_seconds)
        self.rfile.close()
        self._client_reader = _DeadlineSocketReader(
            self.connection, proxy_cfg.client_timeout_seconds
        )
        self.rfile = io.BufferedReader(self._client_reader, 65536)

        self.caller_identity: ProcessIdentity | None = None
        self.caller_error: str | None = None
        try:
            self.caller_identity = resolve_socket_peer_identity(self.connection)
        except SecurityLookupError as exc:
            self.caller_error = str(exc)
            logger.warning("Failed to verify local peer identity: %s", exc)

        self._connection_key = (
            self.caller_identity.sid
            if self.caller_identity is not None
            else _UNVERIFIED_CONNECTION_KEY
        )
        self._connection_counted = self.server.limits.register_user_connection(
            self._connection_key
        )
        # True once a response head for the current request has been started.
        self._head_started = False

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            if self._connection_counted:
                self._connection_counted = False
                self.server.limits.release_user_connection(self._connection_key)

    def handle(self) -> None:
        if not self._connection_counted:
            self._refuse_connection_over_user_limit()
            return
        super().handle()

    def _refuse_connection_over_user_limit(self) -> None:
        """Answer 429 and close, without waiting for (or reading) a request.

        The user already holds as many connections as allowed, so this one must
        not be able to occupy a worker for the idle timeout by staying silent.
        """
        self.close_connection = True
        body = _openai_error_body(
            "Too many open connections for this Windows user; close some and retry.",
            "rate_limit_error",
            "too_many_connections",
        )
        head = (
            "HTTP/1.1 429 Too Many Requests\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        with contextlib.suppress(OSError):
            self.connection.settimeout(_DRAIN_READ_TIMEOUT_SECONDS)
            self.connection.sendall(head + body)
            self._drain_before_close(_REFUSED_CONNECTION_DRAIN_SECONDS)

    def handle_one_request(self) -> None:
        # One limit covers waiting for the next request and receiving its head.
        self._client_reader.deadline = (
            time.monotonic() + self.server.app_config.proxy.client_timeout_seconds
        )
        self._head_started = False
        super().handle_one_request()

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

    def _reject(self, status: int, message: str, error_type: str, code: str) -> None:
        """Refuse a request without reading its body; the connection is then closed."""
        self.close_connection = True
        self._send_json(
            status,
            _openai_error_body(message, error_type, code),
            extra_headers=[("Connection", "close")],
        )
        self._drain_before_close()

    def _declares_body(self) -> bool:
        """True if the request head announces a body (which may still be unread)."""
        if self.headers.get_all("Transfer-Encoding"):
            return True
        for value in self.headers.get_all("Content-Length") or []:
            text = value.strip()
            # Anything other than a plain zero counts as "a body may follow".
            if not (text.isascii() and text.isdigit() and int(text) == 0):
                return True
        return False

    def _answer_without_body(self, status: int, body: bytes) -> None:
        """Answer a request whose body, if any, is deliberately not read.

        Without a declared body the connection stays usable. With one, the
        unread bytes would otherwise be taken for the next request, so the
        connection is closed after the answer.
        """
        if not self._declares_body():
            self._send_json(status, body)
            return
        self.close_connection = True
        self._send_json(status, body, extra_headers=[("Connection", "close")])
        self._drain_before_close()

    def _abort_connection(self) -> None:
        """Drop the client connection at once, without an orderly close.

        Used when a response cannot be completed after its head was sent: the
        client must see a failed transfer, never a second response head or a
        body that silently ends early.
        """
        self.close_connection = True
        with contextlib.suppress(OSError):
            # Linger "on, 0 seconds": closing resets the connection.
            self.connection.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH", 1, 0)
            )
        with contextlib.suppress(OSError):
            self.connection.close()

    def _drain_before_close(self, max_seconds: float = _DRAIN_MAX_SECONDS) -> None:
        """Let the client read the refusal before the connection goes away.

        Closing a socket that still has unread request data resets the
        connection and can discard the answer just sent. The write side is shut
        down and a small, time-boxed amount of the unread request is discarded
        first; the limits keep this from becoming a way to hold a worker.
        """
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(_DRAIN_READ_TIMEOUT_SECONDS)
            deadline = time.monotonic() + max_seconds
            drained = 0
            while drained < _DRAIN_MAX_BYTES and time.monotonic() < deadline:
                data = self.connection.recv(65536)
                if not data:
                    break
                drained += len(data)

    def _host_allowed(self) -> bool:
        """Accept only a loopback name with the listening port in the ``Host`` header.

        A browser that was pointed at this listener through a foreign DNS name
        still sends that name here, so the check holds regardless of the
        other gates.
        """
        values = self.headers.get_all("Host") or []
        if len(values) != 1:
            return False
        port = int(self.connection.getsockname()[1])
        return values[0].strip().lower() in {f"{name}:{port}" for name in _LOCAL_HOST_NAMES}

    def _browser_origin_problem(self) -> str | None:
        """Return why the request looks like it came from a web page, or None."""
        origins = self.headers.get_all("Origin") or []
        if origins:
            if all(origin_allowed(o) for o in origins):
                return None
            return "requests from web pages or browser extensions are not accepted"
        # A browser omits Origin on some simple requests but still labels them.
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site in ("cross-site", "same-site"):
            return "requests initiated by a web page are not accepted"
        return None

    def _dispatch(self) -> None:
        cfg = self.server.app_config
        # The request head has arrived; the body phase sets its own limit.
        self._client_reader.deadline = None

        # Gates that apply to every request, before any identity or token is used.
        # (The connection limits were applied before the request was read.)
        if not self.path.startswith("/"):
            self._reject(
                400,
                "Only origin-form request targets (starting with '/') are accepted.",
                "invalid_request_error",
                "invalid_request_target",
            )
            return

        if not self._host_allowed():
            logger.warning("Blocked %s request with an unexpected Host header.", self.command)
            self._reject(
                403,
                "Access denied: unexpected Host header. Use http://127.0.0.1:<port>/ or "
                "http://localhost:<port>/ with the proxy's own port.",
                "permission_error",
                "host_not_allowed",
            )
            return

        browser_problem = self._browser_origin_problem()
        if browser_problem is not None:
            logger.warning("Blocked %s request from a browser context.", self.command)
            self._reject(
                403,
                f"Access denied: {browser_problem}.",
                "permission_error",
                "origin_not_allowed",
            )
            return

        raw_path = self.path.partition("?")[0]
        if has_dot_segment(raw_path):
            self._reject(
                400,
                "Request paths must not contain '.' or '..' segments.",
                "invalid_request_error",
                "invalid_path",
            )
            return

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
            self._answer_without_body(200, body)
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

        # 4. Proxy the request upstream, within the per-user and the global limit.
        # A global slot stays taken while the body arrives and while the agent
        # is asked for a token, so the per-user limit is what keeps one user
        # from occupying most of them.
        if not self.server.limits.begin_user_request(caller.sid):
            logger.warning(
                "Refused a request for user=%s: too many requests in progress.", caller.username
            )
            self._reject(
                429,
                "Too many requests in progress for this Windows user; wait for some to "
                "finish and retry.",
                "rate_limit_error",
                "too_many_requests",
            )
            return
        try:
            acquired = self.server.concurrency_sem.acquire(timeout=_CONCURRENCY_WAIT_SECONDS)
            if not acquired:
                self._answer_without_body(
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
        finally:
            self.server.limits.end_user_request(caller.sid)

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
                io_timeout_seconds=min(cfg.proxy.token_request_timeout_seconds, 10.0),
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
        self._answer_without_body(200, body)

    def _read_request_body(self) -> bytes:
        """Read the request body, enforcing the size cap and the body time limit.

        Raises ``_RequestRejected`` for a body that is too large, too slow,
        truncated or ambiguously framed.
        """
        proxy_cfg = self.server.app_config.proxy
        limit = proxy_cfg.max_request_body_mb * 1024 * 1024
        self._client_reader.deadline = time.monotonic() + proxy_cfg.client_body_timeout_seconds
        try:
            return self._read_framed_body(limit)
        except TimeoutError:
            raise _RequestRejected(
                408,
                "Timed out waiting for the request body.",
                "request_timeout",
            ) from None
        finally:
            self._client_reader.deadline = None

    def _too_large(self, limit: int) -> _RequestRejected:
        return _RequestRejected(
            413,
            f"Request body exceeds the proxy limit of {limit // (1024 * 1024)} MiB "
            "(proxy.max_request_body_mb).",
            "request_too_large",
        )

    def _read_framed_body(self, limit: int) -> bytes:
        bad_framing = _RequestRejected(
            400, "Malformed request body framing.", "bad_request_body"
        )
        transfer_encodings = self.headers.get_all("Transfer-Encoding") or []
        content_lengths = self.headers.get_all("Content-Length") or []

        if transfer_encodings:
            # A request framed both ways is ambiguous; it is refused, not guessed at.
            if content_lengths:
                raise bad_framing
            codings = [
                t.strip().lower() for v in transfer_encodings for t in v.split(",") if t.strip()
            ]
            if codings != ["chunked"]:
                raise bad_framing
            return self._read_chunked_body(limit)

        if not content_lengths:
            return b""
        declared = {v.strip() for v in content_lengths}
        if len(declared) != 1:
            raise bad_framing
        value = declared.pop()
        if not value.isascii() or not value.isdigit():
            raise bad_framing
        length = int(value)
        if length > limit:
            raise self._too_large(limit)
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise bad_framing
        return data

    def _read_chunked_body(self, limit: int) -> bytes:
        bad_framing = _RequestRejected(
            400, "Malformed chunked request body.", "bad_request_body"
        )
        chunks: list[bytes] = []
        total = 0
        while True:
            line = self.rfile.readline(_MAX_CHUNK_SIZE_LINE + 1)
            if not line.endswith(b"\n") or len(line) > _MAX_CHUNK_SIZE_LINE:
                raise bad_framing
            size_hex = line.split(b";", 1)[0].strip()
            if not size_hex or len(size_hex) > 16 or not _HEX_DIGITS.issuperset(size_hex):
                raise bad_framing
            size = int(size_hex, 16)
            if size == 0:
                # Consume trailing headers up to the blank line (bounded).
                for _ in range(_MAX_TRAILER_LINES):
                    trailer = self.rfile.readline(65537)
                    if trailer in (b"\r\n", b"\n"):
                        break
                    if not trailer.endswith(b"\n") or len(trailer) > 65536:
                        raise bad_framing
                else:
                    raise bad_framing
                break
            total += size
            if total > limit:
                raise self._too_large(limit)
            data = self.rfile.read(size)
            if len(data) != size:
                raise bad_framing
            chunks.append(data)
            if self.rfile.read(2) != b"\r\n":
                raise bad_framing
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
                io_timeout_seconds=cfg.proxy.token_request_timeout_seconds,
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
        except PipeTimeoutError:
            logger.warning(
                "Auth agent for %s did not answer within %.0f s",
                caller.username,
                cfg.proxy.token_request_timeout_seconds,
            )
            return (
                None,
                504,
                _openai_error_body(
                    "Your Microsoft auth agent did not answer in time. If a sign-in window "
                    "is open, complete it and retry.",
                    "server_error",
                    "agent_timeout",
                ),
            )
        except (OSError, EOFError, ValueError) as exc:
            logger.error(
                "Named pipe exchange failed for %s: %s", caller.username, type(exc).__name__
            )
            return (
                None,
                502,
                _openai_error_body(
                    "Failed communicating with user auth agent.",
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

        token = resp["access_token"]
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            # Never place an agent-supplied value in a header unless it has the
            # shape of a bearer token.
            logger.error("Auth agent for %s returned a malformed token", caller.username)
            return (
                None,
                502,
                _openai_error_body(
                    "Your Microsoft auth agent returned a malformed token.",
                    "server_error",
                    "agent_bad_token",
                ),
            )

        return token, 200, b""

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
        except _RequestRejected as exc:
            # The rest of the request was not read, so the connection cannot be reused.
            self._reject(exc.status, exc.message, "invalid_request_error", exc.code)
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
                safe_request_target(self.path),
                resp.status,
                elapsed_ms,
            )
        except MissingApiKeyError as exc:
            self._send_json(
                401,
                _openai_error_body(str(exc), "authentication_error", "missing_api_key"),
            )
        except (OSError, http.client.HTTPException) as exc:
            if self._head_started:
                # Part of the response is already with the client. Nothing more
                # can be said in-band, so the connection is dropped.
                logger.warning(
                    "Response for user=%s path=%s failed after its headers were sent "
                    "(%s); closing the client connection.",
                    caller.username,
                    safe_request_target(self.path),
                    type(exc).__name__,
                )
                self._abort_connection()
                return
            logger.warning(
                "Upstream error for user=%s path=%s: %s",
                caller.username,
                safe_request_target(self.path),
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
        except ValueError as exc:
            # The HTTP client library refused a header or target it was asked to
            # send. Its message can quote the offending value, so neither the log
            # nor the reply repeats it.
            logger.warning(
                "Refused to forward a request for user=%s path=%s (%s)",
                caller.username,
                safe_request_target(self.path),
                type(exc).__name__,
            )
            if self._head_started:
                self._abort_connection()
                return
            self._reject(
                400,
                "The request contains a header or target that cannot be forwarded.",
                "invalid_request_error",
                "invalid_request",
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

        Once the response head is on its way no other head is ever written for
        this request. If the upstream body then fails or ends short, the
        exception propagates (or ``_UpstreamBodyTruncated`` is raised) and the
        caller drops the client connection.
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
        if resp.chunked:
            # An upstream that declares both chunked encoding and a length is read as
            # chunked. The body arrives here decoded, so the declared length does not
            # describe it: it is dropped and the body is framed as chunked again.
            content_length = None
        no_body = (
            self.command == "HEAD"
            or (100 <= resp.status < 200)
            or resp.status in (204, 304)
        )
        use_chunked = (not no_body) and (content_length is None)

        self._head_started = True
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
            length_text = (content_length or "").strip()
            expected = int(length_text) if length_text.isascii() and length_text.isdigit() else None
            sent = 0
            try:
                while True:
                    chunk = resp.read1(_STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    sent += len(chunk)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                self.close_connection = True
                return
            if expected is not None and sent < expected:
                # The upstream closed before delivering the length it announced.
                raise _UpstreamBodyTruncated(
                    f"upstream sent {sent} of {expected} announced bytes"
                )


class MultiUserProxyServer:
    """Runs dual-stack (IPv4 + optional IPv6) localhost listeners for the proxy."""

    def __init__(self, cfg: AppConfig, *, allow_http_loopback_upstream: bool = False) -> None:
        # ``allow_http_loopback_upstream`` is for tests that run a local mock
        # gateway. It is a code-level switch only: no configuration file,
        # command-line option or environment variable sets it.
        validate_service_config(cfg, allow_http_loopback_upstream=allow_http_loopback_upstream)
        self.cfg = cfg
        self._listen_host = normalize_listen_host(cfg.proxy.listen_host)
        self._ssl_ctx = _build_ssl_context(cfg)
        self._sem = threading.BoundedSemaphore(cfg.proxy.max_concurrent_requests)
        # Shared by the IPv4 and the IPv6 listener, so every limit holds across both.
        self._limits = _Limits(cfg.proxy)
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
            (self._listen_host, port),
            socket.AF_INET,
            self.cfg,
            self._ssl_ctx,
            self._sem,
            self._limits,
        )
        self._servers.append(v4)
        actual_port = int(v4.server_address[1])

        if self.cfg.proxy.listen_ipv6 and self._listen_host == "127.0.0.1":
            try:
                v6 = _ProxyHTTPServer(
                    ("::1", actual_port),
                    socket.AF_INET6,
                    self.cfg,
                    self._ssl_ctx,
                    self._sem,
                    self._limits,
                )
                self._servers.append(v6)
            except OSError as exc:
                if getattr(exc, "winerror", None) in (_WSAEACCES, _WSAEADDRINUSE):
                    # Another process holds [::1]:<port>. Clients that resolve
                    # "localhost" to ::1 would reach it instead of this service,
                    # so starting half-bound is refused. (The IPv4 listener is not
                    # serving yet, so it is simply closed.)
                    v4.server_close()
                    self._servers.clear()
                    raise OSError(
                        f"[::1]:{actual_port} is already in use by another process. Free the "
                        "port, choose another proxy.listen_port, or set proxy.listen_ipv6 = "
                        "false if IPv6 loopback is deliberately not served."
                    ) from exc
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
