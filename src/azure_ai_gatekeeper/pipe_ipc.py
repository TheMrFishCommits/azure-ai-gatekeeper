"""Mutually authenticated Windows Named Pipe IPC (length-prefixed JSON).

Security properties enforced by the Windows kernel:
1. Per-user pipe name: ``\\\\.\\pipe\\<prefix>-<USER_SID>``
2. Protected SDDL DACL: ``D:P(A;;GA;;;SY)(A;;GA;;;<USER_SID>)``
3. First instance created with ``FILE_FLAG_FIRST_PIPE_INSTANCE`` so another
   process cannot pre-create or hijack the pipe name.
4. Client (SYSTEM proxy service) opens the pipe with
   ``SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`` so the unprivileged user
   pipe server can NEVER impersonate SYSTEM.
5. Client calls ``GetNamedPipeServerProcessId`` and verifies the pipe server
   belongs to ``expected_user_sid`` (prevents pipe-squatting attacks).
6. Server calls ``GetNamedPipeClientProcessId`` and verifies the connecting
   client is either ``NT AUTHORITY\\SYSTEM`` or ``own_user_sid``.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import json
import logging
import struct
import threading
import time
from typing import Any

from .win_security import (
    ProcessIdentity,
    SYSTEM_SID,
    SecurityDescriptor,
    SecurityLookupError,
    build_pipe_sddl,
    get_current_process_identity,
    get_process_identity,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Win32 Named Pipe constants
# ---------------------------------------------------------------------------
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_ANONYMOUS = 0x00000000

ERROR_PIPE_CONNECTED = 535
ERROR_PIPE_BUSY = 231
ERROR_FILE_NOT_FOUND = 2
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232

PIPE_BUFFER_SIZE = 65536
MAX_MESSAGE_BYTES = 512 * 1024  # 512 KiB (ample even for large JWTs)

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_kernel32.CreateNamedPipeW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
]
_kernel32.CreateNamedPipeW.restype = wintypes.HANDLE

_kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_kernel32.ConnectNamedPipe.restype = wintypes.BOOL

_kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
_kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

_kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
_kernel32.CreateFileW.restype = wintypes.HANDLE

_kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
_kernel32.WaitNamedPipeW.restype = wintypes.BOOL

_kernel32.ReadFile.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
_kernel32.ReadFile.restype = wintypes.BOOL

_kernel32.WriteFile.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
]
_kernel32.WriteFile.restype = wintypes.BOOL

_kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
_kernel32.FlushFileBuffers.restype = wintypes.BOOL

_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL

_kernel32.GetNamedPipeClientProcessId.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.ULONG),
]
_kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL

_kernel32.GetNamedPipeServerProcessId.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.ULONG),
]
_kernel32.GetNamedPipeServerProcessId.restype = wintypes.BOOL

_kernel32.ProcessIdToSessionId.argtypes = [
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_kernel32.ProcessIdToSessionId.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# Exceptions & helpers
# ---------------------------------------------------------------------------
class PipeNotAvailableError(ConnectionError):
    """Raised when the user's session auth agent pipe is not running."""


class PipeSecurityError(PermissionError):
    """Raised when mutual SID verification on a Named Pipe fails."""


def pipe_name_for_sid(prefix: str, user_sid: str) -> str:
    """Build the deterministic per-user Named Pipe path ``\\\\.\\pipe\\<prefix>-<SID>``."""
    safe_prefix = "".join(c for c in prefix if c.isalnum() or c in ("-", "_"))
    return rf"\\.\pipe\{safe_prefix}-{user_sid}"


def _read_exact(handle: int, count: int) -> bytes:
    """Read exactly ``count`` bytes from a synchronous Win32 Named Pipe handle."""
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        buf = ctypes.create_string_buffer(remaining)
        read_bytes = wintypes.DWORD(0)
        ok = _kernel32.ReadFile(
            handle, buf, remaining, ctypes.byref(read_bytes), None
        )
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, f"ReadFile failed (WinError {err})")
        if read_bytes.value == 0:
            raise EOFError("Named pipe closed before message completed")
        chunks.append(buf.raw[: read_bytes.value])
        remaining -= read_bytes.value
    return b"".join(chunks)


def _write_all(handle: int, data: bytes) -> None:
    """Write all bytes to a Win32 Named Pipe handle in 64 KiB chunks and flush."""
    view = memoryview(data)
    offset = 0
    total = len(data)
    while offset < total:
        chunk = bytes(view[offset : offset + PIPE_BUFFER_SIZE])
        written = wintypes.DWORD(0)
        ok = _kernel32.WriteFile(
            handle, chunk, len(chunk), ctypes.byref(written), None
        )
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, f"WriteFile failed (WinError {err})")
        offset += written.value
    _kernel32.FlushFileBuffers(handle)


def send_json_message(handle: int, payload: dict[str, Any]) -> None:
    """Serialize ``payload`` as a 4-byte big-endian length-prefixed UTF-8 JSON frame.

    Using explicit length-prefix framing over byte-mode pipes avoids the
    fixed-buffer truncation issues of message-mode pipes when Entra ID JWTs
    are large (e.g. users in many security groups).
    """
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_MESSAGE_BYTES:
        raise ValueError(f"IPC message too large: {len(body)} bytes")
    frame = struct.pack(">I", len(body)) + body
    _write_all(handle, frame)


def recv_json_message(handle: int) -> dict[str, Any]:
    """Read and validate one length-prefixed JSON object frame from the pipe."""
    header = _read_exact(handle, 4)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_MESSAGE_BYTES:
        raise ValueError(f"Invalid IPC frame length: {length}")
    body = _read_exact(handle, length)
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("IPC payload must be a JSON object")
    return data


# ---------------------------------------------------------------------------
# Client side (called by SYSTEM proxy service or same-user CLI)
# ---------------------------------------------------------------------------
def call_user_agent_pipe(
    prefix: str,
    expected_user_sid: str,
    request: dict[str, Any],
    wait_timeout_ms: int = 5000,
) -> dict[str, Any]:
    """Send a JSON request to ``expected_user_sid``'s Named Pipe and verify server SID."""
    name = pipe_name_for_sid(prefix, expected_user_sid)
    deadline = time.monotonic() + (wait_timeout_ms / 1000.0)
    handle = INVALID_HANDLE_VALUE

    while True:
        handle = _kernel32.CreateFileW(
            name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            None,
        )
        if handle != INVALID_HANDLE_VALUE:
            break

        err = ctypes.get_last_error()
        if err == ERROR_FILE_NOT_FOUND:
            raise PipeNotAvailableError(
                f"Auth agent pipe not found for SID {expected_user_sid}"
            )
        if err == ERROR_PIPE_BUSY:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise PipeNotAvailableError(
                    f"Timed out waiting for busy auth agent pipe ({expected_user_sid})"
                )
            _kernel32.WaitNamedPipeW(name, min(remaining_ms, 1000))
            continue
        raise OSError(err, f"CreateFileW failed for {name} (WinError {err})")

    try:
        # CRITICAL: Verify the server end of the pipe belongs to expected_user_sid
        # to defeat pipe-squatting attacks on multi-user Terminal Servers.
        server_pid = wintypes.ULONG(0)
        if not _kernel32.GetNamedPipeServerProcessId(handle, ctypes.byref(server_pid)):
            err = ctypes.get_last_error()
            raise PipeSecurityError(
                f"GetNamedPipeServerProcessId failed (WinError {err})"
            )
        try:
            server_identity = get_process_identity(int(server_pid.value))
        except SecurityLookupError as exc:
            raise PipeSecurityError(
                f"Cannot verify pipe server PID {server_pid.value}: {exc}"
            ) from exc

        if server_identity.sid != expected_user_sid:
            raise PipeSecurityError(
                f"Pipe server SID mismatch! Expected {expected_user_sid}, "
                f"got {server_identity.sid} (PID {server_identity.pid})"
            )

        send_json_message(handle, request)
        return recv_json_message(handle)
    finally:
        _kernel32.CloseHandle(handle)


# ---------------------------------------------------------------------------
# Server side (runs inside each user's desktop session)
# ---------------------------------------------------------------------------
RequestHandler = Callable[[dict[str, Any], ProcessIdentity], dict[str, Any]]


class UserNamedPipeServer:
    """Multi-threaded per-user Named Pipe server with strict SDDL & client SID checks."""

    def __init__(
        self,
        prefix: str,
        handler: RequestHandler,
        max_instances: int = 16,
        sddl_override: str | None = None,
    ) -> None:
        self.identity = get_current_process_identity()
        self.pipe_name = pipe_name_for_sid(prefix, self.identity.sid)
        self.sddl = sddl_override or build_pipe_sddl(self.identity.sid)
        self._handler = handler
        self._max_instances = max_instances
        self._allowed_client_sids = frozenset({SYSTEM_SID, self.identity.sid})
        self._stop_event = threading.Event()
        self._executor = ThreadPoolExecutor(
            max_workers=max_instances, thread_name_prefix="pipe-worker"
        )
        self._first_instance_created = False
        self._accept_thread: threading.Thread | None = None

    def _create_instance(self, first: bool) -> int:
        """Create one Named Pipe server instance protected by our SDDL DACL.

        ``first=True`` sets ``FILE_FLAG_FIRST_PIPE_INSTANCE`` so startup fails
        fast if another process already owns this user's pipe name. Subsequent
        instances omit that flag (standard Win32 multi-instance pipe pattern)
        while enforcing the exact same SDDL DACL and ``PIPE_REJECT_REMOTE_CLIENTS``.
        """
        open_mode = PIPE_ACCESS_DUPLEX
        if first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS

        with SecurityDescriptor(self.sddl) as sa:
            handle = _kernel32.CreateNamedPipeW(
                self.pipe_name,
                open_mode,
                pipe_mode,
                self._max_instances,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                ctypes.byref(sa),
            )
        if handle == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(
                err,
                f"CreateNamedPipeW failed for {self.pipe_name} (WinError {err}). "
                "Is another instance of the agent already running for this user?",
            )
        return int(handle)

    def start_background(self) -> None:
        """Create the first pipe instance synchronously (fail-fast) and start accept loop."""
        first_handle = self._create_instance(first=True)
        self._first_instance_created = True
        self._accept_thread = threading.Thread(
            target=self._serve_loop,
            args=(first_handle,),
            name="pipe-accept",
            daemon=True,
        )
        self._accept_thread.start()

    def serve_forever(self) -> None:
        first_handle = self._create_instance(first=True)
        self._first_instance_created = True
        self._serve_loop(first_handle)

    def stop(self) -> None:
        self._stop_event.set()
        # Wake the blocking ConnectNamedPipe call with a benign self-connection.
        try:
            h = _kernel32.CreateFileW(
                self.pipe_name,
                GENERIC_READ | GENERIC_WRITE,
                0,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                None,
            )
            if h != INVALID_HANDLE_VALUE:
                _kernel32.CloseHandle(h)
        except OSError as exc:
            logger.debug("Ignoring shutdown wake-up pipe error: %s", exc)
        if self._accept_thread and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=3.0)
        self._executor.shutdown(wait=False)

    def _serve_loop(self, initial_handle: int) -> None:
        """Accept incoming pipe clients and dispatch each to a worker thread."""
        handle = initial_handle
        while not self._stop_event.is_set():
            connected = _kernel32.ConnectNamedPipe(handle, None)
            if not connected:
                err = ctypes.get_last_error()
                if err != ERROR_PIPE_CONNECTED:
                    _kernel32.CloseHandle(handle)
                    if self._stop_event.is_set():
                        return
                    logger.warning("ConnectNamedPipe failed (WinError %s)", err)
                    handle = self._create_instance(first=False)
                    continue

            if self._stop_event.is_set():
                _kernel32.DisconnectNamedPipe(handle)
                _kernel32.CloseHandle(handle)
                return

            # Hand this client handle to a worker thread and immediately create
            # a fresh listening instance so concurrent requests don't block.
            client_handle = handle
            self._executor.submit(self._handle_client, client_handle)

            if self._stop_event.is_set():
                return
            try:
                handle = self._create_instance(first=False)
            except OSError as exc:
                logger.error("Failed creating next pipe instance: %s", exc)
                time.sleep(0.1)
                if self._stop_event.is_set():
                    return
                handle = self._create_instance(first=False)

    def _handle_client(self, handle: int) -> None:
        """Authenticate one connected pipe client, process one JSON request, and disconnect."""
        try:
            client_pid = wintypes.ULONG(0)
            if not _kernel32.GetNamedPipeClientProcessId(
                handle, ctypes.byref(client_pid)
            ):
                err = ctypes.get_last_error()
                logger.warning("GetNamedPipeClientProcessId failed (WinError %s)", err)
                return

            try:
                client_identity = get_process_identity(int(client_pid.value))
            except SecurityLookupError as exc:
                # Our protected SDDL DACL is D:P(A;;GA;;;SY)(A;;GA;;;<USER_SID>),
                # so the kernel only admits SYSTEM or this user. An unprivileged
                # user cannot OpenProcess(SYSTEM) (WinError 5), so verify the
                # peer is in Session 0 (Windows Services session).
                sess = wintypes.DWORD(0xFFFFFFFF)
                in_session_0 = bool(
                    _kernel32.ProcessIdToSessionId(
                        int(client_pid.value), ctypes.byref(sess)
                    )
                    and sess.value == 0
                )
                if "WinError 5" in str(exc) and in_session_0:
                    client_identity = ProcessIdentity(
                        pid=int(client_pid.value),
                        sid=SYSTEM_SID,
                        username="NT AUTHORITY\\SYSTEM",
                        session_id=0,
                        creation_time=0,
                    )
                else:
                    logger.warning("Rejecting unverified pipe client: %s", exc)
                    return

            if client_identity.sid not in self._allowed_client_sids:
                logger.warning(
                    "Rejecting unauthorized pipe client SID %s (PID %s)",
                    client_identity.sid,
                    client_identity.pid,
                )
                return

            try:
                request = recv_json_message(handle)
            except (EOFError, OSError):
                # Likely a shutdown wake-up probe or client disconnect.
                return

            try:
                response = self._handler(request, client_identity)
            except Exception as exc:
                logger.exception("Pipe handler error")
                response = {"ok": False, "error": str(exc), "error_code": "internal_error"}

            try:
                send_json_message(handle, response)
            except OSError as exc:
                logger.debug("Client disconnected before response write: %s", exc)
        finally:
            _kernel32.DisconnectNamedPipe(handle)
            _kernel32.CloseHandle(handle)
