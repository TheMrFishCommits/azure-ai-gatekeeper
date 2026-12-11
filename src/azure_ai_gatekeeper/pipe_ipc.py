"""Mutually authenticated Windows Named Pipe IPC (length-prefixed JSON).

Security properties enforced by the Windows kernel:
1. Per-user pipe name: ``\\\\.\\pipe\\<prefix>-<USER_SID>``
2. Protected SDDL DACL: ``D:P(A;;GA;;;SY)(A;;GA;;;<USER_SID>)``
3. First instance created with ``FILE_FLAG_FIRST_PIPE_INSTANCE`` so the agent
   fails fast, instead of sharing the name, if another process already holds
   it. (That process can still keep the real agent from starting; it cannot
   obtain tokens, because of check 5.)
4. Client (SYSTEM proxy service) opens the pipe with
   ``SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`` so the unprivileged user
   pipe server can NEVER impersonate SYSTEM.
5. Client calls ``GetNamedPipeServerProcessId`` and verifies the pipe server
   belongs to ``expected_user_sid`` (prevents pipe-squatting attacks).
6. Server calls ``GetNamedPipeClientProcessId`` and verifies the connecting
   client is either ``NT AUTHORITY\\SYSTEM`` or ``own_user_sid``. A
   standard-user agent cannot open the SYSTEM service's process, so that
   client is recognised by elimination: the pipe carries the built-in access
   list, the open was refused with access-denied, and
   ``GetNamedPipeClientSessionId`` reports session 0.
7. Client I/O is overlapped and bounded by a deadline, so the SYSTEM service
   never waits indefinitely on a user's agent.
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
    ERROR_ACCESS_DENIED,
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
FILE_FLAG_OVERLAPPED = 0x40000000

ERROR_PIPE_CONNECTED = 535
ERROR_PIPE_BUSY = 231
ERROR_FILE_NOT_FOUND = 2
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232
ERROR_IO_PENDING = 997

WAIT_OBJECT_0 = 0x00000000

DEFAULT_IO_TIMEOUT_SECONDS = 180.0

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

_kernel32.GetNamedPipeClientSessionId.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.ULONG),
]
_kernel32.GetNamedPipeClientSessionId.restype = wintypes.BOOL


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


_kernel32.CreateEventW.argtypes = [
    ctypes.c_void_p,
    wintypes.BOOL,
    wintypes.BOOL,
    wintypes.LPCWSTR,
]
_kernel32.CreateEventW.restype = wintypes.HANDLE

_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.WaitForSingleObject.restype = wintypes.DWORD

_kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
_kernel32.CancelIoEx.restype = wintypes.BOOL

_kernel32.GetOverlappedResult.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
]
_kernel32.GetOverlappedResult.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# Exceptions & helpers
# ---------------------------------------------------------------------------
class PipeNotAvailableError(ConnectionError):
    """Raised when the user's session auth agent pipe is not running."""


class PipeSecurityError(PermissionError):
    """Raised when mutual SID verification on a Named Pipe fails."""


class PipeTimeoutError(TimeoutError):
    """Raised when the user's agent does not answer within the allowed time."""


def pipe_name_for_sid(prefix: str, user_sid: str) -> str:
    """Build the deterministic per-user Named Pipe path ``\\\\.\\pipe\\<prefix>-<SID>``."""
    safe_prefix = "".join(c for c in prefix if c.isalnum() or c in ("-", "_"))
    return rf"\\.\pipe\{safe_prefix}-{user_sid}"


def _overlapped_transfer(
    io_func: Any,
    handle: int,
    buf: Any,
    count: int,
    deadline: float,
) -> int:
    """Run one ``ReadFile``/``WriteFile`` on an overlapped handle, bounded by ``deadline``.

    If the deadline (a ``time.monotonic()`` value) passes first, the operation
    is cancelled and ``PipeTimeoutError`` is raised.
    """
    event = _kernel32.CreateEventW(None, True, False, None)
    if not event:
        err = ctypes.get_last_error()
        raise OSError(err, f"CreateEventW failed (WinError {err})")
    try:
        overlapped = OVERLAPPED()
        overlapped.hEvent = event
        transferred = wintypes.DWORD(0)
        if not io_func(handle, buf, count, None, ctypes.byref(overlapped)):
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                raise OSError(err, f"Named pipe I/O failed (WinError {err})")
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            if _kernel32.WaitForSingleObject(event, remaining_ms) != WAIT_OBJECT_0:
                _kernel32.CancelIoEx(handle, ctypes.byref(overlapped))
                # Wait for the cancellation to finish before the buffer and the
                # OVERLAPPED structure go out of scope.
                _kernel32.GetOverlappedResult(
                    handle, ctypes.byref(overlapped), ctypes.byref(transferred), True
                )
                raise PipeTimeoutError("Timed out waiting for the user auth agent")
        if not _kernel32.GetOverlappedResult(
            handle, ctypes.byref(overlapped), ctypes.byref(transferred), False
        ):
            err = ctypes.get_last_error()
            raise OSError(err, f"Named pipe I/O failed (WinError {err})")
        return int(transferred.value)
    finally:
        _kernel32.CloseHandle(event)


def _read_exact(handle: int, count: int, deadline: float | None = None) -> bytes:
    """Read exactly ``count`` bytes from a Win32 Named Pipe handle.

    With ``deadline=None`` the handle must be synchronous and the read blocks.
    With a deadline the handle must have been opened with ``FILE_FLAG_OVERLAPPED``.
    """
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        buf = ctypes.create_string_buffer(remaining)
        if deadline is not None:
            got = _overlapped_transfer(_kernel32.ReadFile, handle, buf, remaining, deadline)
        else:
            read_bytes = wintypes.DWORD(0)
            ok = _kernel32.ReadFile(
                handle, buf, remaining, ctypes.byref(read_bytes), None
            )
            if not ok:
                err = ctypes.get_last_error()
                raise OSError(err, f"ReadFile failed (WinError {err})")
            got = int(read_bytes.value)
        if got == 0:
            raise EOFError("Named pipe closed before message completed")
        chunks.append(buf.raw[:got])
        remaining -= got
    return b"".join(chunks)


def _write_all(handle: int, data: bytes, deadline: float | None = None) -> None:
    """Write all bytes to a Win32 Named Pipe handle in 64 KiB chunks.

    Synchronous handles (``deadline=None``) are flushed afterwards. Overlapped
    handles are not: flushing a pipe waits for the peer without any time limit.
    """
    view = memoryview(data)
    offset = 0
    total = len(data)
    while offset < total:
        chunk = bytes(view[offset : offset + PIPE_BUFFER_SIZE])
        if deadline is not None:
            done = _overlapped_transfer(_kernel32.WriteFile, handle, chunk, len(chunk), deadline)
            if done == 0:
                raise OSError("Named pipe accepted no data")
        else:
            written = wintypes.DWORD(0)
            ok = _kernel32.WriteFile(
                handle, chunk, len(chunk), ctypes.byref(written), None
            )
            if not ok:
                err = ctypes.get_last_error()
                raise OSError(err, f"WriteFile failed (WinError {err})")
            done = int(written.value)
        offset += done
    if deadline is None:
        _kernel32.FlushFileBuffers(handle)


def send_json_message(
    handle: int, payload: dict[str, Any], deadline: float | None = None
) -> None:
    """Serialize ``payload`` as a 4-byte big-endian length-prefixed UTF-8 JSON frame.

    Using explicit length-prefix framing over byte-mode pipes avoids the
    fixed-buffer truncation issues of message-mode pipes when Entra ID JWTs
    are large (e.g. users in many security groups).
    """
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_MESSAGE_BYTES:
        raise ValueError(f"IPC message too large: {len(body)} bytes")
    frame = struct.pack(">I", len(body)) + body
    _write_all(handle, frame, deadline)


def recv_json_message(handle: int, deadline: float | None = None) -> dict[str, Any]:
    """Read and validate one length-prefixed JSON object frame from the pipe."""
    header = _read_exact(handle, 4, deadline)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > MAX_MESSAGE_BYTES:
        raise ValueError(f"Invalid IPC frame length: {length}")
    body = _read_exact(handle, length, deadline)
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("IPC payload must be a JSON object")
    return data


def get_pipe_client_session_id(handle: int) -> int | None:
    """Return the Windows session of the client connected to a server pipe handle.

    The answer comes from the pipe connection itself, so it needs no access to
    the client process. Returns None when Windows cannot say (fail closed).
    """
    session = wintypes.ULONG(0xFFFFFFFF)
    if not _kernel32.GetNamedPipeClientSessionId(handle, ctypes.byref(session)):
        return None
    return int(session.value)


# ---------------------------------------------------------------------------
# Client side (called by SYSTEM proxy service or same-user CLI)
# ---------------------------------------------------------------------------
def call_user_agent_pipe(
    prefix: str,
    expected_user_sid: str,
    request: dict[str, Any],
    wait_timeout_ms: int = 5000,
    io_timeout_seconds: float = DEFAULT_IO_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Send a JSON request to ``expected_user_sid``'s Named Pipe and verify server SID.

    ``wait_timeout_ms`` bounds the wait for a free pipe instance.
    ``io_timeout_seconds`` bounds the whole request/response exchange once
    connected; ``PipeTimeoutError`` is raised when the agent does not answer in time.
    """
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
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS | FILE_FLAG_OVERLAPPED,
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

        io_deadline = time.monotonic() + max(0.0, float(io_timeout_seconds))
        send_json_message(handle, request, io_deadline)
        return recv_json_message(handle, io_deadline)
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
        # True only when the pipe carries the built-in access list, which admits
        # nobody but SYSTEM and this user. ``_infer_system_client`` depends on it.
        self._dacl_admits_only_system_and_owner = not sddl_override
        self._handler = handler
        # One instance is always kept listening, so at least two are needed.
        max_instances = max(2, min(int(max_instances), 255))
        self._max_instances = max_instances
        # Connected clients being served. Kept below ``max_instances`` so that a
        # listening instance can always be created before a connection is handed over.
        self._client_slots = threading.Semaphore(max_instances - 1)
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
        # Lets stop(), called from another thread, see when this loop has gone.
        self._accept_thread = threading.current_thread()
        self._serve_loop(first_handle)

    def stop(self) -> None:
        self._stop_event.set()
        # Wake the blocking ConnectNamedPipe call with a benign self-connection.
        # Repeated until the accept loop has gone: a single attempt can arrive just
        # before the loop starts listening again and would then be missed.
        deadline = time.monotonic() + 3.0
        while True:
            self._wake_accept_loop()
            thread = self._accept_thread
            if thread is None or thread is threading.current_thread() or not thread.is_alive():
                break
            thread.join(timeout=0.05)
            if not thread.is_alive() or time.monotonic() >= deadline:
                break
        self._executor.shutdown(wait=False)

    def _wake_accept_loop(self) -> None:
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

    def _serve_loop(self, initial_handle: int) -> None:
        """Accept incoming pipe clients and dispatch each to a worker thread.

        The pipe must never have zero instances: its name would vanish, a caller
        would be told the agent is not running, and the name would be free for
        another process to take. So a connected instance is only handed to a
        worker (which closes it) after the next listening instance exists, and
        the number of clients being served stays below the instance limit so
        that creating that next instance cannot fail for lack of room.
        """
        handle = initial_handle
        connect_failures = 0
        replacements = 0
        while not self._stop_event.is_set():
            connected = _kernel32.ConnectNamedPipe(handle, None)
            if not connected:
                err = ctypes.get_last_error()
                if err != ERROR_PIPE_CONNECTED:
                    if self._stop_event.is_set():
                        break
                    # Typically a client that connected and left at once. Reset this
                    # instance and listen on it again; it is never closed first.
                    connect_failures += 1
                    if err == ERROR_NO_DATA and connect_failures < 50:
                        logger.debug("ConnectNamedPipe failed (WinError %s)", err)
                        _kernel32.DisconnectNamedPipe(handle)
                        time.sleep(0.01)
                        continue
                    # Anything else, or the same failure over and over, is not a
                    # client that left: say so, slow down, and replace the instance
                    # (the new one is created before the old one is closed).
                    replacements += 1
                    if replacements == 1 or replacements % 50 == 0:
                        logger.warning(
                            "ConnectNamedPipe failed %d time(s) in a row (WinError %s)",
                            connect_failures,
                            err,
                        )
                    self._stop_event.wait(min(1.0, 0.05 * replacements))
                    replacement = self._create_next_instance()
                    if replacement is None:  # stopping
                        break
                    _kernel32.DisconnectNamedPipe(handle)
                    _kernel32.CloseHandle(handle)
                    handle = replacement
                    continue
            connect_failures = 0
            replacements = 0

            if self._stop_event.is_set():
                _kernel32.DisconnectNamedPipe(handle)
                break

            # Wait for room among the clients being served. Until then this client
            # stays connected but unanswered, and further callers wait for a free
            # instance instead of failing.
            while not self._client_slots.acquire(timeout=0.1):
                if self._stop_event.is_set():
                    break
            else:
                next_handle = self._create_next_instance()
                if next_handle is None:  # stopping
                    self._client_slots.release()
                    _kernel32.DisconnectNamedPipe(handle)
                    break
                try:
                    self._executor.submit(self._serve_client, handle)
                except RuntimeError as exc:
                    if not self._stop_event.is_set():
                        # No thread could be started, but the client is queued and a
                        # worker that frees up will serve it and return its slot.
                        logger.error("Could not start a pipe worker: %s", exc)
                        handle = next_handle
                        continue
                    # The executor was shut down by stop(): nothing will serve it.
                    self._client_slots.release()
                    _kernel32.DisconnectNamedPipe(handle)
                    _kernel32.CloseHandle(handle)
                    handle = next_handle
                    break
                handle = next_handle
                continue
            _kernel32.DisconnectNamedPipe(handle)
            break

        _kernel32.CloseHandle(handle)

    def _create_next_instance(self) -> int | None:
        """Create another listening instance, retrying until it works or the server stops.

        The caller still holds a connected instance, which keeps the pipe name
        in existence for as long as this takes.
        """
        failures = 0
        while not self._stop_event.is_set():
            try:
                return self._create_instance(first=False)
            except OSError as exc:
                failures += 1
                if failures == 1:
                    logger.warning("Could not create the next pipe instance, retrying: %s", exc)
                elif failures % 30 == 0:
                    logger.error("Still unable to create a pipe instance: %s", exc)
                self._stop_event.wait(min(1.0, 0.05 * failures))
        return None

    def _serve_client(self, handle: int) -> None:
        try:
            self._handle_client(handle)
        finally:
            self._client_slots.release()

    def _infer_system_client(self, handle: int, lookup_error: SecurityLookupError) -> bool:
        """Decide whether a client this agent cannot inspect may be treated as SYSTEM.

        An unprivileged agent is refused when it tries to open the SYSTEM
        service's process, so the service can never be identified directly.
        It is accepted by elimination instead, and only when every step of
        that reasoning holds:

        * the pipe carries the built-in access list, so the kernel has already
          admitted nobody except SYSTEM and this user;
        * the lookup failed with access-denied specifically (this user's own
          processes can be opened, so the client is not one of them);
        * the client runs in session 0, where services live. The session is
          read from the pipe connection (``GetNamedPipeClientSessionId``),
          which needs no access to the client process.

        Anything else (a custom access list, a different error, an unknown
        session) is refused rather than guessed at.
        """
        if not self._dacl_admits_only_system_and_owner:
            return False
        if lookup_error.win32_error != ERROR_ACCESS_DENIED:
            return False
        return get_pipe_client_session_id(handle) == 0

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
                if self._infer_system_client(handle, exc):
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
