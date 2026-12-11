"""Windows kernel security primitives via pure ctypes (x64-safe).

Provides:
- TCP loopback 4-tuple -> owning PID lookup via ``GetExtendedTcpTable``
  for both IPv4 (``AF_INET``) and IPv6 (``AF_INET6``), together with the
  timestamp Windows keeps for the client's socket (the time it was bound,
  which is the connect time unless the client bound the socket beforehand).
- A PID-reuse check: the owning process must be alive and must have been
  created no later than that timestamp.
- PID -> Windows User SID, account name (``DOMAIN\\user``), Terminal Services
  Session ID, and process creation timestamp.
- Current process SID / username lookup.
- SDDL security descriptor construction for per-user Named Pipes.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import os
import socket
import sys

if sys.platform != "win32":
    raise OSError("azure_ai_gatekeeper.win_security requires Windows.")

# ---------------------------------------------------------------------------
# Win32 constants
# ---------------------------------------------------------------------------
AF_INET = 2
AF_INET6 = 23
# The OWNER_MODULE table carries the same owner PID as OWNER_PID plus the
# socket's bind timestamp, which the PID-reuse check needs.
TCP_TABLE_OWNER_MODULE_CONNECTIONS = 7
TCPIP_OWNING_MODULE_SIZE = 16
MIB_TCP_STATE_ESTAB = 5

ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
NO_ERROR = 0

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TokenUser = 1
SDDL_REVISION_1 = 1

SYSTEM_SID = "S-1-5-18"
LOCAL_SERVICE_SID = "S-1-5-19"
NETWORK_SERVICE_SID = "S-1-5-20"
WELL_KNOWN_SERVICE_SIDS = frozenset({SYSTEM_SID, LOCAL_SERVICE_SID, NETWORK_SERVICE_SID})

# ---------------------------------------------------------------------------
# Win32 structures
# ---------------------------------------------------------------------------
class MIB_TCPROW_OWNER_MODULE(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
        ("liCreateTimestamp", ctypes.c_longlong),
        ("OwningModuleInfo", ctypes.c_ulonglong * TCPIP_OWNING_MODULE_SIZE),
    ]


class MIB_TCP6ROW_OWNER_MODULE(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
        ("liCreateTimestamp", ctypes.c_longlong),
        ("OwningModuleInfo", ctypes.c_ulonglong * TCPIP_OWNING_MODULE_SIZE),
    ]


# The table is ``DWORD dwNumEntries`` followed by the rows; the rows hold 64-bit
# members, so the first one starts at the next 8-byte boundary.
_TCP_TABLE_ROWS_OFFSET = 8


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [
        ("User", SID_AND_ATTRIBUTES),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


# ---------------------------------------------------------------------------
# Win32 DLL bindings (explicit argtypes/restype for 64-bit pointer safety)
# ---------------------------------------------------------------------------
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
    wintypes.ULONG,
    ctypes.c_int,
    wintypes.ULONG,
]
_iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE

_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL

_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p

_kernel32.ProcessIdToSessionId.argtypes = [
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_kernel32.ProcessIdToSessionId.restype = wintypes.BOOL

_kernel32.GetProcessTimes.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetProcessTimes.restype = wintypes.BOOL

_advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
]
_advapi32.OpenProcessToken.restype = wintypes.BOOL

_advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.GetTokenInformation.restype = wintypes.BOOL

_advapi32.ConvertSidToStringSidW.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.LPWSTR),
]
_advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

_advapi32.LookupAccountSidW.argtypes = [
    wintypes.LPCWSTR,
    ctypes.c_void_p,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.LookupAccountSidW.restype = wintypes.BOOL

_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wintypes.ULONG),
]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# Data types & exceptions
# ---------------------------------------------------------------------------
class SecurityLookupError(PermissionError):
    """Raised when a local peer's Windows identity cannot be verified.

    ``win32_error`` carries the Win32 error code of the failing call when there
    is one, so callers never have to parse the message text.
    """

    def __init__(self, message: str, win32_error: int | None = None) -> None:
        super().__init__(message)
        self.win32_error = win32_error


@dataclass(frozen=True)
class TcpClientConnection:
    """Owner PID of the client end of a loopback connection and its socket timestamp.

    ``created_at`` is what the TCP table reports as ``liCreateTimestamp``: the
    time the client's socket was bound. For an ordinary client that is the
    moment it connected; a socket bound ahead of time reports its bind time.
    Either way the socket cannot be older than the process that made it.
    """

    pid: int
    created_at: int  # FILETIME (100 ns ticks since 1601), 0 if Windows did not report it


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    sid: str
    username: str
    session_id: int
    creation_time: int

    @property
    def is_service_account(self) -> bool:
        return self.sid in WELL_KNOWN_SERVICE_SIDS


# ---------------------------------------------------------------------------
# Process -> Windows SID / Session / Username
# ---------------------------------------------------------------------------
def get_process_identity(pid: int) -> ProcessIdentity:
    """Resolve a live Windows PID to its Windows SID, username, and session ID.

    Fails closed (raises ``SecurityLookupError``) if the process cannot be
    opened or its token cannot be queried (for example, when a non-admin
    process inspects another user's PID), if it has already exited, or if its
    creation time cannot be read (the PID-reuse check depends on it).
    """
    if pid <= 0:
        raise SecurityLookupError(f"Invalid PID: {pid}")

    h_proc = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h_proc:
        err = ctypes.get_last_error()
        raise SecurityLookupError(
            f"OpenProcess failed for PID {pid} (WinError {err})", win32_error=err
        )

    try:
        # Process creation time: compared with the connection's socket timestamp by
        # ``verify_connection_owner`` so a reused PID is never mistaken for the
        # process that opened the connection. While this handle is open the PID
        # cannot be reused, so everything read below describes one process.
        ft_create, ft_exit, ft_kernel, ft_user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not _kernel32.GetProcessTimes(
            h_proc,
            ctypes.byref(ft_create),
            ctypes.byref(ft_exit),
            ctypes.byref(ft_kernel),
            ctypes.byref(ft_user),
        ):
            err = ctypes.get_last_error()
            raise SecurityLookupError(
                f"GetProcessTimes failed for PID {pid} (WinError {err})", win32_error=err
            )
        creation_time = (ft_create.dwHighDateTime << 32) | ft_create.dwLowDateTime
        if creation_time <= 0:
            raise SecurityLookupError(f"No creation time available for PID {pid}")
        if ft_exit.dwHighDateTime or ft_exit.dwLowDateTime:
            raise SecurityLookupError(f"Process {pid} has already exited")

        h_token = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(h_proc, TOKEN_QUERY, ctypes.byref(h_token)):
            err = ctypes.get_last_error()
            raise SecurityLookupError(
                f"OpenProcessToken failed for PID {pid} (WinError {err})", win32_error=err
            )

        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(
                h_token, TokenUser, None, 0, ctypes.byref(needed)
            )
            if needed.value == 0:
                err = ctypes.get_last_error()
                raise SecurityLookupError(
                    f"GetTokenInformation size query failed for PID {pid} (WinError {err})",
                    win32_error=err,
                )

            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                h_token, TokenUser, buf, needed.value, ctypes.byref(needed)
            ):
                err = ctypes.get_last_error()
                raise SecurityLookupError(
                    f"GetTokenInformation failed for PID {pid} (WinError {err})",
                    win32_error=err,
                )

            token_user = TOKEN_USER.from_buffer(buf)
            sid_ptr = token_user.User.Sid
            sid_str = _sid_ptr_to_string(sid_ptr)
            username = _lookup_account_name(sid_ptr) or sid_str
        finally:
            _kernel32.CloseHandle(h_token)

        session_id = wintypes.DWORD(0)
        if not _kernel32.ProcessIdToSessionId(pid, ctypes.byref(session_id)):
            session_id_val = -1
        else:
            session_id_val = int(session_id.value)

        return ProcessIdentity(
            pid=pid,
            sid=sid_str,
            username=username,
            session_id=session_id_val,
            creation_time=creation_time,
        )
    finally:
        _kernel32.CloseHandle(h_proc)


def get_current_process_identity() -> ProcessIdentity:
    """Return the Windows SID, username, and session ID of the current process."""
    return get_process_identity(os.getpid())


def _sid_ptr_to_string(sid_ptr: int) -> str:
    """Convert a native Win32 PSID pointer to its canonical S-1-... string.

    Memory allocated by ``ConvertSidToStringSidW`` is always freed via
    ``LocalFree`` in the ``finally`` block.
    """
    lpwstr = wintypes.LPWSTR()
    if not _advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(lpwstr)):
        err = ctypes.get_last_error()
        raise SecurityLookupError(f"ConvertSidToStringSidW failed (WinError {err})")
    try:
        return str(lpwstr.value)
    finally:
        _kernel32.LocalFree(lpwstr)


def _lookup_account_name(sid_ptr: int) -> str:
    """Resolve a Win32 PSID pointer to ``DOMAIN\\AccountName`` (best-effort).

    Uses the standard two-call Win32 pattern: first call queries required UTF-16
    buffer sizes, second call populates the account and domain buffers.
    Returns an empty string if the SID cannot be mapped (e.g. offline DC).
    """
    name_len = wintypes.DWORD(0)
    domain_len = wintypes.DWORD(0)
    sid_type = wintypes.DWORD(0)
    _advapi32.LookupAccountSidW(
        None,
        sid_ptr,
        None,
        ctypes.byref(name_len),
        None,
        ctypes.byref(domain_len),
        ctypes.byref(sid_type),
    )
    if name_len.value == 0:
        return ""
    name_buf = ctypes.create_unicode_buffer(name_len.value)
    domain_buf = ctypes.create_unicode_buffer(max(1, domain_len.value))
    if not _advapi32.LookupAccountSidW(
        None,
        sid_ptr,
        name_buf,
        ctypes.byref(name_len),
        domain_buf,
        ctypes.byref(domain_len),
        ctypes.byref(sid_type),
    ):
        return ""
    if domain_buf.value:
        return f"{domain_buf.value}\\{name_buf.value}"
    return name_buf.value


# ---------------------------------------------------------------------------
# TCP loopback connection -> owning client PID
# ---------------------------------------------------------------------------
def _get_extended_tcp_table(family: int) -> bytes:
    """Snapshot the Windows kernel TCP connection table with owning PIDs.

    Calls ``GetExtendedTcpTable(..., TCP_TABLE_OWNER_MODULE_CONNECTIONS)`` with
    retries because the kernel table can grow between the size query and the
    data copy under heavy concurrency.
    """
    size = wintypes.DWORD(0)
    res = _iphlpapi.GetExtendedTcpTable(
        None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_MODULE_CONNECTIONS, 0
    )
    if res != ERROR_INSUFFICIENT_BUFFER and res != NO_ERROR:
        raise SecurityLookupError(
            f"GetExtendedTcpTable size query failed (code {res})", win32_error=int(res)
        )
    # Allocate extra headroom because connections may be added between calls.
    for _ in range(4):
        alloc = max(size.value + 4096, 8192)
        buf = ctypes.create_string_buffer(alloc)
        size = wintypes.DWORD(alloc)
        res = _iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_MODULE_CONNECTIONS, 0
        )
        if res == NO_ERROR:
            return buf.raw[: size.value]
        if res != ERROR_INSUFFICIENT_BUFFER:
            raise SecurityLookupError(
                f"GetExtendedTcpTable failed (code {res})", win32_error=int(res)
            )
    raise SecurityLookupError("GetExtendedTcpTable buffer retry limit exceeded")


def _normalize_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Normalize a socket address string, stripping IPv6 scope IDs and unwrapping ::ffff: IPv4."""
    # Strip IPv6 scope ID if present (e.g. "::1%0")
    clean = addr.split("%", 1)[0]
    ip = ipaddress.ip_address(clean)
    # Unwrap IPv4-mapped IPv6 addresses (::ffff:127.0.0.1 -> 127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def lookup_tcp_client_connection(
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
) -> TcpClientConnection:
    """Find the owner of the client side of an established loopback TCP socket.

    On a TCP connection ``client_ip:client_port -> server_ip:server_port``,
    Windows records two entries in the TCP table:
      1. The server's socket: Local=server, Remote=client, OwningPid=proxy_pid
      2. The client's socket: Local=client, Remote=server, OwningPid=harness_pid

    We look up entry #2 where ``state == MIB_TCP_STATE_ESTAB`` and return its
    owner PID together with the timestamp Windows reports for that socket (its
    bind time; see ``TcpClientConnection``).
    """
    c_ip = _normalize_ip(client_ip)
    s_ip = _normalize_ip(server_ip)

    if not c_ip.is_loopback or not s_ip.is_loopback:
        raise SecurityLookupError(
            f"Refusing non-loopback connection: {c_ip}:{client_port} -> {s_ip}:{server_port}"
        )

    if isinstance(c_ip, ipaddress.IPv4Address) and isinstance(s_ip, ipaddress.IPv4Address):
        raw = _get_extended_tcp_table(AF_INET)
        if len(raw) < 4:
            raise SecurityLookupError("Empty IPv4 TCP table")
        num_entries = int.from_bytes(raw[:4], "little")
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_MODULE)
        want_local = int.from_bytes(c_ip.packed, "little")
        want_remote = int.from_bytes(s_ip.packed, "little")

        offset = _TCP_TABLE_ROWS_OFFSET
        for _ in range(num_entries):
            if offset + row_size > len(raw):
                break
            row = MIB_TCPROW_OWNER_MODULE.from_buffer_copy(raw, offset)
            offset += row_size
            if row.dwState != MIB_TCP_STATE_ESTAB:
                continue
            if (
                row.dwLocalAddr == want_local
                and row.dwRemoteAddr == want_remote
                and socket.ntohs(row.dwLocalPort & 0xFFFF) == client_port
                and socket.ntohs(row.dwRemotePort & 0xFFFF) == server_port
            ):
                return TcpClientConnection(
                    pid=int(row.dwOwningPid), created_at=int(row.liCreateTimestamp)
                )

    elif isinstance(c_ip, ipaddress.IPv6Address) and isinstance(s_ip, ipaddress.IPv6Address):
        raw = _get_extended_tcp_table(AF_INET6)
        if len(raw) < 4:
            raise SecurityLookupError("Empty IPv6 TCP table")
        num_entries = int.from_bytes(raw[:4], "little")
        row_size = ctypes.sizeof(MIB_TCP6ROW_OWNER_MODULE)
        want_local6 = c_ip.packed
        want_remote6 = s_ip.packed

        offset = _TCP_TABLE_ROWS_OFFSET
        for _ in range(num_entries):
            if offset + row_size > len(raw):
                break
            row6 = MIB_TCP6ROW_OWNER_MODULE.from_buffer_copy(raw, offset)
            offset += row_size
            if row6.dwState != MIB_TCP_STATE_ESTAB:
                continue
            if (
                bytes(row6.ucLocalAddr) == want_local6
                and bytes(row6.ucRemoteAddr) == want_remote6
                and socket.ntohs(row6.dwLocalPort & 0xFFFF) == client_port
                and socket.ntohs(row6.dwRemotePort & 0xFFFF) == server_port
            ):
                return TcpClientConnection(
                    pid=int(row6.dwOwningPid), created_at=int(row6.liCreateTimestamp)
                )

    raise SecurityLookupError(
        f"No established loopback TCP socket owner found for "
        f"{c_ip}:{client_port} -> {s_ip}:{server_port}"
    )


def lookup_tcp_client_pid(
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
) -> int:
    """Find the PID that owns the client side of an established loopback TCP socket."""
    return lookup_tcp_client_connection(client_ip, client_port, server_ip, server_port).pid


def verify_connection_owner(identity: ProcessIdentity, connection: TcpClientConnection) -> None:
    """Refuse an identity whose process cannot be the one that opened the connection.

    The TCP table names the owner by PID only, and Windows reuses PIDs. The
    table's timestamp is the time the client's socket was bound (at connect
    time, or earlier if the client bound it first). A process can only have
    bound a socket after the process itself started, so an owner that is
    younger than its connection's socket is a different process that was later
    given the same PID. Fails closed when either timestamp is missing, or when
    the PID no longer matches.

    Both timestamps are wall-clock times. If the system clock is set backward,
    sockets bound afterwards can carry a time earlier than the start of a
    process that has been running since before the change; such a client is
    refused until the clock has passed its start time again.
    """
    if identity.pid != connection.pid:
        raise SecurityLookupError(
            f"Connection owner PID {connection.pid} does not match resolved PID {identity.pid}"
        )
    if identity.creation_time <= 0:
        raise SecurityLookupError(f"No creation time available for PID {identity.pid}")
    if connection.created_at <= 0:
        raise SecurityLookupError(
            f"Windows reported no creation time for the connection owned by PID {identity.pid}"
        )
    if identity.creation_time > connection.created_at:
        raise SecurityLookupError(
            f"PID {identity.pid} was created after the socket of the connection it is listed "
            "as owning (the PID was reused); refusing to attribute the connection to it"
        )


def resolve_socket_peer_identity(sock: socket.socket) -> ProcessIdentity:
    """Resolve the Windows user identity of the local process connected to ``sock``.

    The owner PID is read from the TCP table, the process is identified, and
    the pair is then checked for PID reuse by ``verify_connection_owner``.
    """
    peer = sock.getpeername()
    local = sock.getsockname()
    client_ip, client_port = peer[0], peer[1]
    server_ip, server_port = local[0], local[1]
    connection = lookup_tcp_client_connection(client_ip, client_port, server_ip, server_port)
    identity = get_process_identity(connection.pid)
    verify_connection_owner(identity, connection)
    return identity


# ---------------------------------------------------------------------------
# SDDL helper for Named Pipe ACLs
# ---------------------------------------------------------------------------
def build_pipe_sddl(user_sid: str) -> str:
    """Build a protected DACL allowing ONLY SYSTEM and ``user_sid``."""
    if not user_sid.startswith("S-1-"):
        raise ValueError(f"Invalid Windows SID: {user_sid!r}")
    return f"D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})"


class SecurityDescriptor:
    """Context manager holding a Win32 SECURITY_ATTRIBUTES allocated via SDDL."""

    def __init__(self, sddl: str) -> None:
        self._sddl = sddl
        self._sd_ptr = ctypes.c_void_p()
        self.attributes = SECURITY_ATTRIBUTES()

    def __enter__(self) -> SECURITY_ATTRIBUTES:
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            self._sddl,
            SDDL_REVISION_1,
            ctypes.byref(self._sd_ptr),
            None,
        ):
            err = ctypes.get_last_error()
            raise OSError(
                f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed "
                f"for {self._sddl!r} (WinError {err})"
            )
        self.attributes.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        self.attributes.lpSecurityDescriptor = self._sd_ptr.value
        self.attributes.bInheritHandle = False
        return self.attributes

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._sd_ptr.value:
            _kernel32.LocalFree(self._sd_ptr)
            self._sd_ptr = ctypes.c_void_p()
