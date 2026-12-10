"""Windows user-scoped DPAPI encryption via ctypes (CryptProtectData).

Data encrypted with ``protect_bytes`` can only be decrypted by the same
Windows user account (``CRYPTPROTECT_LOCAL_MACHINE`` is intentionally NOT set).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys

if sys.platform != "win32":
    raise OSError("azure_ai_gatekeeper.dpapi requires Windows.")

CRYPTPROTECT_UI_FORBIDDEN = 0x01


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    wintypes.LPCWSTR,
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
_crypt32.CryptProtectData.restype = wintypes.BOOL

_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    ctypes.POINTER(wintypes.LPWSTR),
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL

_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p


def _make_blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    blob = DATA_BLOB(len(data), buf)
    return blob, buf


def protect_bytes(plaintext: bytes, entropy: bytes | None = None) -> bytes:
    """Encrypt bytes using user-scoped Windows DPAPI."""
    in_blob, _in_buf = _make_blob(plaintext)
    out_blob = DATA_BLOB()

    ent_ptr = None
    _ent_buf = None
    if entropy:
        ent_blob, _ent_buf = _make_blob(entropy)
        ent_ptr = ctypes.byref(ent_blob)

    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "AzureAIGatekeeperTokenCache",
        ent_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(f"CryptProtectData failed (WinError {err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def unprotect_bytes(ciphertext: bytes, entropy: bytes | None = None) -> bytes:
    """Decrypt bytes previously encrypted by the same Windows user via DPAPI."""
    in_blob, _in_buf = _make_blob(ciphertext)
    out_blob = DATA_BLOB()
    desc = wintypes.LPWSTR()

    ent_ptr = None
    _ent_buf = None
    if entropy:
        ent_blob, _ent_buf = _make_blob(entropy)
        ent_ptr = ctypes.byref(ent_blob)

    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(desc),
        ent_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(f"CryptUnprotectData failed (WinError {err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if desc.value:
            _kernel32.LocalFree(desc)
        _kernel32.LocalFree(out_blob.pbData)
