#!/usr/bin/env python3
"""Store/load the manifest signing passphrase using Windows DPAPI (CurrentUser).

The encrypted blob lives outside the repository at
%LOCALAPPDATA%\\desktop-app-releases\\passphrase.dpapi and can only be decrypted
by the same Windows user on the same machine.

Usage:
    python tools/passphrase_store.py store   # reads UPDATE_SIGNING_PASSPHRASE from env
    python tools/passphrase_store.py load    # prints passphrase to stdout (for shell use)
    python tools/passphrase_store.py verify  # confirms decryptability without printing secret
"""
import ctypes
import ctypes.wintypes as wt
import os
import sys

UI_FORBIDDEN = 0x1
DESCRIPTION = "desktop-app-releases signing passphrase"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _api():
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.c_wchar_p, ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wt.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        wt.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wt.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def store_path():
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise RuntimeError("LOCALAPPDATA is not set; Windows DPAPI store requires it")
    return os.path.join(local, "desktop-app-releases", "passphrase.dpapi")


def protect(data):
    crypt32, kernel32 = _api()
    buf = ctypes.create_string_buffer(data, len(data))
    inp = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    out = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(inp), DESCRIPTION, None, None, None, UI_FORBIDDEN, ctypes.byref(out)
    ):
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def unprotect(blob):
    crypt32, kernel32 = _api()
    buf = ctypes.create_string_buffer(blob, len(blob))
    inp = DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    out = DATA_BLOB()
    desc = ctypes.c_wchar_p()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(inp), ctypes.byref(desc), None, None, None, UI_FORBIDDEN,
        ctypes.byref(out)
    ):
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("store", "load", "verify"):
        sys.exit("usage: passphrase_store.py {store|load|verify}")
    action = sys.argv[1]
    path = store_path()
    if action == "store":
        secret = os.environ.get("UPDATE_SIGNING_PASSPHRASE")
        if not secret:
            sys.exit("UPDATE_SIGNING_PASSPHRASE is empty; refusing to store blank secret")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(protect(secret.encode("utf-8")))
        print("DPAPI_STORED:", path)
        return
    if not os.path.isfile(path):
        sys.exit("DPAPI store not found: " + path)
    with open(path, "rb") as f:
        secret = unprotect(f.read()).decode("utf-8")
    if action == "load":
        sys.stdout.write(secret)
    elif action == "verify":
        print("DPAPI_VERIFY_OK length=%d" % len(secret))


if __name__ == "__main__":
    main()
