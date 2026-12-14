"""Benign local memory fixture for testing memory_region_scanner.py.

Allocates one page in THIS process, writes MZ/PE markers, then marks it
read/execute. No DLL is loaded, no code is run, and no other process is touched.
Press Enter to release the page and exit.
"""

import ctypes
import os
import sys
from ctypes import wintypes


def main():
    if sys.platform != "win32":
        raise SystemExit("Windows required")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    kernel32.VirtualProtect.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    kernel32.VirtualProtect.restype = wintypes.BOOL
    kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    kernel32.VirtualFree.restype = wintypes.BOOL

    page = kernel32.VirtualAlloc(None, 4096, 0x1000 | 0x2000, 0x04)
    if not page:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        marker = bytearray(4096)
        marker[:2] = b"MZ"
        marker[0x3C:0x40] = (0x80).to_bytes(4, "little")
        marker[0x80:0x84] = b"PE\0\0"
        ctypes.memmove(page, bytes(marker), len(marker))
        old = wintypes.DWORD()
        if not kernel32.VirtualProtect(page, 4096, 0x20, ctypes.byref(old)):
            raise ctypes.WinError(ctypes.get_last_error())
        print(f"PID={os.getpid()} ADDRESS=0x{page:X}", flush=True)
        input("Press Enter to exit: ")
    finally:
        kernel32.VirtualFree(page, 0, 0x8000)


if __name__ == "__main__":
    main()
