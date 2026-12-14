"""Read-only triage of executable private memory in one Windows process.

Usage: python memory_region_scanner.py <pid>
The output is an investigation lead, not a malware verdict.
"""

import argparse
import ctypes
import json
import sys
from ctypes import wintypes


if sys.platform != "win32":
    raise SystemExit("This example requires Windows.")


SIZE_T = ctypes.c_size_t
ULONG_PTR = ctypes.c_size_t


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", SIZE_T),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ] if ctypes.sizeof(ctypes.c_void_p) == 8 else [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", SIZE_T),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION), SIZE_T,
]
kernel32.VirtualQueryEx.restype = SIZE_T
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
    SIZE_T, ctypes.POINTER(SIZE_T),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
EXECUTABLE = {0x10, 0x20, 0x40, 0x80}


def pe_header_at_start(process, address, region_size):
    """Check a small prefix only; a missing header does not clear a region."""
    length = min(region_size, 4096)
    if length < 0x40:
        return False
    buffer = ctypes.create_string_buffer(length)
    received = SIZE_T()
    if not kernel32.ReadProcessMemory(
        process, ctypes.c_void_p(address), buffer, length, ctypes.byref(received)
    ):
        return False
    data = buffer.raw[:received.value]
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    return pe_offset <= len(data) - 4 and data[pe_offset:pe_offset + 4] == b"PE\0\0"


def scan(pid):
    process = kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
    )
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        address = 0
        for _ in range(1_000_000):
            info = MEMORY_BASIC_INFORMATION()
            got = kernel32.VirtualQueryEx(
                process, ctypes.c_void_p(address), ctypes.byref(info), ctypes.sizeof(info)
            )
            if not got:
                error = ctypes.get_last_error()
                if error == 87:  # Address above the user-mode range.
                    break
                raise ctypes.WinError(error)
            base = int(info.BaseAddress or 0)
            size = int(info.RegionSize)
            if size == 0 or base + size <= address:
                raise RuntimeError("Unexpected virtual memory region layout")
            protection = info.Protect & 0xFF
            if (
                info.State == MEM_COMMIT
                and info.Type == MEM_PRIVATE
                and protection in EXECUTABLE
                and not info.Protect & (PAGE_GUARD | PAGE_NOACCESS)
            ):
                yield {
                    "pid": pid,
                    "base": f"0x{base:016X}",
                    "bytes": size,
                    "protection": f"0x{info.Protect:X}",
                    "pe_header_at_region_start": pe_header_at_start(process, base, size),
                }
            address = base + size
        else:
            raise RuntimeError("Region iteration limit reached")
    finally:
        kernel32.CloseHandle(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int, help="PID of a process you may inspect")
    args = parser.parse_args()
    if args.pid <= 0:
        parser.error("pid must be positive")
    try:
        for finding in scan(args.pid):
            print(json.dumps(finding, ensure_ascii=False))
    except (OSError, RuntimeError) as exc:
        parser.exit(1, f"scan failed: {exc}\n")


if __name__ == "__main__":
    main()
