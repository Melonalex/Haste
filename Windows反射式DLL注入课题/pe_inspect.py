"""Static, read-only PE inspection for a reflective-loading research lab.

Reads a PE file from disk and reports headers, sections, imports, base
relocations, and TLS metadata. It never loads or executes the file.
Usage: python pe_inspect.py sample.dll [--pretty]
"""

import argparse
import hashlib
import json
import pathlib
import struct


class PEError(ValueError):
    pass


class PEFile:
    def __init__(self, data: bytes):
        self.data = data
        self.sections = []
        self.directories = []
        self._parse_headers()

    def u16(self, offset):
        return self._unpack("<H", offset)[0]

    def u32(self, offset):
        return self._unpack("<I", offset)[0]

    def u64(self, offset):
        return self._unpack("<Q", offset)[0]

    def _unpack(self, fmt, offset):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(self.data):
            raise PEError(f"truncated PE at file offset 0x{offset:X}")
        return struct.unpack_from(fmt, self.data, offset)

    def _parse_headers(self):
        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise PEError("missing DOS MZ signature")
        pe = self.u32(0x3C)
        if self._unpack("<4s", pe)[0] != b"PE\0\0":
            raise PEError("missing PE signature")
        coff = pe + 4
        self.machine, section_count, _, _, _, opt_size, self.characteristics = (
            self._unpack("<HHIIIHH", coff)
        )
        if section_count > 96:
            raise PEError("unreasonable section count")
        opt = coff + 20
        magic = self.u16(opt)
        if magic == 0x20B:
            self.is_64bit = True
            min_opt = 112
            self.image_base = self.u64(opt + 24)
            dir_count_offset, dir_offset = 108, 112
        elif magic == 0x10B:
            self.is_64bit = False
            min_opt = 96
            self.image_base = self.u32(opt + 28)
            dir_count_offset, dir_offset = 92, 96
        else:
            raise PEError(f"unsupported optional-header magic 0x{magic:X}")
        if opt_size < min_opt or opt + opt_size > len(self.data):
            raise PEError("truncated optional header")
        self.entry_rva = self.u32(opt + 16)
        self.section_alignment = self.u32(opt + 32)
        self.file_alignment = self.u32(opt + 36)
        self.size_of_image = self.u32(opt + 56)
        self.size_of_headers = self.u32(opt + 60)
        count = min(self.u32(opt + dir_count_offset), (opt_size - dir_offset) // 8, 16)
        for i in range(count):
            self.directories.append(self._unpack("<II", opt + dir_offset + 8 * i))
        section_table = opt + opt_size
        for i in range(section_count):
            off = section_table + 40 * i
            raw_name = self._unpack("<8s", off)[0]
            virtual_size, rva, raw_size, raw_offset = self._unpack("<IIII", off + 8)
            flags = self.u32(off + 36)
            self.sections.append({
                "name": raw_name.split(b"\0", 1)[0].decode("ascii", "replace"),
                "rva": rva,
                "virtual_size": virtual_size,
                "raw_offset": raw_offset,
                "raw_size": raw_size,
                "flags": f"0x{flags:08X}",
            })

    def directory(self, index):
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def rva_to_file(self, rva, size=1):
        if rva < self.size_of_headers and rva + size <= min(self.size_of_headers, len(self.data)):
            return rva
        for section in self.sections:
            start = section["rva"]
            raw_size = section["raw_size"]
            delta = rva - start
            if 0 <= delta and delta + size <= raw_size:
                offset = section["raw_offset"] + delta
                if offset + size <= len(self.data):
                    return offset
        raise PEError(f"RVA 0x{rva:X} is not backed by file bytes")

    def c_string(self, rva, limit=512):
        offset = self.rva_to_file(rva)
        end = self.data.find(b"\0", offset, min(offset + limit, len(self.data)))
        if end < 0:
            raise PEError(f"unterminated string at RVA 0x{rva:X}")
        return self.data[offset:end].decode("ascii", "replace")

    def imports(self):
        rva, size = self.directory(1)
        if not rva or not size:
            return []
        result = []
        stride = 8 if self.is_64bit else 4
        ordinal_flag = 1 << (63 if self.is_64bit else 31)
        mask = ordinal_flag - 1
        for index in range(min(size // 20, 4096)):
            desc = self.rva_to_file(rva + index * 20, 20)
            original, _, _, name_rva, first = self._unpack("<IIIII", desc)
            if not any((original, name_rva, first)):
                break
            if not name_rva or not first:
                raise PEError("invalid import descriptor")
            names = []
            thunk_rva = original or first
            for j in range(65536):
                thunk = self.rva_to_file(thunk_rva + j * stride, stride)
                value = self.u64(thunk) if self.is_64bit else self.u32(thunk)
                if value == 0:
                    break
                if value & ordinal_flag:
                    names.append(f"#{value & 0xFFFF}")
                else:
                    self.rva_to_file(value & mask, 2)
                    names.append(self.c_string((value & mask) + 2))
            else:
                raise PEError("import thunk limit reached")
            result.append({"dll": self.c_string(name_rva), "symbols": names})
        else:
            raise PEError("import descriptor limit reached")
        return result

    def relocations(self):
        rva, size = self.directory(5)
        if not rva or not size:
            return {"blocks": 0, "entries_by_type": {}}
        cursor = 0
        blocks = 0
        counts = {}
        while cursor < size:
            page_rva = rva + cursor
            off = self.rva_to_file(page_rva, 8)
            _, block_size = self._unpack("<II", off)
            if block_size < 8 or block_size % 2 or cursor + block_size > size:
                raise PEError("invalid base relocation block")
            self.rva_to_file(page_rva, block_size)
            for index in range((block_size - 8) // 2):
                item = self.u16(off + 8 + index * 2)
                kind = str(item >> 12)
                counts[kind] = counts.get(kind, 0) + 1
            blocks += 1
            cursor += block_size
        return {"blocks": blocks, "entries_by_type": counts}

    def tls(self):
        rva, size = self.directory(9)
        if not rva or not size:
            return None
        minimum = 40 if self.is_64bit else 24
        off = self.rva_to_file(rva, minimum)
        if self.is_64bit:
            start, end, index, callbacks, zero_fill, _ = self._unpack("<QQQQII", off)
        else:
            start, end, index, callbacks, zero_fill, _ = self._unpack("<IIIIII", off)
        return {
            "template_start_va": f"0x{start:X}",
            "template_end_va": f"0x{end:X}",
            "index_va": f"0x{index:X}",
            "callbacks_va": f"0x{callbacks:X}",
            "zero_fill_bytes": zero_fill,
        }

    def report(self):
        return {
            "machine": f"0x{self.machine:04X}",
            "format": "PE32+" if self.is_64bit else "PE32",
            "is_dll": bool(self.characteristics & 0x2000),
            "image_base": f"0x{self.image_base:X}",
            "entry_rva": f"0x{self.entry_rva:X}",
            "size_of_image": self.size_of_image,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "sections": self.sections,
            "imports": self.imports(),
            "base_relocations": self.relocations(),
            "tls": self.tls(),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=pathlib.Path)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()
    try:
        data = args.path.read_bytes()
        report = PEFile(data).report()
    except (OSError, PEError) as exc:
        parser.exit(1, f"inspection failed: {exc}\n")
    report["path"] = str(args.path.resolve())
    report["sha256"] = hashlib.sha256(data).hexdigest()
    print(json.dumps(report, indent=2 if args.pretty else None, ensure_ascii=False))


if __name__ == "__main__":
    main()
