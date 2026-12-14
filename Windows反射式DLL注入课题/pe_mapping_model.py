"""Pure-Python PE layout and relocation model; never executes mapped bytes.

Usage: python pe_mapping_model.py sample.dll [--delta 0x100000]
This teaching model copies PE sections into a bytearray and applies common
HIGHLOW/DIR64 base relocations. It performs no import loading, TLS callbacks,
memory protection changes, or entry-point invocation.
"""

import argparse
import json
import pathlib
import struct

from pe_inspect import PEError, PEFile


MAX_IMAGE_SIZE = 256 * 1024 * 1024


def map_image(pe):
    if not 0 < pe.size_of_image <= MAX_IMAGE_SIZE:
        raise PEError("image size outside model limit")
    if pe.size_of_headers > len(pe.data) or pe.size_of_headers > pe.size_of_image:
        raise PEError("invalid header size")
    image = bytearray(pe.size_of_image)
    image[:pe.size_of_headers] = pe.data[:pe.size_of_headers]
    for section in pe.sections:
        rva = section["rva"]
        raw_offset = section["raw_offset"]
        raw_size = section["raw_size"]
        virtual_span = max(section["virtual_size"], raw_size)
        if rva + virtual_span > len(image) or raw_offset + raw_size > len(pe.data):
            raise PEError(f"section {section['name']} exceeds file or image")
        image[rva:rva + raw_size] = pe.data[raw_offset:raw_offset + raw_size]
    return image


def apply_relocations(pe, image, delta):
    rva, size = pe.directory(5)
    if not rva or not size:
        if delta:
            raise PEError("no base relocation directory for nonzero delta")
        return {"patched": 0, "absolute_padding": 0, "samples": []}
    if rva + size > len(image):
        raise PEError("relocation directory exceeds image")
    cursor = 0
    patched = 0
    padding = 0
    samples = []
    while cursor < size:
        if cursor + 8 > size:
            raise PEError("truncated relocation block")
        page, block_size = struct.unpack_from("<II", image, rva + cursor)
        if block_size < 8 or block_size % 2 or cursor + block_size > size:
            raise PEError("invalid relocation block")
        for i in range((block_size - 8) // 2):
            entry = struct.unpack_from("<H", image, rva + cursor + 8 + 2 * i)[0]
            kind = entry >> 12
            target = page + (entry & 0xFFF)
            if kind == 0:
                padding += 1
                continue
            if kind == 3 and not pe.is_64bit:
                fmt, width = "<I", 4
            elif kind == 10 and pe.is_64bit:
                fmt, width = "<Q", 8
            else:
                raise PEError(f"unsupported relocation type {kind} for this PE format")
            if target + width > len(image):
                raise PEError("relocation target exceeds image")
            before = struct.unpack_from(fmt, image, target)[0]
            after = (before + delta) & ((1 << (width * 8)) - 1)
            struct.pack_into(fmt, image, target, after)
            patched += 1
            if len(samples) < 5:
                samples.append({"rva": f"0x{target:X}", "before": f"0x{before:X}", "after": f"0x{after:X}"})
        cursor += block_size
    return {"patched": patched, "absolute_padding": padding, "samples": samples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=pathlib.Path)
    parser.add_argument("--delta", type=lambda x: int(x, 0), default=0x100000)
    args = parser.parse_args()
    try:
        pe = PEFile(args.path.read_bytes())
        image = map_image(pe)
        result = apply_relocations(pe, image, args.delta)
    except (OSError, PEError) as exc:
        parser.exit(1, f"mapping model failed: {exc}\n")
    print(json.dumps({
        "file": str(args.path.resolve()),
        "preferred_base": f"0x{pe.image_base:X}",
        "modeled_base": f"0x{pe.image_base + args.delta:X}",
        "image_bytes": len(image),
        "sections_copied": len(pe.sections),
        "relocations": result,
        "entry_executed": False,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
