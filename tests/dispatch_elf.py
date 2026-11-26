from __future__ import annotations

from pathlib import Path
import struct

BASE = 0x400000
ENTRY = BASE + 0x1000
EXTERNAL = 0x70000000


def write_fixture(path: Path, relative: bool=False, sized: bool=True, shared: bool=False, table_before: bool=False, prefixed: bool=False) -> tuple[bytes, list[int], int, int]:
    table_offset = 0x800 if table_before else 0x1100
    table = BASE + table_offset
    lea = b'\x48\x8d\x15' + struct.pack('<i', table - (ENTRY + 7))
    dispatch = (b'\x48\x63\x04\xba\x48\x01\xd0\xff\xe0' if relative else b'\xff\x24\xfa')
    if prefixed:
        dispatch = b"\x3e" + dispatch
    prefix = lea + dispatch
    first = ENTRY + len(prefix)
    second = first + (1 if shared else 6)
    code = prefix + b'\xb8\x11\x00\x00\x00\xc3\xb8\x22\x00\x00\x00\xc3'
    if shared:
        code = prefix + b'\x90\xb8\x22\x00\x00\x00\xc3'
    targets = [first, EXTERNAL, second, first]
    data = b''.join(struct.pack('<i' if relative else '<Q', target - table if relative else target) for target in targets)
    strings = b'\0dispatch\0dispatch_table\0'
    symbols = bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 1, ENTRY, len(code))
    symbols += struct.pack('<IBBHQQ', 10, 0x11, 0, 2, table, len(data) if sized else 0)
    names = b'\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0'
    symoff = 0x1200
    stroff = symoff + len(symbols)
    nameoff = stroff + len(strings)
    shoff = (nameoff + len(names) + 7) & ~7
    raw = bytearray(shoff + 6 * 64)
    raw[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9), 2, 62, 1, ENTRY, 64, shoff, 0, 64, 56, 1, 64, 6, 5)
    raw[64:120] = struct.pack('<IIQQQQQQ', 1, 5, 0, BASE, BASE, 0x1100 + len(data), 0x1100 + len(data), 0x1000)
    raw[0x1000:0x1000 + len(code)] = code
    raw[table_offset:table_offset + len(data)] = data
    raw[symoff:symoff + len(symbols)] = symbols
    raw[stroff:stroff + len(strings)] = strings
    raw[nameoff:nameoff + len(names)] = names
    sections = [(1, 1, 6, ENTRY, 0x1000, len(code), 0, 0, 16, 0), (7, 1, 2, table, table_offset, len(data), 0, 0, 8, 0), (15, 2, 0, 0, symoff, len(symbols), 4, 1, 8, 24), (23, 3, 0, 0, stroff, len(strings), 0, 0, 1, 0), (31, 3, 0, 0, nameoff, len(names), 0, 0, 1, 0)]
    for index, section in enumerate(sections, 1):
        raw[shoff + index * 64:shoff + (index + 1) * 64] = struct.pack('<IIQQQQIIQQ', *section)
    path.write_bytes(raw)
    sizes = [7, 4, 3, 2, 5, 1, 5, 1] if relative else [7, 3, 5, 1, 5, 1]
    if prefixed:
        sizes[1] += 1
    if shared:
        sizes = sizes[:-4] + [1, 5, 1]
    return code, sizes, first, second


