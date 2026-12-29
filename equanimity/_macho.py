"""Thin Mach-O load commands, section boundaries and CLE bundle support."""
from __future__ import annotations

import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cle.backends.macho.binding import MachOPointerRelocation, MachOSymbolRelocation
from cle.backends.macho.macho import MachO as MachO
from cle.backends.macho.structs import dyld_chained_fixups_header
from cle.backends.macho.macho_enums import LoadCommands as LC, MachoFiletype as MH

MAGIC = b"\xcf\xfa\xed\xfe"
_DYLIBS = {LC.LC_LOAD_DYLIB, LC.LC_LOAD_WEAK_DYLIB, LC.LC_LOAD_UPWARD_DYLIB,
           LC.LC_REEXPORT_DYLIB, LC.LC_LAZY_LOAD_DYLIB}


def commands(path: Path) -> Iterator[tuple[int, bytes]]:
    """Use the full install names. CLE's deps list drops directory components."""
    with path.open("rb") as stream:
        header = stream.read(32)
        if len(header) != 32 or header[:4] != MAGIC:
            raise ValueError("expected a thin little-endian Mach-O 64 image")
        filetype, count, size = struct.unpack_from("<III", header, 12)
        if filetype not in (MH.MH_EXECUTE, MH.MH_DYLIB, MH.MH_BUNDLE):
            raise ValueError("unsupported Mach-O image type")
        if size > path.stat().st_size - 32:
            raise ValueError("truncated Mach-O commands")
        data = stream.read(size)
    start = 0
    for _ in range(count):
        if start + 8 > len(data):
            raise ValueError("truncated Mach-O command")
        kind, length = struct.unpack_from("<II", data, start)
        if length < 8 or length % 8 or start + length > len(data):
            raise ValueError("invalid Mach-O command size")
        yield kind, data[start:start + length]
        start += length
    if start != len(data):
        raise ValueError("Mach-O command count mismatch")


def dependencies(path: Path) -> tuple[str | None, tuple[str, ...], str | None]:
    names = []
    identity = interpreter = None
    for kind, cmd in commands(path):
        if kind not in _DYLIBS and kind not in (LC.LC_ID_DYLIB, LC.LC_LOAD_DYLINKER):
            continue
        minimum = 12 if kind == LC.LC_LOAD_DYLINKER else 24
        if len(cmd) < minimum:
            raise ValueError("short Mach-O load command")
        offset, = struct.unpack_from("<I", cmd, 8)
        if offset < minimum or cmd.find(b"\0", offset) <= offset:
            raise ValueError("invalid Mach-O dependency name")
        name = cmd[offset:cmd.index(b"\0", offset)].decode()
        if kind == LC.LC_ID_DYLIB:
            identity = name
        elif kind == LC.LC_LOAD_DYLINKER:
            interpreter = name
        else:
            names.append(name)
    return identity, tuple(names), interpreter


class DarwinImage(MachO):
    """Let CLE map a standalone bundle with the base policy of a root dylib.

    Both have relative segments and no program entry. Only CLE's header
    dispatch sees MH_DYLIB. The input bytes, including the mapped header,
    stay intact. No claim is made about a host process or dyld interposition.
    """
    _bundle = False

    def _unpack(self, fmt: str, fp: Any, offset: int, size: int) -> tuple[Any, ...]:
        values = super()._unpack(fmt, fp, offset, size)
        if offset == 0 and fmt == "7I" and values[3] == MH.MH_BUNDLE:
            self._bundle = True
            return (*values[:3], MH.MH_DYLIB, *values[4:])
        return values

    def _parse_load_commands(self, lc_offset: int) -> None:
        if self._bundle:
            self.filetype = MH.MH_BUNDLE
        self.open_pointers: dict[int, str] = {}
        super()._parse_load_commands(lc_offset)  # type: ignore[no-untyped-call]
        # CLE omits LC_LOAD_UPWARD_DYLIB and LC_LAZY_LOAD_DYLIB.
        # dyld ordinals count these too, in load-command order.
        _, libraries, _ = dependencies(Path(self.binary))
        self.imported_libraries[1:] = libraries
        self.deps[:] = [name.rsplit("/", 1)[-1] for name in libraries]
        for segment in self.segments:
            if not segment.filesize and segment.memsize and segment.segname != "__PAGEZERO":
                self.memory.add_backer(segment.vaddr - self.linked_base, bytes(segment.memsize))

    def _parse_dyld_chained_fixups(self) -> None:
        # CLE's 64-bit traversal uses a four-byte stride and its arm64e
        # bind24 record lacks the ordinal field. Restrict this alternative
        # to the user-space arm64e layouts in <mach-o/fixup-chains.h>.
        if self.arch.name != "AARCH64" or (self.cpusubtype or 0) & 0xffffff != 2:
            super()._parse_dyld_chained_fixups()  # type: ignore[no-untyped-call]
            return
        offset = self._dyld_chained_fixups_offset
        if offset is None:
            raise ValueError("missing arm64e fixup table")
        header = self._get_struct(dyld_chained_fixups_header, offset)
        if header.fixups_version or header.symbols_format or header.imports_format not in (1, 2):
            raise ValueError("unsupported arm64e chained import table")
        self._parse_dyld_imports(header)  # type: ignore[no-untyped-call]
        raw = Path(self.binary).read_bytes()
        starts = offset + header.starts_offset
        count, = struct.unpack_from("<I", raw, starts)
        if count > len(self.segments):
            raise ValueError("chained starts exceed segment count")
        for i, segment in enumerate(list(self.segments)[:count]):
            delta, = struct.unpack_from("<I", raw, starts + 4 * (i + 1))
            if not delta:
                continue
            for slot, word, mode in _arm_slots(raw, starts + delta, segment, self.linked_base):
                auth = bool(word >> 63)
                if auth:
                    self.open_pointers[slot] = "pointer-authentication"
                if word & (1 << 62):
                    ordinal = word & (0xffffff if mode == 12 else 0xffff)
                    symbol = self._dyld_imports[ordinal]
                    if not auth and (word >> 32) & 0x7ffff:
                        self.open_pointers[slot] = "bind-addend"
                    if header.imports_format == 2:
                        addend, = struct.unpack_from("<i", raw, offset + header.imports_offset + ordinal * 8 + 4)
                        if addend:
                            self.open_pointers[slot] = "bind-addend"
                    self.relocs.append(MachOSymbolRelocation(self, symbol, slot, None))
                    symbol.bind_xrefs.append(self.linked_base + slot)
                else:
                    # Only the target is recorded for an authenticated
                    # rebase. Its actual eight bytes stay undefined.
                    target = word & 0xffffffff if auth else (
                        (word & ((1 << 43) - 1)) | (((word >> 43) & 255) << 56))
                    if not auth and mode == 1:
                        target -= self.linked_base
                    self.relocs.append(MachOPointerRelocation(self, slot, target))


def _arm_slots(raw: bytes, start: int, segment: Any, base: int) -> Iterator[tuple[int, int, int]]:
    """Visit each 8-byte userland chain slot once, within its declared page."""
    size, page, mode, rva, _, count = struct.unpack_from("<IHHQIH", raw, start)
    if (page not in (4096, 16384) or mode not in (1, 9, 12) or rva != segment.vaddr - base
            or size < 22 + count * 2 or start + size > len(raw)):
        raise ValueError("unsupported arm64e chained starts")
    for i in range(count):
        cursor, = struct.unpack_from("<H", raw, start + 22 + i * 2)
        if cursor == 0xffff:
            continue
        while True:
            pos = page * i + cursor
            if cursor % 8 or cursor + 8 > page or pos + 8 > segment.filesize:
                raise ValueError("invalid arm64e page chain")
            word, = struct.unpack_from("<Q", raw, segment.offset + pos)
            yield rva + pos, word, mode
            stride = ((word >> 51) & 0x7ff) * 8
            if not stride:
                break
            cursor += stride


def is_macho(path: Path) -> bool:
    with path.open("rb") as stream:
        return stream.read(4) == MAGIC


def code_ranges(obj: MachO) -> list[tuple[int, int]]:
    """Separate instruction selection from page permissions and retain holes."""
    ranges = sorted((s.min_addr, s.min_addr + s.memsize) for s in obj.sections
                    if s.memsize and s.is_executable)
    path = Path(obj.binary)
    for kind, cmd in commands(path):
        if kind != LC.LC_DATA_IN_CODE:
            continue
        offset, size = struct.unpack_from("<II", cmd, 8)
        if size % 8 or offset + size > path.stat().st_size:
            raise ValueError("invalid Mach-O data-in-code extent")
        with path.open("rb") as stream:
            stream.seek(offset)
            entries = stream.read(size)
        for file_offset, length, _ in struct.iter_unpack("<IHH", entries):
            start = obj.offset_to_addr(file_offset)
            if start is None or not length:
                raise ValueError("invalid Mach-O data-in-code entry")
            end = start + length
            if not any(a <= start < end <= b for a, b in ranges):
                raise ValueError("data-in-code entry outside an instruction section")
            ranges = [(lo, hi) for a, b in ranges
                      for lo, hi in ((a, min(start, b)), (max(a, end), b)) if lo < hi]
    return ranges
