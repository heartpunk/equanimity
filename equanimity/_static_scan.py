"""Bounded instruction boundaries over a relocated AMD64 image."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import pairwise

from angr import Project
from capstone import Cs

from ._records import LoadedImage


@dataclass(frozen=True, order=True)
class AddressRange:
    """Half-open range of mapped virtual addresses."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if (type(self.start) is not int or type(self.end) is not int
                or not 0 <= self.start < self.end <= 1 << 64):
            raise ValueError("invalid mapped address range")


def _ordered(ranges: tuple[AddressRange, ...]) -> tuple[AddressRange, ...]:
    ordered = tuple(sorted(ranges))
    if any(left.end > right.start for left, right in pairwise(ordered)):
        raise ValueError("overlapping address ranges")
    return ordered


@dataclass(frozen=True)
class StaticScanScope:
    """Scan mapped addresses, with each range lying in one executable segment.

    Each range start and the first byte after an exclusion are caller-supplied
    instruction anchors. Excluded bytes never reach the decoder.
    """

    ranges: tuple[AddressRange, ...]
    exclusions: tuple[AddressRange, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "ranges", _ordered(self.ranges))
        object.__setattr__(self, "exclusions", _ordered(self.exclusions))


@dataclass(frozen=True)
class StaticSite:
    """A decoded AMD64 long-mode site, independent of execution support."""

    address: int
    instruction_bytes: bytes
    mnemonic: str
    operands: str
    image_sha256: str
    mapped_base: int

    @property
    def size(self) -> int:
        return len(self.instruction_bytes)


@dataclass(frozen=True)
class StaticScan:
    """Address-ordered sites and gaps in the requested intervals.

    An unresolved byte marks where the next instruction boundary could not
    be established. The remaining included bytes before the next anchor are
    unexamined.
    """

    sites: tuple[StaticSite, ...]
    unresolved: tuple[AddressRange, ...]
    unexamined: tuple[AddressRange, ...]


@dataclass(frozen=True)
class _ExecutableSegment:
    start: int
    end: int
    image_sha256: str
    mapped_base: int


@dataclass(frozen=True)
class _ExecutableImage:
    segments: tuple[_ExecutableSegment, ...]
    undefined: tuple[AddressRange, ...]

    @classmethod
    def from_snapshot(cls, snapshot: LoadedImage) -> _ExecutableImage:
        segments = tuple(sorted((
            _ExecutableSegment(segment["address"], segment["address"] + segment["size"],
                               obj["sha256"], obj["mapped_base"])
            for obj in snapshot["objects"] for segment in obj["segments"]
            if segment["executable"] and segment["size"]
        ), key=lambda segment: segment.start))
        if any(left.end > right.start for left, right in pairwise(segments)):
            raise ValueError("overlapping executable segments")
        return cls(segments, tuple(sorted(
            AddressRange(record["address"], record["address"] + record["size"])
            for obj in snapshot["objects"] for record in obj["undefined_bytes"] if record["size"]
        )))

    def segment(self, start: int, end: int) -> _ExecutableSegment:
        for segment in self.segments:
            if segment.start <= start < end <= segment.end:
                return segment
        raise ValueError("range must lie in one executable image segment")

    def known_end(self, start: int, end: int) -> int:
        for gap in self.undefined:
            if gap.end > start:
                return min(end, max(start, gap.start))
        return end


def _decode(decoder: Cs, segment: _ExecutableSegment, address: int, code: bytes) -> StaticSite | None:
    if not code:
        return None
    instruction = next(decoder.disasm(code, address, count=1), None)
    if instruction is None:
        return None
    raw = bytes(instruction.bytes)
    if (instruction.address != address or not 1 <= instruction.size <= len(code)
            or raw != code[:instruction.size]):
        raise RuntimeError("decoder returned inconsistent instruction boundaries")
    return StaticSite(address, raw, instruction.mnemonic, instruction.op_str,
                      segment.image_sha256, segment.mapped_base)


def _included(span: AddressRange, exclusions: tuple[AddressRange, ...]) -> Iterator[tuple[int, int]]:
    start = span.start
    for excluded in exclusions:
        if excluded.end <= start:
            continue
        if excluded.start >= span.end:
            break
        if start < excluded.start:
            yield start, excluded.start
        start = excluded.end
    if start < span.end:
        yield start, span.end


def _scan(project: Project, executable: _ExecutableImage, scope: StaticScanScope) -> StaticScan:
    sites: list[StaticSite] = []
    unresolved: list[AddressRange] = []
    unexamined: list[AddressRange] = []
    decoder = project.arch.capstone
    for span in scope.ranges:
        segment = executable.segment(span.start, span.end)
        for start, end in _included(span, scope.exclusions):
            known_end = executable.known_end(start, end)
            code = project.loader.memory.load(start, known_end - start) if known_end > start else b""
            cursor = start
            while cursor < end:
                offset = cursor - start
                site = _decode(decoder, segment, cursor, code[offset:offset + 15])
                if site is None:
                    unresolved.append(AddressRange(cursor, cursor + 1))
                    if cursor + 1 < end:
                        unexamined.append(AddressRange(cursor + 1, end))
                    break
                sites.append(site)
                cursor += site.size
    return StaticScan(tuple(sites), tuple(unresolved), tuple(unexamined))


def _decode_at(project: Project, executable: _ExecutableImage, address: int) -> StaticSite | None:
    segment = executable.segment(address, address + 1)
    end = executable.known_end(address, min(address + 15, segment.end))
    if end == address:
        return None
    return _decode(project.arch.capstone, segment, address, project.loader.memory.load(address, end - address))
