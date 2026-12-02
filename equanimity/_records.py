"""Concrete dictionary layouts for loaded images."""
from typing import TypedDict


class Segment(TypedDict):
    address: int
    size: int
    readable: bool
    writable: bool
    executable: bool
    bytes: str


class UndefinedBytes(TypedDict):
    address: int
    size: int
    reason: str


class SkippedRelocation(UndefinedBytes):
    linked_address: int
    elf_type: int
    name: str
    section: str
    symbol_index: int
    resolved: bool


class RelocationRecord(TypedDict):
    address: int
    symbol: str | None
    resolved: bool
    target: int | None


class FunctionSymbol(TypedDict):
    offset: int
    size: int
    names: list[str]


class ObjectRecord(TypedDict):
    path: str
    sha256: str
    mapped_base: int
    linked_base: int
    function_symbols: list[FunctionSymbol]
    segments: list[Segment]
    relocations: list[RelocationRecord]
    undefined_bytes: list[UndefinedBytes]
    skipped_relocations: list[SkippedRelocation]


class LoadedImage(TypedDict):
    schema: str
    objects: list[ObjectRecord]
    initialization_only: bool
    unresolved_relocations_are_open: bool
    undefined_bytes_override_segment_bytes: bool
