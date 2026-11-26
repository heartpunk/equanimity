"""Concrete dictionary layouts used by the inventory and CFG wire formats."""
from collections.abc import Callable, Mapping, Sequence
from typing import NotRequired, TypedDict


class Instruction(TypedDict):
    address: int
    size: int
    bytes: str
    mnemonic: str
    op_str: str


class Block(TypedDict):
    address: int
    size: int
    instructions: list[Instruction]
    successors: list[int]


class Root(TypedDict):
    address: int
    size: int
    symbol: str
    code_ranges: NotRequired[list[tuple[int, int]]]
    image_sha256: NotRequired[str]
    object_path: NotRequired[str]


class IndirectSite(TypedDict):
    address: int
    bytes: str
    operand: str


class Inventory(TypedDict):
    arch: str
    bits: int
    pic: bool
    schema: int
    call_graph: dict[str, dict[str, int]]
    image_sha256: str
    indirect_jumps: dict[str, list[IndirectSite]]
    primitive_boundaries: dict[str, int]
    roots: dict[str, Root]
    open_transfers: NotRequired[bool]


class RawCall(TypedDict):
    address: int
    block: int
    target: int | None


class Call(TypedDict):
    address: int
    kind: str
    name: str
    target: int | None


class Coverage(TypedDict):
    scope: str
    status: str
    unresolved_indirect_sites: list[int]
    discovery: str


class RootCFG(Root):
    blocks: list[Block]
    calls: list[Call]
    extraction_coverage: Coverage


class RecoveredJump(TypedDict):
    address: int
    targets: list[int]


class Graph(TypedDict):
    schema: int
    call_graph: dict[str, dict[str, int]]
    image_sha256: str
    indirect_jumps: dict[str, list[RecoveredJump]]
    roots: dict[str, RootCFG]


Ranges = Mapping[str, Sequence[tuple[int, int]]]
Hints = Callable[[list[Instruction]], tuple[int, ...]]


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


class ObjectRecord(TypedDict):
    path: str
    sha256: str
    mapped_base: int
    linked_base: int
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
