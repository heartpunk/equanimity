"""Immutable facts from a single recovery pass. Candidate destinations are partial."""
from dataclasses import dataclass
from typing import Literal

TransferKind = Literal["fallthrough", "branch", "call", "return", "unknown"]
Evidence = Literal["recovered", "candidate", "inferred_continuation", "open"]


@dataclass(frozen=True)
class LoadedObjectIdentity:
    sha256: str
    mapped_base: int


@dataclass(frozen=True)
class Address:
    mapped: int
    object: LoadedObjectIdentity | None
    linked: int | None


@dataclass(frozen=True)
class InstructionSite:
    pc: Address
    size: int
    mnemonic: str
    operands: str


@dataclass(frozen=True)
class Transfer:
    site: Address
    kind: TransferKind
    target: Address | None
    evidence: Evidence


@dataclass(frozen=True)
class RecoveredBlock:
    start: Address
    end: Address  # Exclusive, in the starting object's coordinates.
    sites: tuple[InstructionSite, ...]
    exits: tuple[Transfer, ...]


@dataclass(frozen=True)
class RecoveredFunction:
    entry: Address
    names: tuple[str, ...]
    blocks: tuple[RecoveredBlock, ...]


@dataclass(frozen=True, eq=False)
class Discovery:
    root: Address | None
    functions: tuple[RecoveredFunction, ...]
