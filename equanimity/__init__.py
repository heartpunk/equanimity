"""Checked AMD64 load, rooted discovery, and one-instruction semantics."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from threading import RLock
from typing import Literal, cast, overload
from types import MappingProxyType
from weakref import WeakKeyDictionary

import angr
from ayxg.expr import Declaration, TermSort, TypedExpr
from ayxg.z3 import expr_from_z3, typed_conversion_cache

from ._architecture import ArchitectureRecord, architecture_layout
from ._binary_inventory import InventoryPolicy, PinnedBinary, exact_symbol_inventory_policy
from ._debuginfod import Debuginfod
from ._cfgfast import MapRequest, MapImage, FastCFGRequest, CFGFastAnalysis
from ._projection import Coordinates
from .discovery import Address, Discovery, LoadedObjectIdentity, InstructionSite, RecoveredFunction, RecoveredBlock, Transfer
from ._cfg_blocks import instruction_index
from ._loaded_image import loaded_image_data
from ._profile import (
    AngrAttempt, At, AttemptFailed, CFGAnalysis, CFGRequest, DispatchHints, ExecuteLifted,
    FreshState, Load, LoadRequest, SelectVexEngine, Step, V0_RULES,
)
from ._state import canonical_declarations
from ._records import Inventory, LoadedImage, Graph
from ._state import InstructionOutcomeFamily
from .results import Catalog, Occurrence, Outcome, StepResult, Write
from .stages import Engine

__all__ = ["Equanimity", "LoadRequest", "Image", "InventoryPolicy", "exact_symbol_inventory_policy",
           "Debuginfod", "MapRequest", "LoadedImage", "FastImage", "FastEquanimity", "Address", "Discovery", "LoadedObjectIdentity",
           "InstructionSite", "RecoveredFunction", "RecoveredBlock", "Transfer", "Catalog", "Occurrence", "Outcome", "StepResult", "Write"]


@dataclass(frozen=True, eq=False)
class Image:
    manifest: Inventory
    declarations: tuple[Declaration, ...]
    architecture: ArchitectureRecord
    loaded_image: LoadedImage | None
    profile: str


@dataclass
class _Session:
    pinned: PinnedBinary
    catalog: Catalog | None = None
    sites: dict[int, Occurrence] | None = None


# The pinned Claripy/Z3 translator and the VEX warning logger are process-wide.
_backend_lock = RLock()


def _catalog(pinned: PinnedBinary, graph: Graph) -> Catalog:
    records = instruction_index(block for root in graph["roots"].values() for block in root["blocks"])
    owners: dict[int, set[str]] = {}
    for name, root in graph["roots"].items():
        for address in instruction_index(root["blocks"]):
            owners.setdefault(address, set()).add(name)
    primitives = set(pinned.manifest["primitive_boundaries"].values())
    if primitives.intersection(records):
        raise ValueError("decoded and primitive occurrences overlap")
    occurrences = []
    for index, address in enumerate(sorted(set(records) | primitives)):
        if address in primitives:
            continue
        row = records[address]
        raw = pinned.project.loader.memory.load(address, row["size"])
        if raw.hex() != row["bytes"]:
            raise ValueError(f"instruction bytes differ at {address:#x}")
        names = tuple(sorted(owners[address]))
        digest = graph["roots"][names[0]].get("image_sha256", graph["image_sha256"])
        occurrences.append(Occurrence(index, digest, address, row["bytes"],
                                      (row["mnemonic"] + " " + row["op_str"]).strip(), names))
    return Catalog(graph, tuple(occurrences))


def _result(family: InstructionOutcomeFamily, declarations: tuple[Declaration, ...]) -> StepResult:
    with typed_conversion_cache():
        outcomes = []
        for item in family.outcomes:
            updates = {d.name: (expr_from_z3(item.updates[d.name]) if d.name in item.updates
                                 else TypedExpr.var(d.name, d.sort)) for d in declarations}
            writes = tuple(Write(expr_from_z3(w.address), expr_from_z3(w.value), w.size,
                                 expr_from_z3(w.condition) if w.condition is not None else None)
                           for w in item.writes)
            outcomes.append(Outcome(item.outcome_id, expr_from_z3(item.guard), MappingProxyType(updates),
                                    expr_from_z3(item.target), item.target_value, item.jumpkind,
                                    item.fault_kind, writes))
        return StepResult(family.source, expr_from_z3(family.source_guard), tuple(outcomes))


def _declarations(project: angr.Project) -> tuple[Declaration, ...]:
    return tuple(
        Declaration(d.name, TermSort.array(cast(int, d.index_width), d.width)
                    if d.sort == "array" else TermSort.bv(d.width))
        for d in canonical_declarations(project.arch)
    )


class Equanimity:
    @staticmethod
    @overload
    def for_backend(backend: Literal["bullshit"]) -> Equanimity: ...
    @staticmethod
    @overload
    def for_backend(backend: Literal["cfgfast"]) -> FastEquanimity: ...
    @staticmethod
    def for_backend(backend: Literal["bullshit", "cfgfast"]) -> Equanimity | FastEquanimity:
        if backend == "cfgfast":
            return FastEquanimity()
        if backend == "bullshit":
            return Equanimity()
        raise ValueError(f"unknown CFG backend: {backend}")

    def __init__(self) -> None:
        self._engine = Engine((Load(), CFGAnalysis(), DispatchHints(), Step(), ExecuteLifted(),
                               AngrAttempt(), AttemptFailed(), FreshState(), SelectVexEngine()), V0_RULES)
        self._sessions: WeakKeyDictionary[Image, _Session] = WeakKeyDictionary()

    def load(self, request: LoadRequest) -> Image:
        with _backend_lock:
            expected = sha256(request.artifact.read_bytes()).hexdigest()
            pinned = self._engine.call(Load, request)
            if expected != pinned.manifest["image_sha256"]:
                raise ValueError("artifact changed while loading")
            declarations = _declarations(pinned.project)
            snapshot = None if request.provider_manifest else loaded_image_data(pinned.project)
            image = Image(deepcopy(pinned.manifest), declarations, architecture_layout(pinned.project.arch).to_data(),
                          snapshot, "equanimity-l0-amd64-cpl3-v1")
            self._sessions[image] = _Session(pinned)
            return image

    def _session(self, image: Image) -> _Session:
        if image not in self._sessions:
            raise ValueError("unknown image handle")
        return self._sessions[image]

    def _discover(self, session: _Session) -> Catalog:
        if session.catalog is None:
            graph = self._engine.call(CFGAnalysis, CFGRequest(session.pinned))
            catalog = _catalog(session.pinned, graph)
            session.sites = {o.static_occurrence_id: o for o in catalog.occurrences}
            session.catalog = catalog
        return session.catalog

    def cfg(self, image: Image) -> Catalog:
        with _backend_lock:
            catalog = self._discover(self._session(image))
            return Catalog(deepcopy(catalog.graph), catalog.occurrences)

    def step(self, image: Image, occurrence: Occurrence) -> StepResult:
        with _backend_lock:
            session = self._session(image)
            self._discover(session)
            assert session.sites is not None
            if type(occurrence) is not Occurrence or session.sites.get(occurrence.static_occurrence_id) != occurrence:
                raise ValueError("occurrence differs from the checked inventory")
            family = self._engine.call(Step, At(session.pinned.project, occurrence.canonical_address))
            return _result(family, image.declarations)

@dataclass(frozen=True, eq=False)
class FastImage:
    declarations: tuple[Declaration, ...]
    architecture: ArchitectureRecord
    loaded_image: LoadedImage


@dataclass
class _FastSession:
    project: angr.Project
    regions: tuple[tuple[int, int], ...]
    coordinates: Coordinates
    flow: Discovery | None = None


class FastEquanimity:
    def __init__(self) -> None:
        self._engine = Engine((MapImage(), CFGFastAnalysis(), Step(), ExecuteLifted(),
                               AngrAttempt(), AttemptFailed(), FreshState(), SelectVexEngine()), V0_RULES)
        self._sessions: WeakKeyDictionary[FastImage, _FastSession] = WeakKeyDictionary()

    def load(self, request: MapRequest) -> FastImage:
        with _backend_lock:
            project = self._engine.call(MapImage, request)
            regions = tuple((s.min_addr, s.max_addr + 1)
                            for obj in project.loader.all_elf_objects
                            for s in obj.segments if s.is_executable and s.memsize)
            image = FastImage(_declarations(project), architecture_layout(project.arch).to_data(),
                              loaded_image_data(project))
            self._sessions[image] = _FastSession(project, regions, Coordinates(image.loaded_image))
            return image

    def _session(self, image: FastImage) -> _FastSession:
        if image not in self._sessions:
            raise ValueError("unknown image handle")
        return self._sessions[image]

    def cfg(self, image: FastImage) -> Discovery:
        with _backend_lock:
            session = self._session(image)
            if session.flow is None:
                session.flow = self._engine.call(CFGFastAnalysis, FastCFGRequest(session.project, session.regions, session.coordinates))
            return session.flow

    def step(self, image: FastImage, pc: int) -> StepResult:
        with _backend_lock:
            family = self._engine.call(Step, At(self._session(image).project, pc))
            return _result(family, image.declarations)
