"""Checked AMD64 load, rooted discovery, and one-instruction semantics."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from threading import RLock
from typing import cast
from types import MappingProxyType
from weakref import WeakKeyDictionary

import angr
import z3
from ayxg.expr import Declaration, TermSort, TypedExpr
from ayxg.z3 import expr_from_z3, typed_conversion_cache

from ._architecture import ArchitectureRecord, architecture_layout
from ._binary_inventory import InventoryPolicy, PinnedBinary, exact_symbol_inventory_policy
from ._cfg_blocks import instruction_index
from ._errors import UnsupportedInstructionError
from ._static_scan import (AddressRange, StaticScanScope, StaticScan, StaticSite,
                           _ExecutableImage, _decode_at, _scan)
from ._loaded_image import loaded_image_data
from ._profile import (
    AngrAttempt, At, AttemptFailed, CFGAnalysis, CFGRequest, DispatchHints, ExecuteLifted,
    FreshState, Load, LoadRequest, PrepareVexBlock, SelectVexEngine, Step, V0_RULES,
)
from ._state import canonical_declarations
from ._records import Inventory, LoadedImage, Graph
from ._state import InstructionOutcomeFamily
from .results import Catalog, Occurrence, Outcome, StepResult
from .stages import Engine

__all__ = ["Equanimity", "LoadRequest", "Image", "InventoryPolicy", "exact_symbol_inventory_policy",
           "Catalog", "Occurrence", "Outcome", "StepResult", "AddressRange", "StaticScanScope",
           "StaticScan", "StaticSite", "UnsupportedInstructionError"]


@dataclass(frozen=True, eq=False)
class Image:
    manifest: Inventory | None
    declarations: tuple[Declaration, ...]
    architecture: ArchitectureRecord
    loaded_image: LoadedImage | None
    profile: str
    static_scan: StaticScan | None = None


@dataclass
class _Session:
    project: angr.Project
    pinned: PinnedBinary | None
    executable: _ExecutableImage | None = None
    static_sites: dict[int, StaticSite] | None = None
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


def _result(family: InstructionOutcomeFamily, declarations: tuple[Declaration, ...],
            *, simplify_updates: bool) -> StepResult:
    with typed_conversion_cache():
        outcomes = []
        for item in family.outcomes:
            changed = item.updates
            if simplify_updates:
                # Fold the constant-count rotate before AYXG's typed conversion.
                changed = {name: z3.simplify(value) for name, value in changed.items()}
            updates = {d.name: (expr_from_z3(changed[d.name]) if d.name in changed
                                 else TypedExpr.var(d.name, d.sort)) for d in declarations}
            outcomes.append(Outcome(item.outcome_id, expr_from_z3(item.guard), MappingProxyType(updates),
                                    expr_from_z3(item.target), item.target_value, item.jumpkind,
                                    item.fault_kind))
        return StepResult(family.source, expr_from_z3(family.source_guard), tuple(outcomes))


class Equanimity:
    def __init__(self) -> None:
        self._engine = Engine((Load(), CFGAnalysis(), DispatchHints(), Step(), ExecuteLifted(),
                               PrepareVexBlock(), AngrAttempt(), AttemptFailed(), FreshState(), SelectVexEngine()), V0_RULES)
        self._sessions: WeakKeyDictionary[Image, _Session] = WeakKeyDictionary()

    def load(self, request: LoadRequest) -> Image:
        """Load an image and record static sites only when requested.

        Use LoadRequest(artifact, static_scan=scope) for a bounded scan.
        With no policy or scan, load without discovering instruction sites.
        """
        with _backend_lock:
            expected = sha256(request.artifact.read_bytes()).hexdigest()
            if request.sha256 is not None and request.sha256 != expected:
                raise ValueError("artifact hash mismatch")
            loaded = self._engine.call(Load, request)
            if isinstance(loaded, PinnedBinary):
                pinned, project = loaded, loaded.project
            else:
                pinned, project = None, loaded
            if pinned is not None and expected != pinned.manifest["image_sha256"]:
                raise ValueError("artifact changed while loading")
            if project.arch.name != "AMD64" or project.arch.bits != 64:
                raise ValueError("expected an AMD64 image")
            declarations = tuple(Declaration(d.name, TermSort.array(cast(int, d.index_width), d.width)
                                             if d.sort == "array" else TermSort.bv(d.width))
                                 for d in canonical_declarations(project.arch))
            snapshot = None if request.provider_manifest else loaded_image_data(project)
            executable = None
            scan = None
            if pinned is None:
                assert snapshot is not None
                executable = _ExecutableImage.from_snapshot(snapshot)
                if request.static_scan is not None:
                    scan = _scan(project, executable, request.static_scan)
            if sha256(request.artifact.read_bytes()).hexdigest() != expected:
                raise ValueError("artifact changed while loading")
            image = Image(deepcopy(pinned.manifest) if pinned is not None else None,
                          declarations, architecture_layout(project.arch).to_data(), snapshot,
                          "equanimity-l0-amd64-cpl3-v1", scan)
            sites = {site.address: site for site in scan.sites} if scan is not None else None
            self._sessions[image] = _Session(project, pinned, executable, sites)
            return image

    def _session(self, image: Image) -> _Session:
        if image not in self._sessions:
            raise ValueError("unknown image handle")
        return self._sessions[image]

    def _discover(self, session: _Session) -> Catalog:
        if session.pinned is None:
            raise ValueError("image was loaded without a legacy inventory policy")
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

    def step(self, image: Image, occurrence: int | Occurrence) -> StepResult:
        """Interpret one site from a fresh state.

        An address-based image with a scan accepts only its recorded sites.
        Without a scan, the supplied address is the instruction anchor.
        Decoded sites with missing semantics raise UnsupportedInstructionError.
        """
        with _backend_lock:
            session = self._session(image)
            site = occurrence
            if session.executable is not None:
                if type(site) is not int or not 0 <= site < 1 << 64:
                    raise ValueError("expected a mapped instruction address")
                if session.static_sites is None:
                    decoded = _decode_at(session.project, session.executable, site)
                else:
                    decoded = session.static_sites.get(site)
                if decoded is None:
                    raise ValueError(f"no known instruction boundary at {site:#x}")
                try:
                    family = self._engine.call(Step, At(session.project, site, decoded))
                except (angr.errors.UnsupportedIROpError, angr.errors.UnsupportedCCallError,
                        angr.errors.UnsupportedDirtyError, angr.errors.SimIRSBNoDecodeError) as exc:
                    raise UnsupportedInstructionError(str(exc)) from exc
                simplify_updates = decoded.instruction_bytes == b"\x48\xd1\xdb"  # rcr rbx, 1
            else:
                self._discover(session)
                assert session.sites is not None
                if type(site) is not Occurrence or session.sites.get(site.static_occurrence_id) != site:
                    raise ValueError("occurrence differs from the checked inventory")
                family = self._engine.call(Step, At(session.project, site.canonical_address))
                simplify_updates = site.instruction_bytes == "48d1db"
            return _result(family, image.declarations, simplify_updates=simplify_updates)
