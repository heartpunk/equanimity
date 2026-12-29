"""Checked AMD64 and AArch64 image loading and one-instruction semantics."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from threading import RLock
from types import MappingProxyType
from typing import cast
from weakref import WeakKeyDictionary

import angr
from ayxg.expr import Declaration, TermSort, TypedExpr
from ayxg.z3 import expr_from_z3, typed_conversion_cache

from ._architecture import ArchitectureRecord, architecture_layout
from ._dependencies import resolve
from ._errors import UnsupportedInstructionError
from ._loaded_image import loaded_image_data
from ._profile import (
    V0_RULES,
    AngrAttempt,
    At,
    AttemptFailed,
    ExecuteLifted,
    FreshState,
    Load,
    ResolvedLoad,
    LoadRequest,
    PrepareVexBlock,
    SelectVexEngine,
    Step,
)
from ._records import LoadedImage
from ._state import InstructionOutcomeFamily, canonical_declarations
from ._static_scan import (
    AddressRange,
    StaticScan,
    StaticScanScope,
    StaticSite,
    _decode_at,
    _ExecutableImage,
    _scan,
    instruction_ranges,
)
from .results import Outcome, StepResult
from .stages import Engine

__all__ = [
    "AddressRange",
    "Equanimity",
    "Image",
    "instruction_ranges",
    "LoadRequest",
    "Outcome",
    "StaticScan",
    "StaticScanScope",
    "StaticSite",
    "StepResult",
    "UnsupportedInstructionError",
]


@dataclass(frozen=True, eq=False)
class Image:
    declarations: tuple[Declaration, ...]
    architecture: ArchitectureRecord
    loaded_image: LoadedImage
    profile: str
    static_scan: StaticScan | None = None


@dataclass
class _Session:
    project: angr.Project
    executable: _ExecutableImage
    static_sites: dict[int, StaticSite] | None = None


# The pinned Claripy/Z3 translator and the VEX warning logger are process-wide.
_backend_lock = RLock()


def _result(family: InstructionOutcomeFamily, declarations: tuple[Declaration, ...]) -> StepResult:
    with typed_conversion_cache():
        outcomes = []
        for item in family.outcomes:
            updates = {d.name: (expr_from_z3(item.updates[d.name]) if d.name in item.updates
                                 else TypedExpr.var(d.name, d.sort)) for d in declarations}
            outcomes.append(Outcome(item.outcome_id, expr_from_z3(item.guard), MappingProxyType(updates),
                                    expr_from_z3(item.target), item.target_value, item.jumpkind,
                                    item.fault_kind))
        return StepResult(family.source, expr_from_z3(family.source_guard), tuple(outcomes))


class Equanimity:
    def __init__(self) -> None:
        self._engine = Engine((Load(), Step(), ExecuteLifted(),
                               PrepareVexBlock(), AngrAttempt(), AttemptFailed(), FreshState(), SelectVexEngine()), V0_RULES)
        self._sessions: WeakKeyDictionary[Image, _Session] = WeakKeyDictionary()

    def load(self, request: LoadRequest) -> Image:
        """Load an image and record static sites only when requested.

        Use LoadRequest(artifact, static_scan=scope) for a bounded scan.
        Without a scope, step decodes the address supplied by the caller.
        """
        with _backend_lock:
            expected = sha256(request.artifact.read_bytes()).hexdigest()
            if request.sha256 is not None and request.sha256 != expected:
                raise ValueError("artifact hash mismatch")
            closure = resolve(request.artifact, request.objects, runtime_files=request.runtime_files,
                              library_dirs=request.library_dirs, strict=request.strict_deps,
                              runtime_bindings=request.runtime_bindings)
            project = self._engine.call(Load, ResolvedLoad(request, closure))
            if sha256(request.artifact.read_bytes()).hexdigest() != expected:
                raise ValueError("artifact changed while loading")
            layout = architecture_layout(project.arch)
            if any(obj.arch.name != layout.name for obj in project.loader.all_objects
                   if getattr(obj, "binary", None)):
                raise ValueError("mixed architecture image")
            declarations = tuple(Declaration(d.name, TermSort.array(cast(int, d.index_width), d.width)
                                             if d.sort == "array" else TermSort.bv(d.width))
                                 for d in canonical_declarations(project.arch))
            snapshot = loaded_image_data(project)
            closure.bind(snapshot, request.artifact)
            executable = _ExecutableImage.from_snapshot(snapshot)
            scan = _scan(project, executable, request.static_scan) if request.static_scan is not None else None
            if sha256(request.artifact.read_bytes()).hexdigest() != expected:
                raise ValueError("artifact changed while loading")
            profile = ("equanimity-l0-aarch64-el0-v1" if layout.name == "AARCH64"
                       else "equanimity-l0-amd64-cpl3-v1")
            image = Image(declarations, layout.to_data(), snapshot, profile, scan)
            sites = {site.address: site for site in scan.sites} if scan is not None else None
            self._sessions[image] = _Session(project, executable, sites)
            return image

    def _session(self, image: Image) -> _Session:
        if image not in self._sessions:
            raise ValueError("unknown image handle")
        return self._sessions[image]

    def step(self, image: Image, pc: int) -> StepResult:
        """Interpret one site from a fresh state.

        An address-based image with a scan accepts only its recorded sites.
        Without a scan, the supplied address is the instruction anchor.
        Decoded sites with missing semantics raise UnsupportedInstructionError.
        """
        with _backend_lock:
            session = self._session(image)
            if type(pc) is not int or not 0 <= pc < 1 << 64:
                raise ValueError("expected a mapped instruction address")
            if session.static_sites is None:
                decoded = _decode_at(session.project, session.executable, pc)
            else:
                decoded = session.static_sites.get(pc)
            if decoded is None:
                raise ValueError(f"no known instruction boundary at {pc:#x}")
            try:
                family = self._engine.call(Step, At(session.project, pc, decoded))
            except (angr.errors.UnsupportedIROpError, angr.errors.UnsupportedCCallError,
                    angr.errors.UnsupportedDirtyError, angr.errors.SimIRSBNoDecodeError) as exc:
                raise UnsupportedInstructionError(str(exc)) from exc
            return _result(family, image.declarations)
