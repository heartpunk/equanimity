"""Stock CFGFast stages over the original mapped ELF objects."""
from dataclasses import dataclass
from pathlib import Path

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.knowledge_plugins.cfg.cfg_model import CFGModel

from ._loaded_image import load_object_set
from .stages import Analysis, Engine, RuntimePhase


@dataclass(frozen=True)
class MapRequest:
    artifact: Path
    objects: Path | None = None
    debug_symbols: Path | None = None
    debug_store: Path = Path("/usr/lib/debug")


class MapImage(RuntimePhase[MapRequest, angr.Project]):
    def perform(self, engine: Engine, q: MapRequest) -> angr.Project:
        return load_object_set(q.artifact, q.objects, debug_symbols=q.debug_symbols, debug_store=q.debug_store)


@dataclass(frozen=True)
class FastCFGRequest:
    project: angr.Project
    regions: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class ControlFlow:
    _cfg: CFGFast
    root: int | None

    @property
    def graph(self) -> CFGModel:
        return self._cfg.model


class CFGFastAnalysis(Analysis[FastCFGRequest, ControlFlow]):
    def perform(self, engine: Engine, q: FastCFGRequest) -> ControlFlow:
        obj = q.project.loader.main_object
        entry = q.project.entry
        # CLE rebases e_entry even when the ELF header specifies zero.
        linked_entry = entry - obj.mapped_base + obj.linked_base
        root = entry if linked_entry and any(lo <= entry < hi for lo, hi in q.regions) else None
        recovered = q.project.analyses.CFGFast(
            regions=list(q.regions), start_at_entry=root is not None, symbols=True,
            function_prologues=False, force_complete_scan=False, force_smart_scan=False,
        )
        return ControlFlow(recovered, root)
