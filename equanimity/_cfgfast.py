"""Stock CFGFast stages over the original mapped ELF objects."""
from dataclasses import dataclass
from pathlib import Path
from weakref import WeakKeyDictionary

import angr
from angr.analyses.cfg.cfg_fast import CFGFast

from ._debuginfod import Debuginfod
from ._projection import Coordinates, project_discovery
from .discovery import Discovery
from ._loaded_image import load_object_set
from .stages import Analysis, Engine, RuntimePhase


@dataclass(frozen=True)
class MapRequest:
    artifact: Path
    objects: Path | None = None
    debug_symbols: Path | None = None
    debug_store: Path = Path("/usr/lib/debug")
    debuginfod: Debuginfod = Debuginfod.OFF


class MapImage(RuntimePhase[MapRequest, angr.Project]):
    def perform(self, engine: Engine, q: MapRequest) -> angr.Project:
        return load_object_set(q.artifact, q.objects, debug_symbols=q.debug_symbols, debug_store=q.debug_store,
                               debuginfod=q.debuginfod)


@dataclass(frozen=True)
class FastCFGRequest:
    project: angr.Project
    regions: tuple[tuple[int, int], ...]
    coordinates: Coordinates


_backing: WeakKeyDictionary[Discovery, CFGFast] = WeakKeyDictionary()


class CFGFastAnalysis(Analysis[FastCFGRequest, Discovery]):
    def perform(self, engine: Engine, q: FastCFGRequest) -> Discovery:
        obj = q.project.loader.main_object
        entry = q.project.entry
        # CLE rebases e_entry even when the ELF header specifies zero.
        linked_entry = entry - obj.mapped_base + obj.linked_base
        root = entry if linked_entry and any(s.is_executable and s.contains_addr(entry) for s in obj.segments) else None
        # CFGBase._load_func_addrs_from_symbols in the pinned angr reads only
        # the main object's symbols. Other ELF objects came from the checked
        # object manifest. Seed only defined function symbols in executable memory.
        companion_starts = {
            symbol.rebased_addr for companion in q.project.loader.all_elf_objects if companion is not obj
            for symbol in companion.symbols if symbol.is_function and not symbol.is_import
            and any(s.is_executable and s.contains_addr(symbol.rebased_addr) for s in companion.segments)
        }
        recovered = q.project.analyses.CFGFast(
            function_starts=sorted(companion_starts), regions=list(q.regions), start_at_entry=root is not None, symbols=True,
            function_prologues=False, force_complete_scan=False, force_smart_scan=False,
        )
        view = project_discovery(recovered, root, q.coordinates)
        _backing[view] = recovered
        return view
