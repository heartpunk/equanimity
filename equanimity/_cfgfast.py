"""Stock CFGFast stages over the original mapped ELF objects."""
from dataclasses import dataclass
from pathlib import Path
from ._debuginfod import Debuginfod
from ._tables import sized_table_targets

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
    debuginfod: Debuginfod = Debuginfod.OFF


class MapImage(RuntimePhase[MapRequest, angr.Project]):
    def perform(self, engine: Engine, q: MapRequest) -> angr.Project:
        return load_object_set(q.artifact, q.objects, debug_symbols=q.debug_symbols, debug_store=q.debug_store,
                               debuginfod=q.debuginfod)


@dataclass(frozen=True)
class FastCFGRequest:
    project: angr.Project
    regions: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class ControlFlow:
    _cfg: CFGFast
    root: int | None

    def partial_targets(self, branch: int) -> tuple[int, ...]:
        """Candidate destinations at this branch; their union need not be exhaustive."""
        node = self.graph.get_any_node(branch, anyaddr=True)
        if node is None:
            return ()
        jump = self._cfg.indirect_jumps.get(node.addr)
        if jump is None or jump.ins_addr != branch:
            return ()
        targets = set[int](jump.resolved_targets)
        if jump.jumpkind == "Ijk_Boring" and node.size:
            project = self._cfg.project
            obj = project.loader.find_object_containing(branch)
            if obj is not None:
                block = project.factory.block(node.addr, size=node.size)
                instructions = [insn.insn for insn in block.capstone.insns]
                def executable(pc: int) -> bool:
                    segment = project.loader.find_segment_containing(pc)
                    return segment is not None and bool(segment.is_executable)
                targets.update(sized_table_targets(project, obj, instructions, executable).get(branch, ()))
        return tuple(sorted(targets))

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
        return ControlFlow(recovered, root)
