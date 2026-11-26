"""Translate bounded CFGFast blocks and their function memberships to L0 records."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

import capstone
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.knowledge_plugins.cfg.cfg_node import CFGNode
from cle.backends.elf.symbol import ELFSymbol
from cle.backends.symbol import SymbolType

from ._records import LoadedImage
from ._tables import sized_table_targets
from .discovery import (Address, Discovery, Evidence, InstructionSite, LoadedObjectIdentity,
                        RecoveredBlock, RecoveredFunction, Transfer, TransferKind)


@dataclass(frozen=True)
class _Mapping:
    identity: LoadedObjectIdentity
    linked_base: int

    def address(self, pc: int) -> Address:
        return Address(pc, self.identity, pc - self.identity.mapped_base + self.linked_base)


class Coordinates:
    def __init__(self, snapshot: LoadedImage):
        self.segments: list[tuple[int, int, bool, _Mapping]] = []
        for obj in snapshot["objects"]:
            mapping = _Mapping(LoadedObjectIdentity(obj["sha256"], obj["mapped_base"]), obj["linked_base"])
            for segment in obj["segments"]:
                start = segment["address"]
                self.segments.append((start, start + segment["size"], segment["executable"], mapping))

    def mapping(self, pc: int, *, executable: bool = False) -> _Mapping | None:
        return next((owner for lo, hi, x, owner in self.segments if lo <= pc < hi and (x or not executable)), None)

    def address(self, pc: int) -> Address:
        owner = self.mapping(pc)
        return owner.address(pc) if owner else Address(pc, None, None)


def _ordered_exits(rows: Iterable[Transfer]) -> tuple[Transfer, ...]:
    return tuple(sorted(set(rows), key=lambda t: (
        t.site.mapped, t.kind, t.evidence, -1 if t.target is None else t.target.mapped)))


def _exits(cfg: CFGFast, node: CFGNode, instructions: list[capstone.CsInsn], site: InstructionSite,
           jumpkind: str | None, coords: Coordinates) -> tuple[Transfer, ...]:
    ins = instructions[-1]
    following = site.pc.mapped + site.size
    rows: set[Transfer] = set()

    def add(kind: TransferKind, pc: int | None, evidence: Evidence) -> None:
        rows.add(Transfer(site.pc, kind, coords.address(pc) if pc is not None else None, evidence))

    call = ins.group(capstone.CS_GRP_CALL)
    branch = ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_BRANCH_RELATIVE)
    edges = cfg.model.get_successors_and_jumpkinds(node, excluding_fakeret=False)
    if call or branch:
        kind: TransferKind = "call" if call else "branch"
        if len(ins.operands) == 1 and ins.operands[0].type == capstone.x86.X86_OP_IMM:
            add(kind, ins.operands[0].imm % (1 << 64), "recovered")
        else:
            add(kind, None, "open")
            targets = {dest.addr for dest, jk in edges if jk in ("Ijk_Boring", "Ijk_Call")
                       and coords.mapping(dest.addr, executable=True) is not None}
            jump = cfg.indirect_jumps.get(node.addr)
            if jump is not None and jump.ins_addr == ins.address:
                targets.update(jump.resolved_targets)
                obj = cfg.project.loader.find_object_containing(ins.address)
                if obj is not None and jump.jumpkind == "Ijk_Boring":
                    targets.update(sized_table_targets(cfg.project, obj, instructions,
                        lambda pc: coords.mapping(pc, executable=True) is not None).get(ins.address, ()))
            for target in targets:
                add(kind, target, "candidate")
        if call:
            if any(jk == "Ijk_FakeRet" and dest.addr == following and dest.size
                   and coords.mapping(following, executable=True) is not None for dest, jk in edges):
                add("fallthrough", following, "inferred_continuation")
        elif ins.id not in (capstone.x86.X86_INS_JMP, capstone.x86.X86_INS_LJMP):
            add("fallthrough", following, "recovered")
    elif ins.group(capstone.CS_GRP_RET) or ins.group(capstone.CS_GRP_IRET):
        add("return", None, "open")
    elif jumpkind == "Ijk_Boring" and ins.mnemonic not in ("hlt", "ud2"):
        add("fallthrough", following, "recovered")
    else:
        add("unknown", None, "open")
    return _ordered_exits(rows)


def project_discovery(cfg: CFGFast, root: int | None, coords: Coordinates) -> Discovery:
    names: dict[int, set[str]] = {}
    for obj in cfg.project.loader.all_elf_objects:
        for symbol in obj.symbols:
            if (isinstance(symbol, ELFSymbol) and symbol.name and symbol.section is not None
                    and (symbol.is_function or symbol.type == SymbolType.TYPE_NONE)):
                names.setdefault(symbol.rebased_addr, set()).add(symbol.name)

    known_sites: dict[int, InstructionSite] = {}
    # CFG nodes of distinct extents can start at the same address. Function
    # membership supplies local starts, while the model supplies their extents.
    decoded: dict[tuple[int, int], tuple[list[capstone.CsInsn], tuple[InstructionSite, ...], str | None]] = {}
    functions = []
    for func in cfg.kb.functions.values():
        if coords.mapping(func.addr, executable=True) is None:
            continue
        blocks: dict[tuple[int, int], RecoveredBlock] = {}
        for start in func.block_addrs:
            owner = coords.mapping(start, executable=True)
            if owner is None:
                continue
            for node in cfg.model.nodes_by_addr(start):
                if not node.size or node.is_simprocedure:
                    continue
                extent = (start, node.size)
                if extent not in decoded:
                    block = cfg.project.factory.block(start, size=node.size)
                    instructions = [wrapped.insn for wrapped in block.capstone.insns]
                    sites = tuple(InstructionSite(owner.address(i.address), i.size, i.mnemonic, i.op_str)
                                  for i in instructions)
                    for site in sites:
                        if known_sites.setdefault(site.pc.mapped, site) != site:
                            raise ValueError(f"conflicting instruction at {site.pc.mapped:#x}")
                    decoded[extent] = instructions, sites, block.vex.jumpkind
                instructions, sites, jumpkind = decoded[extent]
                if node.instruction_addrs and tuple(node.instruction_addrs) != tuple(s.pc.mapped for s in sites):
                    raise ValueError(f"CFGFast and decoder disagree on instruction starts at {start:#x}")
                if sites:
                    exits = _exits(cfg, node, instructions, sites[-1], jumpkind, coords)
                    if extent in blocks:
                        exits = _ordered_exits((*blocks[extent].exits, *exits))
                    blocks[extent] = RecoveredBlock(owner.address(start), owner.address(start + node.size), sites, exits)
        if blocks:
            functions.append(RecoveredFunction(coords.address(func.addr), tuple(sorted(names.get(func.addr, ()))),
                             tuple(blocks[key] for key in sorted(blocks))))
    return Discovery(coords.address(root) if root is not None else None,
                     tuple(sorted(functions, key=lambda f: f.entry.mapped)))
