from __future__ import annotations

from collections.abc import Generator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import cast
from angr.state_plugins.inspect import EventType

import angr as _angr
import z3
from aspectlib import Aspect, Proceed, Return

from angr.block import Block
from pyvex import IRSB
from ._records import Graph, Instruction, Ranges
from .stages import Engine, Invocation, Analysis, RuntimePhase, Stage, Rule
from ._binary_inventory import InventoryPolicy, PinnedBinary, inventory_project, load_pinned_binary
from ._binary_cfg import build_static_cfg
from ._loaded_image import load_object_set
from ._errors import UnsupportedInstructionError
from ._static_scan import StaticScanScope, StaticSite
from ._amd64_division import unsigned_division_block
from ._amd64_fprem import fprem_outcomes
from ._amd64_terminals import is_ud2_instruction
from ._dispatch import recover_block_dispatch
from ._state import (
    AMD64State, AMD64_LAYOUT, LTS_EXTRACTION_CONTEXT, Amd64AdapterError, InstructionOutcome,
    InstructionOutcomeFamily, _PclmulEngine, _PsadbwEngine, _SELECTOR_DOMAINS, _SelectorSplitRequired,
    _concretize_unique_register_read_offset, _u64, angr_successors_checked,
    fresh_instruction_state, normalize_outcomes, source_rip_guard,
)

@dataclass(frozen=True)
class LoadRequest:
    artifact: Path
    policy: InventoryPolicy | None = None
    objects: Path | None = None
    provider_manifest: Path | None = None
    code_ranges: Ranges | None = None
    sha256: str | None = None
    static_scan: StaticScanScope | None = None


@dataclass(frozen=True)
class At:
    project: _angr.Project
    pc: int
    decoded: StaticSite | None = None


@dataclass(frozen=True)
class AttemptRequest:
    site: At
    selectors: tuple[tuple[str, int], ...] = ()
    irsb: IRSB | None = None


@dataclass(frozen=True)
class CFGRequest:
    image: PinnedBinary


@dataclass(frozen=True)
class HintRequest:
    image: PinnedBinary
    instructions: tuple[Instruction, ...]


class Load(RuntimePhase[LoadRequest, PinnedBinary | _angr.Project]):
    def perform(self, engine: Engine, q: LoadRequest) -> PinnedBinary | _angr.Project:
        if q.policy is None:
            if q.provider_manifest is not None or q.code_ranges is not None:
                raise ValueError("legacy manifest and code ranges require an inventory policy")
            return load_object_set(q.artifact, q.objects)
        if q.static_scan is not None:
            raise ValueError("static scan and legacy inventory policy are mutually exclusive")
        if q.provider_manifest is not None and (q.objects is not None or q.code_ranges):
            raise ValueError("provider manifest requires its own object and scope policy")
        if q.provider_manifest is not None:
            return load_pinned_binary(q.artifact, q.provider_manifest, q.policy)
        project = load_object_set(q.artifact, q.objects)
        manifest = inventory_project(project, q.artifact, q.policy, code_ranges=q.code_ranges)
        return PinnedBinary(q.artifact, manifest, project)


class FreshState(Stage[AttemptRequest, AMD64State]):
    def perform(self, engine: Engine, q: AttemptRequest) -> AMD64State:
        return fresh_instruction_state(
            q.site.project, q.site.pc, selector_assignments=dict(q.selectors),
        )


class SelectVexEngine(Stage[AttemptRequest, _angr.engines.UberEngine | None]):
    def perform(self, engine: Engine, q: AttemptRequest) -> _angr.engines.UberEngine | None:
        return None   # use angr's regular engine


class AngrAttempt(Stage[AttemptRequest, tuple[AMD64State, ...]]):
    def perform(self, engine: Engine, q: AttemptRequest) -> tuple[AMD64State, ...]:
        pre = engine.call(FreshState, q)
        vex = engine.call(SelectVexEngine, q)
        if q.irsb is None:
            return angr_successors_checked(q.site.project, pre, q.site.pc, vex)
        return angr_successors_checked(q.site.project, pre, q.site.pc, vex, irsb=q.irsb)


@dataclass(frozen=True)
class FailedAttempt:
    attempt: AttemptRequest
    error: Exception


class AttemptFailed(Stage[FailedAttempt, tuple[AMD64State, ...]]):
    def perform(self, engine: Engine, q: FailedAttempt) -> tuple[AMD64State, ...]:
        raise q.error  # default, when no recovery rule applies


@dataclass(frozen=True)
class Lifted:
    site: At
    block: Block

    @property
    def irsb(self) -> IRSB:
        block = self.block.vex
        if not isinstance(block, IRSB):
            raise UnsupportedInstructionError(f"expected a PyVEX block at {self.site.pc:#x}")
        return block


class PrepareVexBlock(Stage[Lifted, IRSB | None]):
    def perform(self, engine: Engine, q: Lifted) -> IRSB | None:
        # Address-based steps must execute the block lifted from the site's exact bytes.
        return q.irsb if q.site.decoded is not None else None


class ExecuteLifted(Stage[Lifted, InstructionOutcomeFamily]):
    def perform(self, engine: Engine, q: Lifted) -> InstructionOutcomeFamily:
        pc, block = q.site.pc, q.block
        decoded = q.site.decoded
        if decoded is not None:
            if decoded.mnemonic in {"rdtsc", "rdtscp"}:
                raise UnsupportedInstructionError("timestamp counter requires an external clock input")
            irsb = q.irsb
            if (irsb.jumpkind == "Ijk_NoDecode" or irsb.instructions != 1
                    or tuple(irsb.instruction_addresses) != (pc,) or irsb.size != decoded.size):
                raise UnsupportedInstructionError(f"VEX cannot lift the decoded instruction at {pc:#x}")
            mnemonic = decoded.mnemonic
        else:
            if block.vex.instructions != 1 or len(block.capstone.insns) != 1:
                raise Amd64AdapterError(f"expected one instruction at {pc:#x}")
            mnemonic = block.capstone.insns[0].mnemonic
        if mnemonic == "in":
            raise UnsupportedInstructionError("port input requires a device value and I/O permissions")
        prepared = engine.call(PrepareVexBlock, q)
        posts = engine.call(AngrAttempt, AttemptRequest(q.site, irsb=prepared))
        return normalize_outcomes(pc, mnemonic, posts)


class Step(RuntimePhase[At, InstructionOutcomeFamily]):
    def perform(self, engine: Engine, q: At) -> InstructionOutcomeFamily:
        pc = _u64(q.pc, "source")
        decoded = q.decoded
        if decoded is None:
            block = q.project.factory.block(pc, num_inst=1)
        else:
            if q.project.is_hooked(pc):
                raise UnsupportedInstructionError(f"hook overrides the decoded instruction at {pc:#x}")
            block = q.project.factory.block(
                pc, num_inst=1, size=decoded.size, insn_bytes=decoded.instruction_bytes,
            )
        return engine.call(ExecuteLifted, Lifted(q, block))


class DispatchHints(Analysis[HintRequest, tuple[int, ...]]):
    def perform(self, engine: Engine, q: HintRequest) -> tuple[int, ...]:
        return ()


class CFGAnalysis(Analysis[CFGRequest, Graph]):
    def perform(self, engine: Engine, q: CFGRequest) -> Graph:
        def hints(instructions: list[Instruction]) -> tuple[int, ...]:
            return engine.call(DispatchHints, HintRequest(q.image, tuple(instructions)))

        return build_static_cfg(q.image, dispatch_hints=hints)

def always(frame: Invocation) -> bool:
    return True


def under_open_cfg(frame: Invocation) -> bool:
    cfg = frame.nearest_parent(CFGAnalysis)
    return (
        cfg is not None
        and cfg.request_for(CFGAnalysis).image is frame.request_for(DispatchHints).image
        and bool(cfg.request_for(CFGAnalysis).image.manifest.get("open_transfers"))
    )


type Advice[R] = Generator[type[Proceed] | Return[R], R, None]


@Aspect
def publish_attempt_failure(engine: Engine, q: AttemptRequest) -> Advice[tuple[AMD64State, ...]]:
    try:
        yield Proceed
    except Exception as error:
        posts = engine.call(AttemptFailed, FailedAttempt(q, error))
        yield Return(posts)


def needs_selector_split(frame: Invocation) -> bool:
    q, caller = frame.request_for(AttemptFailed), frame.parent
    return (
        caller is not None
        and isinstance(caller.stage, AngrAttempt)
        and caller.request is q.attempt
        and isinstance(q.error, _SelectorSplitRequired)
        and q.error.name in _SELECTOR_DOMAINS
        and q.error.name not in dict(q.attempt.selectors)
    )


@Aspect
def split_selector(engine: Engine, q: FailedAttempt) -> Advice[tuple[AMD64State, ...]]:
    assert isinstance(q.error, _SelectorSplitRequired)
    name = q.error.name
    posts: list[AMD64State] = []
    for value in _SELECTOR_DOMAINS[name]:
        retry = replace(q.attempt, selectors=(*q.attempt.selectors, (name, value)))
        posts.extend(engine.call(AngrAttempt, retry))
    yield Return(tuple(posts))


def under_psadbw(frame: Invocation) -> bool:
    outer = frame.nearest_parent(ExecuteLifted)
    if outer is None or outer.request_for(ExecuteLifted).site is not frame.request_for(SelectVexEngine).site:
        return False
    lifted = outer.request_for(ExecuteLifted)
    if lifted.site.decoded is not None:
        return lifted.site.decoded.mnemonic in {"psadbw", "vpsadbw"}
    insns = lifted.block.capstone.insns
    return len(insns) == 1 and insns[0].mnemonic in {"psadbw", "vpsadbw"}


def under_register_pclmul(frame: Invocation) -> bool:
    outer = frame.nearest_parent(ExecuteLifted)
    if outer is None:
        return False
    lifted = outer.request_for(ExecuteLifted)
    if lifted.site is not frame.request_for(SelectVexEngine).site:
        return False
    decoded = lifted.site.decoded
    raw = decoded.instruction_bytes if decoded is not None else lifted.block.bytes
    # The pinned lift for legacy REX.W clears the upper destination bits.
    # Restrict this helper to 66, optionally a non-W REX, and a register ModRM.
    return (
        raw is not None
        and len(raw) in (6, 7)
        and raw[0] == 0x66
        and (len(raw) == 6 or 0x40 <= raw[1] <= 0x47)
        and raw[-5:-2] == b"\x0f\x3a\x44"
        and raw[-2] >= 0xc0
    )


@Aspect
def recover_dispatch(engine: Engine, q: HintRequest) -> Advice[tuple[int, ...]]:
    def summarize(address: int) -> InstructionOutcomeFamily:
        return engine.call(Step, At(q.image.project, address))

    found = recover_block_dispatch(
        q.image, list(q.instructions), summarize=summarize,
    )
    yield Return(tuple(found))


@Aspect
def use_psadbw_engine(engine: Engine, q: AttemptRequest) -> Advice[_angr.engines.UberEngine | None]:
    project = q.site.project
    key = (_PsadbwEngine, project)
    if key not in engine.backend_cache:
        engine.backend_cache[key] = _PsadbwEngine(project)
    yield Return(cast(_PsadbwEngine, engine.backend_cache[key]))


@Aspect
def use_pclmul_engine(engine: Engine, q: AttemptRequest) -> Advice[_angr.engines.UberEngine | None]:
    project = q.site.project
    key = (_PclmulEngine, project)
    if key not in engine.backend_cache:
        engine.backend_cache[key] = _PclmulEngine(project)
    yield Return(cast(_PclmulEngine, engine.backend_cache[key]))


def preparing_attempt(frame: Invocation) -> bool:
    caller = frame.parent
    return (caller is not None and isinstance(caller.stage, AngrAttempt)
            and caller.request is frame.request)


@Aspect
def resolve_unique_register_offset(engine: Engine, q: AttemptRequest) -> Advice[AMD64State]:
    state = yield Proceed
    state.inspect.b(
        EventType.REG_READ, when=_angr.BP_BEFORE,
        action=_concretize_unique_register_read_offset,
    )


def exact_ud2(frame: Invocation) -> bool:
    q = frame.request_for(ExecuteLifted)
    if q.site.decoded is not None:
        decoded = q.site.decoded
        return is_ud2_instruction({
            "mnemonic": decoded.mnemonic, "bytes": decoded.instruction_bytes.hex(), "size": decoded.size,
        })
    insns = q.block.capstone.insns
    if len(insns) != 1 or insns[0].address != q.site.pc:
        return False
    i = insns[0]
    return is_ud2_instruction({
        "mnemonic": i.mnemonic, "bytes": i.bytes.hex(), "size": i.size,
    })


def unsigned_division(frame: Invocation) -> bool:
    q = frame.request_for(PrepareVexBlock)
    if q.site.decoded is not None:
        return q.site.decoded.mnemonic == "div"
    return str(q.block.capstone.insns[0].mnemonic) == "div"


@Aspect
def correct_division_fault(engine: Engine, q: Lifted) -> Advice[IRSB | None]:
    operand, = q.block.capstone.insns[0].operands
    yield Return(unsigned_division_block(q.irsb, operand.size))


def user_hlt(frame: Invocation) -> bool:
    # L0's canonical AMD64 state is explicitly the userspace/CPL3 profile.
    q = frame.request_for(ExecuteLifted)
    b = q.block
    if q.site.decoded is not None:
        return (q.site.decoded.mnemonic == "hlt" and b.vex.instructions == 1
                and b.vex.size == q.site.decoded.size and b.vex.jumpkind == "Ijk_SigTRAP")
    return (b.vex.instructions == 1 and len(b.capstone.insns) == 1
            and b.capstone.insns[0].mnemonic == "hlt"
            and b.vex.jumpkind == "Ijk_SigTRAP")


def terminal(q: Lifted, *, fault: str, jumpkind: str, writes_ip: bool) -> InstructionOutcomeFamily:
    pc = q.site.pc
    target = z3.BitVecVal(pc, 64, ctx=LTS_EXTRACTION_CONTEXT)
    return InstructionOutcomeFamily(pc, source_rip_guard(pc), (
        InstructionOutcome(
            outcome_id=0, guard=z3.BoolVal(True, ctx=LTS_EXTRACTION_CONTEXT),
            updates={AMD64_LAYOUT.ip_view: target} if writes_ip else {},
            target=target, target_value=pc, jumpkind=jumpkind,
            fault_kind=fault,
        ),
    ))


@Aspect
def return_ud_fault(engine: Engine, q: Lifted) -> Advice[InstructionOutcomeFamily]:
    yield Return(terminal(q, fault="invalid_opcode",
                          jumpkind="Ijk_SigILL", writes_ip=False))


@Aspect
def return_hlt_fault(engine: Engine, q: Lifted) -> Advice[InstructionOutcomeFamily]:
    yield Return(terminal(q, fault="general_protection",
                          jumpkind=cast(str, q.block.vex.jumpkind), writes_ip=True))


def _fprem_size(q: Lifted) -> int | None:
    # The architectural decoder has already checked the bytes and extent.
    # A valid FPREM need not be accepted by VEX (for example with 0x66).
    decoded = q.site.decoded
    if decoded is not None:
        return decoded.size if decoded.mnemonic == "fprem" else None
    insns = q.block.capstone.insns
    if len(insns) == 1 and insns[0].address == q.site.pc and insns[0].mnemonic == "fprem":
        return int(insns[0].size)
    return None


def is_fprem(frame: Invocation) -> bool:
    return _fprem_size(frame.request_for(ExecuteLifted)) is not None


@Aspect
def return_fprem(engine: Engine, q: Lifted) -> Advice[InstructionOutcomeFamily]:
    size = _fprem_size(q)
    assert size is not None
    yield Return(fprem_outcomes(q.site.pc, q.site.pc + size))


V0_RULES = (
    Rule(ExecuteLifted, exact_ud2, return_ud_fault),
    Rule(ExecuteLifted, user_hlt, return_hlt_fault),
    Rule(ExecuteLifted, is_fprem, return_fprem),
    Rule(PrepareVexBlock, unsigned_division, correct_division_fault),
    Rule(FreshState, preparing_attempt, resolve_unique_register_offset),
    Rule(SelectVexEngine, under_psadbw, use_psadbw_engine),
    Rule(SelectVexEngine, under_register_pclmul, use_pclmul_engine),
    Rule(AngrAttempt, always, publish_attempt_failure),
    Rule(AttemptFailed, needs_selector_split, split_selector),
    Rule(DispatchHints, under_open_cfg, recover_dispatch),
)
