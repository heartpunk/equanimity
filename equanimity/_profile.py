from __future__ import annotations

from collections.abc import Generator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import cast

import angr as _angr
import z3
from angr.block import Block
from angr.state_plugins.inspect import EventType
from aspectlib import Aspect, Proceed, Return
from pyvex import IRSB

from ._amd64_division import unsigned_division_block
from ._amd64_fprem import fprem_outcomes
from ._amd64_terminals import is_ud2_instruction
from ._architecture import architecture_layout
from ._errors import UnsupportedInstructionError
from ._dependencies import Closure
from ._loaded_image import load_object_set
from ._state import (
    _SELECTOR_DOMAINS,
    LTS_EXTRACTION_CONTEXT,
    AMD64State,
    InstructionOutcome,
    InstructionOutcomeFamily,
    _concretize_unique_register_read_offset,
    _PclmulEngine,
    _PsadbwEngine,
    _SelectorSplitRequired,
    _u64,
    angr_successors_checked,
    fresh_instruction_state,
    normalize_outcomes,
    source_rip_guard,
)
from ._static_scan import StaticScanScope, StaticSite
from .stages import Engine, Invocation, Rule, RuntimePhase, Stage


@dataclass(frozen=True)
class LoadRequest:
    artifact: Path
    objects: Path | None = None
    sha256: str | None = None
    static_scan: StaticScanScope | None = None
    # None searches ELF paths. An explicit tuple (even empty) is hermetic.
    runtime_files: tuple[Path, ...] | None = None
    library_dirs: tuple[Path, ...] = ()
    strict_deps: bool = False
    runtime_bindings: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ResolvedLoad:
    request: LoadRequest
    closure: Closure


@dataclass(frozen=True)
class At:
    project: _angr.Project
    pc: int
    decoded: StaticSite


@dataclass(frozen=True)
class AttemptRequest:
    site: At
    selectors: tuple[tuple[str, int], ...] = ()
    irsb: IRSB | None = None


class Load(RuntimePhase[ResolvedLoad, _angr.Project]):
    def perform(self, engine: Engine, q: ResolvedLoad) -> _angr.Project:
        return load_object_set(q.request.artifact, closure=q.closure)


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


class PrepareVexBlock(Stage[Lifted, IRSB]):
    def perform(self, engine: Engine, q: Lifted) -> IRSB:
        # Address-based steps must execute the block lifted from the site's exact bytes.
        return q.irsb


class ExecuteLifted(Stage[Lifted, InstructionOutcomeFamily]):
    def perform(self, engine: Engine, q: Lifted) -> InstructionOutcomeFamily:
        pc, decoded = q.site.pc, q.site.decoded
        if q.site.project.arch.name == "AARCH64":
            # VEX can treat authentication hints as no-ops. AArch64 EL0
            # has no key, signed-pointer or exceptional return model here.
            if decoded.mnemonic.startswith(("pac", "aut", "xpac", "braa", "brab",
                                             "blraa", "blrab", "reta", "ldra")):
                raise UnsupportedInstructionError("pointer authentication requires additional state")
            if decoded.mnemonic in {"svc", "hvc", "smc", "hlt", "mrs", "msr", "sys", "sysl"}:
                raise UnsupportedInstructionError(f"{decoded.mnemonic} requires external system semantics")
        if decoded.mnemonic in {"rdtsc", "rdtscp"}:
            raise UnsupportedInstructionError("timestamp counter requires an external clock input")
        irsb = q.irsb
        if (irsb.jumpkind == "Ijk_NoDecode" or irsb.instructions != 1
                or tuple(irsb.instruction_addresses) != (pc,) or irsb.size != decoded.size):
            raise UnsupportedInstructionError(f"VEX cannot lift the decoded instruction at {pc:#x}")
        prepared = engine.call(PrepareVexBlock, q)
        posts = engine.call(AngrAttempt, AttemptRequest(q.site, irsb=prepared))
        return normalize_outcomes(pc, decoded.mnemonic, posts)


class Step(RuntimePhase[At, InstructionOutcomeFamily]):
    def perform(self, engine: Engine, q: At) -> InstructionOutcomeFamily:
        pc = _u64(q.pc, "source")
        decoded = q.decoded
        if q.project.is_hooked(pc):
            raise UnsupportedInstructionError(f"hook overrides the decoded instruction at {pc:#x}")
        block = q.project.factory.block(
            pc, num_inst=1, size=decoded.size, insn_bytes=decoded.instruction_bytes,
        )
        return engine.call(ExecuteLifted, Lifted(q, block))


def always(frame: Invocation) -> bool:
    return True


type Advice[R] = Generator[type[Proceed] | Return[R], R, None]


@Aspect
def publish_attempt_failure(engine: Engine, q: AttemptRequest) -> Advice[tuple[AMD64State, ...]]:
    try:
        yield Proceed
    # Give recovery rules the failure; AttemptFailed re-raises it by default.
    except Exception as error:  # noqa: BLE001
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
    return lifted.site.decoded.mnemonic in {"psadbw", "vpsadbw"}


def under_register_pclmul(frame: Invocation) -> bool:
    outer = frame.nearest_parent(ExecuteLifted)
    if outer is None:
        return False
    lifted = outer.request_for(ExecuteLifted)
    if lifted.site is not frame.request_for(SelectVexEngine).site:
        return False
    raw = lifted.site.decoded.instruction_bytes
    # The pinned lift for legacy REX.W clears the upper destination bits.
    # Restrict this helper to 66, optionally a non-W REX, and a register ModRM.
    return (
        len(raw) in (6, 7)
        and raw[0] == 0x66
        and (len(raw) == 6 or 0x40 <= raw[1] <= 0x47)
        and raw[-5:-2] == b"\x0f\x3a\x44"
        and raw[-2] >= 0xc0
    )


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
    decoded = q.site.decoded
    return is_ud2_instruction({
        "mnemonic": decoded.mnemonic, "bytes": decoded.instruction_bytes.hex(), "size": decoded.size,
    })


def unsigned_division(frame: Invocation) -> bool:
    return frame.request_for(PrepareVexBlock).site.decoded.mnemonic == "div"


@Aspect
def correct_division_fault(engine: Engine, q: Lifted) -> Advice[IRSB]:
    operand, = q.block.capstone.insns[0].operands
    yield Return(unsigned_division_block(q.irsb, operand.size))


def user_hlt(frame: Invocation) -> bool:
    # L0's canonical AMD64 state is explicitly the userspace/CPL3 profile.
    q = frame.request_for(ExecuteLifted)
    b = q.block
    return (q.site.project.arch.name == "AMD64" and q.site.decoded.mnemonic == "hlt"
            and b.vex.instructions == 1
            and b.vex.size == q.site.decoded.size and b.vex.jumpkind == "Ijk_SigTRAP")


def terminal(q: Lifted, *, fault: str, jumpkind: str, writes_ip: bool) -> InstructionOutcomeFamily:
    pc = q.site.pc
    target = z3.BitVecVal(pc, 64, ctx=LTS_EXTRACTION_CONTEXT)
    layout = architecture_layout(q.site.project.arch)
    return InstructionOutcomeFamily(pc, source_rip_guard(pc, layout), (
        InstructionOutcome(
            outcome_id=0, guard=z3.BoolVal(True, ctx=LTS_EXTRACTION_CONTEXT),
            updates={layout.ip_view: target} if writes_ip else {},
            target=target, target_value=pc, jumpkind=jumpkind,
            fault_kind=fault,
        ),
    ))


def arm_undefined(frame: Invocation) -> bool:
    site = frame.request_for(ExecuteLifted).site
    raw = site.decoded.instruction_bytes
    return (site.project.arch.name == "AARCH64" and site.decoded.mnemonic == "udf"
            and len(raw) == 4 and int.from_bytes(raw, "little") >> 16 == 0)


def arm_breakpoint(frame: Invocation) -> bool:
    site = frame.request_for(ExecuteLifted).site
    raw = site.decoded.instruction_bytes
    return (site.project.arch.name == "AARCH64" and site.decoded.mnemonic == "brk"
            and len(raw) == 4 and int.from_bytes(raw, "little") & 0xffe0001f == 0xd4200000)


@Aspect
def return_breakpoint(engine: Engine, q: Lifted) -> Advice[InstructionOutcomeFamily]:
    # A64 reports the address of BRK, not the following word. The exception
    # handler and any resumption are beyond this single-instruction boundary.
    yield Return(terminal(q, fault="signal_trap", jumpkind="Ijk_SigTRAP", writes_ip=True))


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
    Rule(ExecuteLifted, arm_breakpoint, return_breakpoint),
    Rule(ExecuteLifted, arm_undefined, return_ud_fault),
    Rule(ExecuteLifted, exact_ud2, return_ud_fault),
    Rule(ExecuteLifted, user_hlt, return_hlt_fault),
    Rule(ExecuteLifted, is_fprem, return_fprem),
    Rule(PrepareVexBlock, unsigned_division, correct_division_fault),
    Rule(FreshState, preparing_attempt, resolve_unique_register_offset),
    Rule(SelectVexEngine, under_psadbw, use_psadbw_engine),
    Rule(SelectVexEngine, under_register_pclmul, use_pclmul_engine),
    Rule(AngrAttempt, always, publish_attempt_failure),
    Rule(AttemptFailed, needs_selector_split, split_selector),
)
