"""Canonical little-endian 64-bit symbolic instruction state."""

from __future__ import annotations

import importlib
import logging
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import TypedDict, cast, overload
from collections.abc import Callable, Sequence
from angr.state_plugins.inspect import EventType

import angr as _angr
from angr import claripy as _claripy
from ._architecture import ArchitectureLayout, LAZY_FLAGS, architecture_layout

import archinfo
from pyvex import IRSB
import z3


type AMD64State = _angr.SimState[int, _claripy.ast.BV]
type Symbol = _claripy.ast.BV | _claripy.ast.Bool
type MemoryRead = tuple[_claripy.ast.BV, int, z3.ArrayRef]
type ActionValue = tuple[_claripy.ast.BV, frozenset[object]]


class Amd64AdapterError(RuntimeError):
    """The exact instruction does not satisfy the E5 adapter contract."""


FLAG_NAMES = ("CF", "ZF", "SF", "OF", "PF", "AF")
MEMORY_NAME = "mem"
# Derived from the actual installed engine metadata; project-specific extraction
# obtains the layout from project.arch and checks this declaration domain.
AMD64_LAYOUT = architecture_layout(archinfo.ArchAMD64())
REGISTER_NAMES = tuple(s.name for s in AMD64_LAYOUT.storage
                       if s.name not in LAZY_FLAGS)
CANONICAL_NAMES = REGISTER_NAMES + tuple(f"rflags_{n}" for n in FLAG_NAMES) + (MEMORY_NAME,)

LTS_EXTRACTION_CONTEXT = z3.Context()
# Bound memory while retaining translations reused across nearby extraction roots.
_SMT_CACHE_CAPACITY = 4096
_SMT_CACHE: OrderedDict[tuple[type, int], tuple[Symbol, z3.ExprRef]] = OrderedDict()


def clear_smt_translation_cache() -> None:
    """Drop memoized Claripy-to-Z3 AST pairs between independent roots."""
    _SMT_CACHE.clear()


def _remember_smt_translation(
    key: tuple[type, int], ast: Symbol, expression: z3.ExprRef
) -> None:
    _SMT_CACHE[key] = (ast, expression)
    _SMT_CACHE.move_to_end(key)
    if len(_SMT_CACHE) > _SMT_CACHE_CAPACITY:
        _SMT_CACHE.popitem(last=False)
_U64_MAX = (1 << 64) - 1

_angr_ccall = importlib.import_module("angr.engines.vex.claripy.ccall")


def _psadbw_64(left: _claripy.ast.BV, right: _claripy.ast.BV) -> _claripy.ast.BV:
    """VEX amd64g_calculate_mmx_psadbw: eight unsigned byte distances."""
    if left.size() != 64 or right.size() != 64:
        raise Amd64AdapterError("PSADBW helper requires two 64-bit operands")
    total = _claripy.BVV(0, 16)
    for index in range(8):
        a = _claripy.Extract(index * 8 + 7, index * 8, left)
        b = _claripy.Extract(index * 8 + 7, index * 8, right)
        difference = _claripy.If(_claripy.UGE(a, b), a - b, b - a)
        total = total + _claripy.ZeroExt(8, difference)
    return _claripy.ZeroExt(48, total)


class _PsadbwEngine(_angr.engines.UberEngine):
    """Extend the per-extraction VEX engine without modifying angr globally."""

    def _perform_vex_expr_CCall(self, func_name: str, ty: str, args: Sequence[ActionValue],
                                func: Callable[..., object] | None = None) -> ActionValue:
        if func_name == "amd64g_calculate_mmx_psadbw" and func is None:
            if len(args) != 2 or ty != "Ity_I64":
                raise Amd64AdapterError("unexpected PSADBW helper signature")
            # UberEngine's TrackActionsMixin supplies (expression, dependency)
            # pairs and expects the same result/dependency shape back.
            operands, dependencies = zip(*args)
            return _psadbw_64(operands[0], operands[1]), frozenset().union(*dependencies)
        # The pinned TrackActionsMixin has no annotations for this extension point.
        inherited = cast(Callable[..., ActionValue], super()._perform_vex_expr_CCall)
        return inherited(func_name, ty, args, func=func)


def _pclmul_128(left: _claripy.ast.BV, right: _claripy.ast.BV) -> _claripy.ast.BV:
    """Multiply two 64-bit polynomials over GF(2), without reduction."""
    multiplicand = _claripy.ZeroExt(64, left)
    product = _claripy.BVV(0, 128)
    for bit in range(64):
        # Sign extension turns one coefficient of the multiplier into a bit mask.
        mask = _claripy.SignExt(127, _claripy.Extract(bit, bit, right))
        product ^= (multiplicand << bit) & mask
    return product


class _PclmulEngine(_angr.engines.UberEngine):
    """Supply the missing clean helper for a scoped PCLMULQDQ lift."""

    def _perform_vex_expr_CCall(self, func_name: str, ty: str, args: Sequence[ActionValue],
                                func: Callable[..., object] | None = None) -> ActionValue:
        if func_name == "amd64g_calculate_pclmul" and func is None:
            if ty != "Ity_I64" or len(args) != 3 or any(value.size() != 64 for value, _ in args):
                raise Amd64AdapterError("unexpected PCLMULQDQ helper signature")
            operands, dependencies = zip(*args)
            left, right, half = operands
            # VEX selects the two source lanes before calling the helper twice.
            # The third argument selects the low (0) or high (1) result half.
            if half.symbolic or half.concrete_value not in (0, 1):
                raise Amd64AdapterError("unexpected PCLMULQDQ result half")
            low = 64 if half.concrete_value == 1 else 0
            result = _claripy.Extract(low + 63, low, _pclmul_128(left, right))
            return result, frozenset().union(*dependencies)
        inherited = cast(Callable[..., ActionValue], super()._perform_vex_expr_CCall)
        return inherited(func_name, ty, args, func=func)


_AMD64_OP_COPY: int = _angr_ccall.data["AMD64"]["OpTypes"][
    "G_CC_OP_COPY"
]
_AMD64_FLAG_BIT: dict[str, int] = {
    "CF": _angr_ccall.data["AMD64"]["CondBitOffsets"]["G_CC_SHIFT_C"],
    "PF": _angr_ccall.data["AMD64"]["CondBitOffsets"]["G_CC_SHIFT_P"],
    "AF": _angr_ccall.data["AMD64"]["CondBitOffsets"]["G_CC_SHIFT_A"],
    "ZF": _angr_ccall.data["AMD64"]["CondBitOffsets"]["G_CC_SHIFT_Z"],
    "SF": _angr_ccall.data["AMD64"]["CondBitOffsets"]["G_CC_SHIFT_S"],
    "OF": _angr_ccall.data["AMD64"]["CondBitOffsets"]["G_CC_SHIFT_O"],
}


# Keep the AMD64 order stable. Both architectures use lazy VEX condition codes.
def _flag_bits(layout: ArchitectureLayout) -> dict[str, int]:
    if layout.name == "AARCH64":
        return {f"nzcv_{n}": getattr(_angr_ccall, f"ARM64G_CC_SHIFT_{n}") for n in "NZCV"}
    return {f"rflags_{n}": _AMD64_FLAG_BIT[n] for n in FLAG_NAMES}


@dataclass(frozen=True)
class CanonicalDeclaration:
    name: str
    sort: str
    width: int
    index_width: int | None = None


@dataclass(frozen=True)
class InstructionOutcome:
    outcome_id: int
    guard: z3.BoolRef
    updates: Mapping[str, z3.ExprRef]
    target: z3.BitVecRef
    target_value: int | None
    jumpkind: str
    fault_kind: str | None = None


@dataclass(frozen=True)
class InstructionOutcomeFamily:
    source: int
    source_guard: z3.BoolRef
    outcomes: tuple[InstructionOutcome, ...]


class _StateGlobals(TypedDict, total=False):
    _eq_memory_reads: dict[str, MemoryRead]
    _eq_memory_written: bool
    _eq_memory_expr: z3.ArrayRef
    _eq_capture_selectors: bool
    _eq_selector_assignments: dict[str, int]
    _eq_architecture_layout: ArchitectureLayout
    _eq_flag_bvs: dict[str, _claripy.ast.BV]


def _globals(state: AMD64State) -> _StateGlobals:
    # SimState registers the mapping plugin dynamically. L0 owns these keys.
    return cast(_StateGlobals, state.globals)


def _u64(value: object, field: str) -> int:
    if type(value) is not int or not 0 <= value <= _U64_MAX:
        raise Amd64AdapterError(f"{field} must be an unsigned 64-bit integer")
    return value


def canonical_declarations(arch: archinfo.Arch | None = None) -> tuple[CanonicalDeclaration, ...]:
    layout = AMD64_LAYOUT if arch is None else architecture_layout(arch)
    return (
        tuple(
            CanonicalDeclaration(item.name, "bv", item.bits)
            for item in layout.storage if item.name not in LAZY_FLAGS
        )
        + tuple(
            CanonicalDeclaration(name, "bv", 1)
            for name in _flag_bits(layout)
        )
        + (CanonicalDeclaration(MEMORY_NAME, "array", 8, layout.address_bits),)
    )


def declaration(name: str) -> CanonicalDeclaration:
    for item in canonical_declarations():
        if item.name == name:
            return item
    raise Amd64AdapterError(f"unknown canonical AMD64 declaration {name!r}")


@cache
def canonical_register(name: str) -> z3.BitVecRef:
    if name not in REGISTER_NAMES:
        raise Amd64AdapterError(f"unknown canonical AMD64 register {name!r}")
    return z3.BitVec(name, AMD64_LAYOUT.register(name).bits, ctx=LTS_EXTRACTION_CONTEXT)


@cache
def canonical_register_view(name: str) -> z3.BitVecRef:
    """Read a metadata-derived alias without introducing independent state."""
    try:
        view = AMD64_LAYOUT.view(name)
        backing = canonical_register(view.storage_name)
    except (StopIteration, Amd64AdapterError) as error:
        raise Amd64AdapterError(f"register view {name!r} has no independent canonical backing") from error
    if view.size_bytes * 8 == backing.size():
        return backing
    low = view.byte_offset * 8
    if AMD64_LAYOUT.register_endness == "Iend_BE":
        low = backing.size() - low - view.size_bytes * 8
    return z3.Extract(low + view.size_bytes * 8 - 1, low, backing)


@cache
def canonical_flag(name: str) -> z3.BitVecRef:
    if name not in FLAG_NAMES:
        raise Amd64AdapterError(f"unknown canonical AMD64 flag {name!r}")
    return z3.BitVec(
        f"rflags_{name}",
        1,
        ctx=LTS_EXTRACTION_CONTEXT,
    )


@cache
def canonical_memory() -> z3.ArrayRef:
    address = z3.BitVecSort(AMD64_LAYOUT.address_bits, ctx=LTS_EXTRACTION_CONTEXT)
    byte = z3.BitVecSort(8, ctx=LTS_EXTRACTION_CONTEXT)
    return z3.Array(MEMORY_NAME, address, byte)


@overload
def claripy_to_z3(ast: _claripy.ast.BV) -> z3.BitVecRef: ...
@overload
def claripy_to_z3(ast: _claripy.ast.Bool) -> z3.BoolRef: ...
def claripy_to_z3(ast: Symbol) -> z3.ExprRef:
    """Cross the Angr boundary into the dedicated extraction context."""

    key = (type(ast), ast.hash())
    cached = _SMT_CACHE.get(key)
    if cached is not None and ast.identical(cached[0]):
        _SMT_CACHE.move_to_end(key)
        return cached[1]
    if ast.op == "BoolV":
        expression: z3.ExprRef = z3.BoolVal(_claripy.is_true(cast(_claripy.ast.Bool, ast)), ctx=LTS_EXTRACTION_CONTEXT)
        _remember_smt_translation(key, ast, expression)
        return expression
    # Public self-contained SMT export supplies declarations and preserves
    # symbol names; Z3 parses it directly into the extraction context.
    result_name = "__eq_smt_result"
    while result_name in ast.variables:
        result_name += "_"
    result = (_claripy.BoolS(result_name, explicit_name=True)
              if isinstance(ast, _claripy.ast.Bool) else
              _claripy.BVS(result_name, ast.size(), explicit_name=True))
    transport = _claripy.Solver()
    transport.add(result == ast)
    smt = transport.to_smt2()
    try:
        formula = z3.parse_smt2_string(smt, ctx=LTS_EXTRACTION_CONTEXT)
    except z3.Z3Exception as error:
        raise Amd64AdapterError(f"public Angr SMT export failed to parse: {error}\n{smt}") from error
    if len(formula) != 1 or not z3.is_eq(formula[0]):
        raise Amd64AdapterError("Angr SMT export did not retain the result equality")
    lhs, rhs = formula[0].children()
    expression = rhs if str(lhs) == result_name else lhs
    if str(lhs) != result_name and str(rhs) != result_name:
        raise Amd64AdapterError("Angr SMT export lost the result symbol")
    _remember_smt_translation(key, ast, expression)
    return expression


def load_le(
    memory: z3.ArrayRef,
    address: z3.BitVecRef,
    size: int,
) -> z3.BitVecRef:
    """Load one byte-aligned little-endian value from canonical memory."""

    _require_memory_shape(memory, address)
    if type(size) is not int or size <= 0:
        raise Amd64AdapterError("memory access size must be positive")
    bytes_high_to_low = tuple(
        z3.Select(
            memory,
            address + z3.BitVecVal(
                offset,
                64,
                ctx=LTS_EXTRACTION_CONTEXT,
            ),
        )
        for offset in reversed(range(size))
    )
    if len(bytes_high_to_low) == 1:
        return bytes_high_to_low[0]
    return z3.Concat(*bytes_high_to_low)


def store_le(
    memory: z3.ArrayRef,
    address: z3.BitVecRef,
    value: z3.BitVecRef,
    size: int,
) -> z3.ArrayRef:
    """Store one byte-aligned little-endian value into canonical memory."""

    _require_memory_shape(memory, address)
    if (
        type(size) is not int
        or size <= 0
        or not z3.is_bv(value)
        or value.ctx != LTS_EXTRACTION_CONTEXT
        or value.size() != size * 8
    ):
        raise Amd64AdapterError("memory store value has the wrong width")
    result = memory
    for offset in range(size):
        result = z3.Store(
            result,
            address + z3.BitVecVal(
                offset,
                64,
                ctx=LTS_EXTRACTION_CONTEXT,
            ),
            z3.Extract(offset * 8 + 7, offset * 8, value),
        )
    return result


def _require_memory_shape(
    memory: z3.ArrayRef,
    address: z3.BitVecRef,
) -> None:
    if (
        not z3.is_array(memory)
        or memory.ctx != LTS_EXTRACTION_CONTEXT
        or memory.domain().size() != 64
        or memory.range().size() != 8
        or not z3.is_bv(address)
        or address.ctx != LTS_EXTRACTION_CONTEXT
        or address.size() != 64
    ):
        raise Amd64AdapterError(
            "memory and address must be extraction-context BV64-to-BV8/BV64"
        )


def source_rip_guard(source: int, layout: ArchitectureLayout = AMD64_LAYOUT) -> z3.BoolRef:
    source = _u64(source, "source")
    pc = z3.BitVec(layout.ip_view, layout.address_bits, ctx=LTS_EXTRACTION_CONTEXT)
    return pc == z3.BitVecVal(
        source,
        layout.address_bits,
        ctx=LTS_EXTRACTION_CONTEXT,
    )


def require_mirrored_rip(
    target: z3.ExprRef,
    post_rip: z3.ExprRef,
) -> None:
    if (
        not z3.is_bv(target)
        or not z3.is_bv(post_rip)
        or target.size() != 64
        or post_rip.size() != 64
        or target.ctx != LTS_EXTRACTION_CONTEXT
        or post_rip.ctx != LTS_EXTRACTION_CONTEXT
    ):
        raise Amd64AdapterError(
            "target and post-rip must be extraction-context BV64 expressions"
        )
    solver = z3.Solver(ctx=LTS_EXTRACTION_CONTEXT)
    solver.add(target != post_rip)
    if solver.check() != z3.unsat:
        raise Amd64AdapterError("target and post-rip disagree semantically")


def _initial_cc_dep1(flag_bvs: Mapping[str, _claripy.ast.BV],
                     bits: Mapping[str, int]) -> _claripy.ast.BV:
    pieces: list[_claripy.ast.BV] = []
    next_bit = 63
    for name, bit in sorted(
        bits.items(),
        key=lambda item: -item[1],
    ):
        if next_bit > bit:
            pieces.append(_claripy.BVV(0, next_bit - bit))
        pieces.append(flag_bvs[name])
        next_bit = bit - 1
    if next_bit >= 0:
        pieces.append(_claripy.BVV(0, next_bit + 1))
    return _claripy.Concat(*pieces)


def _access_size(value: int | _claripy.ast.BV, field: str) -> int:
    try:
        size = int(value) if not hasattr(value, "op") else (
            int(cast(_claripy.ast.BV, value).args[0]) if value.op == "BVV" else 0
        )
    except (TypeError, ValueError):
        size = 0
    if size <= 0:
        raise Amd64AdapterError(f"{field} has unknown or invalid width")
    return size


def _preserve_symbolic_memory_addresses(state: AMD64State) -> None:
    """Keep hooked memory accesses parametric in their symbolic addresses."""

    if state.inspect.address_concretization_action in {"load", "store"}:
        state.inspect.address_concretization_add_constraints = False


def _memory_read_hook(state: AMD64State) -> None:
    address = state.inspect.mem_read_address
    if address is None:
        raise Amd64AdapterError("memory read is missing its address")
    if state.inspect.mem_read_expr is not None:
        raise Amd64AdapterError("memory read already has a value before loading")
    size = _access_size(state.inspect.mem_read_length, "memory read")

    placeholders = dict(_globals(state).get("_eq_memory_reads", {}))
    name = f"__eq_memory_read_{len(placeholders)}__"
    placeholder = _claripy.BVS(name, size * 8, explicit_name=True)
    placeholders[name] = (
        address,
        size,
        _globals(state)["_eq_memory_expr"],
    )
    _globals(state)["_eq_memory_reads"] = placeholders
    state.inspect.mem_read_expr = placeholder


def _memory_write_hook(state: AMD64State) -> None:
    address = state.inspect.mem_write_address
    value = state.inspect.mem_write_expr
    condition = state.inspect.mem_write_condition
    if address is None or value is None:
        raise Amd64AdapterError("memory write is missing address or value")
    size = _access_size(state.inspect.mem_write_length, "memory write")
    address_z3 = claripy_to_z3(address)
    value_z3 = claripy_to_z3(value)
    current = _globals(state)["_eq_memory_expr"]
    updated = store_le(current, address_z3, value_z3, size)
    if isinstance(condition, bool):
        condition_z3: z3.BoolRef | None = z3.BoolVal(condition, ctx=LTS_EXTRACTION_CONTEXT)
    else:
        condition_z3 = claripy_to_z3(condition) if condition is not None else None
    if condition_z3 is not None:
        updated = z3.If(condition_z3, updated, current)
    _globals(state)["_eq_memory_expr"] = updated
    _globals(state)["_eq_memory_written"] = True


# VEX represents these architectural finite selectors in larger BV storage.
# Splitting is demand-driven: integer instructions do not pay the FP cross-product.
_SELECTOR_DOMAINS = {
    "d": (1, (1 << 64) - 1),
    "sseround": tuple(range(4)),
    "fpround": tuple(range(4)),
    "ftop": tuple(range(8)),
    "fpcr": tuple(mode << 22 for mode in range(4)),
}
_SELECTOR_MASKS = {"ftop": 7, "fpcr": 3 << 22}
_AMD64_SELECTORS = tuple(n for n in _SELECTOR_DOMAINS if n != "fpcr")


class _SelectorSplitRequired(Exception):
    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(name)


def _concretize_unique_register_read_offset(state: AMD64State) -> None:
    """Normalize only register-file offsets fixed by current state constraints.

    VEX may calculate an x87 slot using a symbolic FTOP value whose low bits
    have already been split. Its expression can remain syntactically symbolic
    even when every satisfying state picks the same register-file byte.
    """
    if not _globals(state).get("_eq_capture_selectors", False):
        return
    offset = state.inspect.reg_read_offset
    if hasattr(offset, "op") and offset.op != "BVV":
        values = state.solver.eval_upto(offset, 2)
        if len(values) != 1:
            raise Amd64AdapterError(
                "symbolic register-file offset cannot identify selector domain"
            )
        state.inspect.reg_read_offset = values[0]


def _unique_fpcr_mode(state: AMD64State) -> None:
    # VEX derives the 32-bit rounding argument by swapping FPCR[23:22]
    # with shifts and masks. angr otherwise defaults to nearest when that
    # argument is syntactically symbolic. Only replace a proven singleton.
    expr = state.inspect.tmp_write_expr
    if isinstance(expr, _claripy.ast.BV) and expr.size() == 32 and expr.variables == {"fpcr"}:
        values = state.solver.eval_upto(expr, 2)
        if len(values) == 1 and values[0] in range(4):
            state.inspect.tmp_write_expr = _claripy.BVV(values[0], 32)


def _selector_read_hook(state: AMD64State) -> None:
    if not _globals(state).get("_eq_capture_selectors", False):
        return
    offset = state.inspect.reg_read_offset
    if hasattr(offset, "op"):
        if offset.op != "BVV":
            raise Amd64AdapterError("symbolic register-file offset cannot identify selector domain")
        offset = int(offset.args[0])
    size = _access_size(state.inspect.reg_read_length, "register read")
    layout = _globals(state)["_eq_architecture_layout"]
    names = ("fpcr",) if layout.name == "AARCH64" else _AMD64_SELECTORS
    for name in names:
        item = layout.register(name)
        if offset < item.offset + item.size_bytes and item.offset < offset + size:
            expression = state.inspect.reg_read_expr
            if expression is not None and expression.symbolic:
                if name in _globals(state).get("_eq_selector_assignments", {}) and name in _SELECTOR_MASKS:
                    # Masked selectors keep the other register bits symbolic.
                    # VEX consumes the x87 slot or the AArch64 FPCR mode.
                    continue
                if name in _globals(state).get("_eq_selector_assignments", {}):
                    raise Amd64AdapterError(
                        f"selector {name} became symbolic inside one instruction; exact splitting unavailable")
                raise _SelectorSplitRequired(name)


def fresh_instruction_state(
    project: _angr.Project, source: int, *, selector_assignments: Mapping[str, int] | None = None,
) -> AMD64State:
    """Create the canonical symbolic pre-state for one real instruction."""

    source = _u64(source, "source")
    layout = architecture_layout(project.arch)
    state = cast(AMD64State, project.factory.blank_state(addr=source))
    state.options.add(_angr.options.NO_IP_CONCRETIZATION)
    state.options.add(_angr.options.PRODUCE_ZERODIV_SUCCESSORS)
    state.options.add(_angr.options.TRACK_MEMORY_ACTIONS)
    state.options.add(_angr.options.TRACK_REGISTER_ACTIONS)
    state.options.add(_angr.options.SYMBOLIC_WRITE_ADDRESSES)
    state.options.add(_angr.options.UNDER_CONSTRAINED_SYMEXEC)
    state.options.discard(_angr.options.UNICORN)
    if layout.name == "AMD64" and layout != AMD64_LAYOUT:
        raise Amd64AdapterError("project architecture layout differs from canonical declaration layout")
    _globals(state)["_eq_architecture_layout"] = layout
    for item in layout.storage:
        if item.name in LAZY_FLAGS:
            continue
        state.registers.store(item.offset, _claripy.BVS(item.name, item.bits, explicit_name=True),
                              size=item.size_bytes, endness=project.arch.register_endness)
    state.registers.store(project.arch.ip_offset, _claripy.BVV(source, project.arch.bits),
                          size=project.arch.bytes, endness=project.arch.register_endness)

    assignments = dict(selector_assignments or {})
    if "fpcr" in assignments:
        state.inspect.b(EventType.TMP_WRITE, when=_angr.BP_BEFORE, action=_unique_fpcr_mode)
    for name, selected in assignments.items():
        if name not in _SELECTOR_DOMAINS or selected not in _SELECTOR_DOMAINS[name]:
            raise Amd64AdapterError(f"invalid explicit selector assignment {name}={selected}")
        item = layout.register(name)
        symbol = _claripy.BVS(name, item.bits, explicit_name=True)
        mask = _SELECTOR_MASKS.get(name)
        if mask is None:
            chosen = _claripy.BVV(selected, item.bits)
            state.add_constraints(symbol == selected)
        else:
            state.add_constraints((symbol & mask) == selected)
            chosen = (symbol & ((1 << item.bits) - 1 - mask)) | selected
        state.registers.store(item.offset, chosen, size=item.size_bytes,
                              endness=project.arch.register_endness)
    _globals(state)["_eq_selector_assignments"] = assignments
    _globals(state)["_eq_capture_selectors"] = True
    state.inspect.b(EventType.REG_READ, when=_angr.BP_AFTER, action=_selector_read_hook)

    bits = _flag_bits(layout)
    flag_bvs = {n: _claripy.BVS(n, 1, explicit_name=True) for n in bits}
    copy = _angr_ccall.ARM64G_CC_OP_COPY if layout.name == "AARCH64" else _AMD64_OP_COPY
    state.regs.cc_op = _claripy.BVV(copy, 64)
    state.regs.cc_dep1 = _initial_cc_dep1(flag_bvs, bits)
    state.regs.cc_dep2 = _claripy.BVV(0, 64)
    state.regs.cc_ndep = _claripy.BVV(0, 64)
    _globals(state)["_eq_flag_bvs"] = flag_bvs
    _globals(state)["_eq_memory_expr"] = canonical_memory()
    _globals(state)["_eq_memory_reads"] = {}
    _globals(state)["_eq_memory_written"] = False
    state.inspect.b(
        EventType.ADDRESS_CONCRETIZATION,
        when=_angr.BP_BEFORE,
        action=_preserve_symbolic_memory_addresses,
    )
    state.inspect.b(
        EventType.MEM_READ,
        when=_angr.BP_BEFORE,
        action=_memory_read_hook,
    )
    state.inspect.b(
        EventType.MEM_WRITE,
        when=_angr.BP_AFTER,
        action=_memory_write_hook,
    )
    return state


def _resolve_memory_reads[T: z3.ExprRef](
    expression: T,
    reads: Mapping[str, MemoryRead],
) -> T:
    replacements: list[tuple[z3.ExprRef, z3.ExprRef]] = []
    for name, (address, size, memory_at_read) in reads.items():
        address_z3 = claripy_to_z3(address)
        if replacements:
            address_z3 = z3.substitute(address_z3, *replacements)
            memory_at_read = z3.substitute(memory_at_read, *replacements)
        placeholder = z3.BitVec(
            name,
            size * 8,
            ctx=LTS_EXTRACTION_CONTEXT,
        )
        replacements.append(
            (placeholder, load_le(memory_at_read, address_z3, size))
        )
    if replacements:
        return z3.substitute(expression, *replacements)
    return expression


def _arm64_flags(post: AMD64State, op: _claripy.ast.BV) -> _claripy.ast.BV:
    # CCMP and CCMN select the lazy operation itself. Evaluate each arm
    # against the same (possibly conditional) dependencies, then reassemble
    # under the original guard. Choosing one concrete opcode loses a path.
    if op.op == "If":
        guard, yes, no = op.args
        return _claripy.If(guard, _arm64_flags(post, yes), _arm64_flags(post, no))
    if op.symbolic:
        raise Amd64AdapterError("unsupported symbolic AArch64 flags operation")
    return cast(_claripy.ast.BV, _angr_ccall.arm64g_calculate_flags_nzcv(
        post, op, post.regs.cc_dep1, post.regs.cc_dep2, post.regs.cc_ndep))


def _post_flag_updates(
    post: AMD64State,
    source: int,
    reads: Mapping[str, MemoryRead],
) -> dict[str, z3.ExprRef]:
    from angr.errors import SimCCallError, SimError

    errors: tuple[type[BaseException], ...] = (SimError, SimCCallError)
    try:
        CCallMultivaluedException = getattr(importlib.import_module("angr.errors"), "CCallMultivaluedException")

        errors += (CCallMultivaluedException,)
    except AttributeError:
        pass

    try:
        if post.arch.name == "AARCH64":
            flags = _arm64_flags(post, cast(_claripy.ast.BV, post.regs.cc_op))
        else:
            flags = cast(_claripy.ast.BV, post.regs.rflags)
    except errors as exc:
        raise Amd64AdapterError(
            f"instruction at {source:#x} has unsupported flag state"
        ) from exc

    updates: dict[str, z3.ExprRef] = {}
    for name, bit in _flag_bits(_globals(post)["_eq_architecture_layout"]).items():
        value = _resolve_memory_reads(
            claripy_to_z3(_claripy.Extract(bit, bit, flags)),
            reads,
        )
        if not value.eq(z3.BitVec(name, 1, ctx=LTS_EXTRACTION_CONTEXT)):
            updates[name] = value
    return updates


def _post_updates(post: AMD64State, source: int) -> dict[str, z3.ExprRef]:
    reads = _globals(post).get("_eq_memory_reads", {})
    updates: dict[str, z3.ExprRef] = {}
    layout = _globals(post)["_eq_architecture_layout"]
    for item in layout.storage:
        if item.name in LAZY_FLAGS or item.name == layout.ip_view:
            continue
        value = _resolve_memory_reads(
            claripy_to_z3(post.registers.load(item.offset, size=item.size_bytes,
                                            endness=post.arch.register_endness)), reads)
        if not value.eq(z3.BitVec(item.name, item.bits, ctx=LTS_EXTRACTION_CONTEXT)):
            updates[item.name] = value
    updates.update(_post_flag_updates(post, source, reads))
    return updates


def _symbolic_target_update(
    post: AMD64State,
    updates: dict[str, z3.ExprRef],
) -> tuple[z3.BitVecRef, int | None]:
    target = _resolve_memory_reads(
        claripy_to_z3(post.registers.load(post.arch.ip_offset, size=post.arch.bytes,
                                       endness=post.arch.register_endness)),
        _globals(post).get("_eq_memory_reads", {}),
    )
    if not z3.is_bv(target) or target.size() != 64:
        raise Amd64AdapterError("instruction target is not BV64")
    ip = _globals(post)["_eq_architecture_layout"].ip_view
    updates[ip] = target
    require_mirrored_rip(target, updates[ip])
    simplified = z3.simplify(target)
    target_value = (
        simplified.as_long() if z3.is_bv_value(simplified) else None
    )
    return target, target_value


class _EngineFallbackCapture(logging.Handler):
    """Fail closed if the public engine reports a symbolic-rounding fallback."""
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        message = record.getMessage()
        if "symbolic rounding mode found" in message:
            self.messages.append(message)


def _architectural_fault_kind(mnemonic: str, jumpkind: str) -> str | None:
    if jumpkind == "Ijk_SigFPE_IntDiv":
        return "integer_division"
    if jumpkind == "Ijk_SigTRAP":
        if mnemonic == "hlt":
            return "general_protection"
        return "signal_trap"
    return None


def angr_successors_checked(
    project: _angr.Project, state: AMD64State, source: int, vex: _angr.engines.UberEngine | None,
    *, irsb: IRSB | None = None,
) -> tuple[AMD64State, ...]:
    capture = _EngineFallbackCapture()
    logger = logging.getLogger("angr.engines.vex.claripy.irop")
    logger.addHandler(capture)
    try:
        options = {} if vex is None else {"engine": vex}
        posts = project.factory.successors(state, num_inst=1, irsb=irsb, **options).all_successors
        if capture.messages:
            raise Amd64AdapterError(
                f"instruction at {source:#x} requested unsupported symbolic rounding: "
                f"{capture.messages}"
            )
    finally:
        logger.removeHandler(capture)
    # angr retains impossible branches in all_successors. A concretely false
    # exit (e.g. fall-through from DIV AH) can have an empty constraint list.
    possible = tuple(post for post in posts if not post.scratch.guard.is_false())
    for post in possible:
        _globals(post)["_eq_capture_selectors"] = False
    return possible


def normalize_outcomes(source: int, mnemonic: str, successors: tuple[AMD64State, ...]) -> InstructionOutcomeFamily:
    if not successors:
        raise Amd64AdapterError(f"instruction at {source:#x} has no outcomes")
    outcomes = []
    for outcome_id, post in enumerate(successors):
        reads = _globals(post).get("_eq_memory_reads", {})
        constraints = [
            _resolve_memory_reads(claripy_to_z3(c), reads)
            for c in post.solver.constraints
        ]
        guard = (z3.And(*constraints) if constraints else
                 z3.BoolVal(True, ctx=LTS_EXTRACTION_CONTEXT))
        updates = _post_updates(post, source)
        if _globals(post)["_eq_memory_written"]:
            updates[MEMORY_NAME] = _resolve_memory_reads(
                _globals(post)["_eq_memory_expr"], reads,
            )
        target, target_value = _symbolic_target_update(post, updates)
        jumpkind = post.history.jumpkind
        assert jumpkind is not None
        outcomes.append(InstructionOutcome(
            outcome_id=outcome_id,
            guard=guard,
            updates=updates,
            target=target,
            target_value=target_value,
            jumpkind=jumpkind,
            fault_kind=_architectural_fault_kind(
                mnemonic,
                jumpkind,
            ),
        ))
    layout = _globals(successors[0])["_eq_architecture_layout"]
    return InstructionOutcomeFamily(source, source_rip_guard(source, layout), tuple(outcomes))
