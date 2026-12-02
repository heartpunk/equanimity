"""Check hand-derived AMD64 relations through the public step boundary."""
from __future__ import annotations
from pathlib import Path
from ayxg.expr import TypedExpr
from equanimity import Image, StepResult

from pathlib import Path
import pytest
import z3
from ayxg.z3 import declaration_variables, expr_to_z3

from equanimity import Equanimity, LoadRequest, UnsupportedInstructionError
from elf import write_fixture


class Symbols(dict[str, z3.ExprRef]):
    """Look up a symbol and verify the expected architectural sort."""
    def bv(self, name: str) -> z3.BitVecRef:
        result = self[name]
        assert isinstance(result, z3.BitVecRef)
        return result

    @property
    def memory(self) -> z3.ArrayRef:
        result = self["mem"]
        assert isinstance(result, z3.ArrayRef)
        return result


def boolean(expr: z3.ExprRef) -> z3.BoolRef:
    assert isinstance(expr, z3.BoolRef)
    return expr


def fixture(path: Path, code: str) -> tuple[Equanimity, Image, int, StepResult, Symbols, z3.Context]:
    write_fixture(path, [("_fixture", 0, bytes.fromhex(code))])
    api = Equanimity()
    image = api.load(LoadRequest(path))
    site = 0x401000
    result = api.step(image, site)
    ctx = z3.Context()
    variables = Symbols(declaration_variables(image.declarations, ctx))
    return api, image, site, result, variables, ctx


def prove(expr: z3.BoolRef) -> None:
    solver = z3.Solver(ctx=expr.ctx)
    solver.set(timeout=10000)
    solver.add(z3.Not(expr))
    assert solver.check() == z3.unsat


@pytest.mark.parametrize("code, count, kind, length", [
    ("4801d8c3", 1, None, 3), ("660ff6c1c3", 1, None, 4),
    ("db07c3", 8, None, 2), ("0f0b", 1, "invalid_opcode", 0),
    ("f390c3", 1, None, 2), ("f0410fb109c3", 1, None, 5),
    ("f4", 1, "general_protection", 0), ("cc", 1, "signal_trap", 1),
])
def test_relation(tmp_path: Path, code: str, count: int, kind: str | None, length: int) -> None:
    api, image, site, step, v, ctx = fixture(tmp_path/"input", code)
    def decode(expr: TypedExpr) -> z3.ExprRef:
        return expr_to_z3(expr, v, ctx)
    prove(decode(step.source_guard) == (v.bv("rip") == site))
    assert len(step.outcomes) == count
    assert len({outcome.outcome_id for outcome in step.outcomes}) == count
    assert len(v) == 91
    for outcome in step.outcomes:
        assert outcome.fault_kind == kind
        assert outcome.target_value == site + length
        assert set(outcome.updates) == set(v)
        post = {name: decode(value) for name, value in outcome.updates.items()}
        guard = z3.And(boolean(decode(step.source_guard)), boolean(decode(outcome.guard)))
        prove(z3.Implies(guard, post["rip"] == outcome.target_value))
        if code.startswith("4801"):
            prove(post["rax"] == v.bv("rax") + v.bv("rbx"))
            prove((post["rflags_ZF"] == 1) == (post["rax"] == 0))
        elif code.startswith("660f"):
            left, right = v.bv("zmm0"), v.bv("zmm1")
            selected = z3.substitute(post["zmm0"], (left, z3.BitVecVal(0, 512, ctx)),
                                     (right, z3.BitVecVal((1 << 128) - 1, 512, ctx)))
            prove(selected == (2040 << 64) + 2040)
        elif code.startswith("db07"):
            prove(z3.Implies(guard, post["ftop"] == v.bv("ftop") - 1))
        elif code.startswith("f041"):
            old = z3.Concat(*[v.memory[v.bv("r9") + i] for i in reversed(range(4))])
            match = old == z3.Extract(31, 0, v.bv("rax"))
            prove(post["rax"] == z3.If(match, v.bv("rax"), z3.ZeroExt(32, old)))
            prove(z3.Implies(z3.Not(match), post["mem"] == v.memory))
        elif code in ("0f0b", "f390c3"):
            for name in set(v) - {"rip"}:
                prove(z3.Implies(guard, post[name] == v[name]))
    prove(z3.Or(*(boolean(decode(o.guard)) for o in step.outcomes)))
    assert step.to_data()["expression_dag"]["encoding"] == "typed-expr-roots-dag-v1"


def test_fchs_clears_c1_at_every_stack_top(tmp_path: Path) -> None:
    _, _, _, step, v, ctx = fixture(tmp_path / "fchs", "d9e0c3")
    top = v.bv("ftop")
    registers = v.bv("fpreg")
    guards = [boolean(expr_to_z3(outcome.guard, v, ctx)) for outcome in step.outcomes]
    assert len(guards) == 8
    prove(z3.Or(*guards))
    full = v.bv("fptag") == 0x0101010101010101
    for outcome, guard in zip(step.outcomes, guards, strict=True):
        assert outcome.fault_kind is None
        assert outcome.target_value == step.address + 2
        post = {name: expr_to_z3(value, v, ctx) for name, value in outcome.updates.items()
                if name in {"fc3210", "fpreg"}}
        # C1 is defined on a full stack. C0, C2, and C3 are undefined.
        status = post["fc3210"]
        assert isinstance(status, z3.BitVecRef)
        prove(z3.Implies(z3.And(full, guard), z3.Extract(9, 9, status) == 0))
        # Exclude NaNs and infinities from the sign-change assertion.
        for slot in range(8):
            lane = z3.Extract(64 * slot + 63, 64 * slot, registers)
            finite = z3.Extract(62, 52, lane) != 0x7ff
            selected = z3.And(full, guard, (top & 7) == slot, finite)
            sign_bit = z3.BitVecVal(1 << (64 * slot + 63), 512, ctx)
            prove(z3.Implies(selected, post["fpreg"] == (registers ^ sign_bit)))


def test_signed_division_and_remainder(tmp_path: Path) -> None:
    _, _, _, step, v, ctx = fixture(tmp_path/"idiv", "48f7f9c3")
    inputs = z3.And(v.bv("rax") == -7, v.bv("rdx") == -1, v.bv("rcx") == 3)
    normal, = [o for o in step.outcomes if o.fault_kind is None]
    prove(z3.Implies(inputs, boolean(expr_to_z3(normal.guard, v, ctx))))
    prove(z3.Implies(inputs, expr_to_z3(normal.updates["rax"], v, ctx) == -2))
    prove(z3.Implies(inputs, expr_to_z3(normal.updates["rdx"], v, ctx) == -1))


def test_signed_simd_comparison(tmp_path: Path) -> None:
    _, _, _, step, v, ctx = fixture(tmp_path/"compare", "660f66c1c3")
    post = expr_to_z3(step.outcomes[0].updates["zmm0"], v, ctx)
    assert isinstance(post, z3.BitVecRef)
    for i in range(4):
        lo, hi = 32*i, 32*i+31
        left, right = (z3.Extract(hi, lo, v.bv(name)) for name in ("zmm0", "zmm1"))
        prove(z3.Extract(hi, lo, post) == z3.If(left > right, z3.BitVecVal(-1,32,ctx), z3.BitVecVal(0,32,ctx)))


def test_indirect_transfer_at_explicit_address(tmp_path: Path) -> None:
    path = tmp_path / "indirect"
    write_fixture(path, [("entry", 0, bytes.fromhex("b807104000ffe0c3"))])
    api = Equanimity()
    image = api.load(LoadRequest(path))
    assert api.step(image, 0x401005).outcomes[0].target_value is None
    with pytest.raises(ValueError, match="one executable image segment"):
        api.step(image, 0)
    with pytest.raises(ValueError, match="unknown image handle"):
        Equanimity().step(image, 0x401005)


def test_unmodeled_step_leaves_next_instruction_available(tmp_path: Path) -> None:
    binary = tmp_path / "fprem1"
    write_fixture(binary, [("_fixture", 0, bytes.fromhex("d9f590"))])
    api = Equanimity()
    image = api.load(LoadRequest(binary))
    with pytest.raises(UnsupportedInstructionError, match="Iop_PRem1F64"):
        api.step(image, 0x401000)
    assert api.step(image, 0x401002).outcomes


@pytest.mark.parametrize(("code", "reason"), [
    ("0f31", "external clock"),
    ("0f01f9", "external clock"),
    ("db28", "loadF80le"),
])
def test_known_missing_model_is_site_local(tmp_path: Path, code: str, reason: str) -> None:
    binary = tmp_path / "unmodeled"
    write_fixture(binary, [("_fixture", 0, bytes.fromhex(code + "90"))])
    api = Equanimity()
    image = api.load(LoadRequest(binary))
    with pytest.raises(UnsupportedInstructionError, match=reason):
        api.step(image, 0x401000)
    assert api.step(image, 0x401000 + len(bytes.fromhex(code))).outcomes
