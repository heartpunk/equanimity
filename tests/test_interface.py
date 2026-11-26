"""Check hand-derived AMD64 relations through the public occurrence boundary."""
from dataclasses import replace
from hashlib import sha256

import pytest
import z3
from ayxg.z3 import declaration_variables, expr_to_z3

from equanimity import Equanimity, LoadRequest, exact_symbol_inventory_policy
from elf import write_fixture


def fixture(path, code, **options):
    write_fixture(path, [("_fixture", 0, bytes.fromhex(code))])
    api = Equanimity()
    request = LoadRequest(path, exact_symbol_inventory_policy(("_fixture",), open_transfers=True), **options)
    image = api.load(request)
    cfg = api.cfg(image)
    site = cfg.occurrences[0]
    assert site.image_sha256 == sha256(path.read_bytes()).hexdigest()
    assert site.function_owners == ("_fixture",)
    assert site.instruction_bytes == code[:2 * len(bytes.fromhex(site.instruction_bytes))]
    result = api.step(image, site)
    ctx = z3.Context()
    variables = declaration_variables(image.declarations, ctx)
    return api, image, cfg, result, variables, ctx


def prove(expr):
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
def test_relation(tmp_path, code, count, kind, length):
    api, image, cfg, step, v, ctx = fixture(tmp_path/"input", code)
    site = cfg.occurrences[0]
    def decode(expr):
        return expr_to_z3(expr, v, ctx)
    prove(decode(step.source_guard) == (v["rip"] == site.canonical_address))
    assert len(step.outcomes) == count
    assert len({outcome.outcome_id for outcome in step.outcomes}) == count
    assert len(v) == 91
    for outcome in step.outcomes:
        assert outcome.fault_kind == kind
        assert outcome.target_value == site.canonical_address + length
        assert set(outcome.updates) == set(v)
        post = {name: decode(value) for name, value in outcome.updates.items()}
        guard = z3.And(decode(step.source_guard), decode(outcome.guard))
        prove(z3.Implies(guard, post["rip"] == outcome.target_value))
        if code.startswith("4801"):
            prove(post["rax"] == v["rax"] + v["rbx"])
            prove((post["rflags_ZF"] == 1) == (post["rax"] == 0))
        elif code.startswith("660f"):
            left, right = v["zmm0"], v["zmm1"]
            selected = z3.substitute(post["zmm0"], (left, z3.BitVecVal(0, 512, ctx)),
                                     (right, z3.BitVecVal((1 << 128) - 1, 512, ctx)))
            prove(selected == (2040 << 64) + 2040)
        elif code.startswith("db07"):
            prove(z3.Implies(guard, post["ftop"] == v["ftop"] - 1))
        elif code.startswith("f041"):
            old = z3.Concat(*[v["mem"][v["r9"] + i] for i in reversed(range(4))])
            match = old == z3.Extract(31, 0, v["rax"])
            prove(post["rax"] == z3.If(match, v["rax"], z3.ZeroExt(32, old)))
            prove(z3.Implies(z3.Not(match), post["mem"] == v["mem"]))
        elif code in ("0f0b", "f390c3"):
            for name in set(v) - {"rip"}:
                prove(z3.Implies(guard, post[name] == v[name]))
    prove(z3.Or(*(decode(o.guard) for o in step.outcomes)))
    with pytest.raises(ValueError):
        api.step(image, replace(site, instruction_bytes="00"))
    with pytest.raises(ValueError):
        api.step(image, site.canonical_address)
    assert step.to_data()["expression_dag"]["encoding"] == "typed-expr-roots-dag-v1"


def test_signed_division_and_remainder(tmp_path):
    _, _, _, step, v, ctx = fixture(tmp_path/"idiv", "48f7f9c3")
    inputs = z3.And(v["rax"] == -7, v["rdx"] == -1, v["rcx"] == 3)
    normal, = [o for o in step.outcomes if o.fault_kind is None]
    prove(z3.Implies(inputs, expr_to_z3(normal.guard, v, ctx)))
    prove(z3.Implies(inputs, expr_to_z3(normal.updates["rax"], v, ctx) == -2))
    prove(z3.Implies(inputs, expr_to_z3(normal.updates["rdx"], v, ctx) == -1))


def test_signed_simd_comparison(tmp_path):
    _, _, _, step, v, ctx = fixture(tmp_path/"compare", "660f66c1c3")
    post = expr_to_z3(step.outcomes[0].updates["zmm0"], v, ctx)
    for i in range(4):
        lo, hi = 32*i, 32*i+31
        left, right = (z3.Extract(hi, lo, v[name]) for name in ("zmm0", "zmm1"))
        prove(z3.Extract(hi, lo, post) == z3.If(left > right, z3.BitVecVal(-1,32,ctx), z3.BitVecVal(0,32,ctx)))
