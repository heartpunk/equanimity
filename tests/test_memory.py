from __future__ import annotations

from pathlib import Path
import pytest
import z3
from ayxg.z3 import expr_to_z3

from test_interface import boolean, fixture, prove
from ayxg.expr import TypedExpr


def word(memory: z3.ArrayRef, address: z3.BitVecRef, size: int) -> z3.BitVecRef:
    return z3.Concat(*(memory[address + i] for i in reversed(range(size)))) if size > 1 else memory[address]


def store(memory: z3.ArrayRef, address: z3.BitVecRef, value: z3.BitVecRef, size: int) -> z3.ArrayRef:
    for i in range(size):
        memory = z3.Store(memory, address + i, z3.Extract(8*i + 7, 8*i, value))
    return memory


@pytest.mark.parametrize("code,size", [("f0410fb109", 4), ("f00fc70f", 8)])
def test_conditional_write(tmp_path: Path, code: str, size: int) -> None:
    _, _, _, step, v, ctx = fixture(tmp_path/"compare", code + "c3")
    outcome, = step.outcomes
    def decode(expr: TypedExpr) -> z3.ExprRef:
        return expr_to_z3(expr, v, ctx)
    def low(name: str) -> z3.BitVecRef:
        return z3.Extract(31, 0, v.bv(name))
    address = v.bv("r9") if size == 4 else v.bv("rdi")
    old = word(v.memory, address, size)
    expected = low("rax") if size == 4 else z3.Concat(low("rdx"), low("rax"))
    desired = low("rcx") if size == 4 else z3.Concat(low("rcx"), low("rbx"))
    match = old == expected
    post = decode(outcome.updates["mem"])
    for branch, memory in [(match, store(v.memory, address, desired, size)), (~match, v.memory)]:
        guard = z3.And(boolean(decode(step.source_guard)), boolean(decode(outcome.guard)), branch)
        witness = z3.Solver(ctx=ctx)
        witness.add(guard, z3.Extract(63, 32, v.bv("rax")) == 0x12345678)
        assert witness.check() == z3.sat
        prove(z3.Implies(guard, post == memory))
    if size == 4:
        prove(decode(outcome.updates["rax"]) == z3.If(match, v.bv("rax"), z3.ZeroExt(32, old)))


@pytest.mark.parametrize("size,load,save", [(1,"8a07","8807"), (2,"668b07","668907"),
                                          (4,"8b07","8907"), (8,"488b07","488907")])
def test_little_endian_access(tmp_path: Path, size: int, load: str, save: str) -> None:
    for code in (load, save):
        _, _, _, step, v, ctx = fixture(tmp_path/"memory", code + "c3")
        outcome, = step.outcomes
        at = v.bv("rdi")
        old = word(v.memory, at, size)
        if code == load:
            value = (old if size == 8 else z3.ZeroExt(32, old) if size == 4 else
                     z3.Concat(z3.Extract(63, size*8, v.bv("rax")), old))
            prove(expr_to_z3(outcome.updates["rax"], v, ctx) == value)
        else:
            prove(expr_to_z3(outcome.updates["mem"], v, ctx) == store(v.memory, at, v.bv("rax"), size))


def test_rep_movsb_memory_depends_on_count(tmp_path: Path) -> None:
    _, _, _, step, v, ctx = fixture(tmp_path/"rep", "f3a4c3")
    src, dst, count = (v.bv(name) for name in ("rsi", "rdi", "rcx"))
    zero = count == 0
    expected = z3.If(zero, v.memory, z3.Store(v.memory, dst, v.memory[src]))
    saw_zero = saw_nonzero = False
    for outcome in step.outcomes:
        guard = boolean(expr_to_z3(outcome.guard, v, ctx))
        post = expr_to_z3(outcome.updates["mem"], v, ctx)
        prove(z3.Implies(guard, post == expected))
        solver = z3.Solver(ctx=ctx)
        solver.add(guard, zero)
        saw_zero |= solver.check() == z3.sat
        solver = z3.Solver(ctx=ctx)
        solver.add(guard, ~zero)
        saw_nonzero |= solver.check() == z3.sat
    assert saw_zero and saw_nonzero


def test_step_wire_has_only_transformer_roots(tmp_path: Path) -> None:
    import json
    _, _, _, step, _, _ = fixture(tmp_path/"cmp", "f0410fb109c3")
    wire = json.loads(json.dumps(step.to_data()))
    outcome, = wire["outcomes"]
    assert set(outcome) == {
        "outcome_id", "guard", "updates", "target", "target_value", "jumpkind", "fault_kind",
    }
    indices = [wire["source_guard"], outcome["guard"], *outcome["updates"], outcome["target"]]
    dag = wire["expression_dag"]
    assert indices == list(range(len(dag["roots"])))
    memory_index = list(step.outcomes[0].updates).index("mem")
    memory_node = dag["nodes"][dag["roots"][outcome["updates"][memory_index]]]
    assert memory_node["sort"]["kind"] == "array"


@pytest.mark.parametrize("code", ["ffd0", "e800200000", "ffd0c3", "e800200000c3"])
def test_open_call_stack_return_and_target(tmp_path: Path, code: str) -> None:
    api, image, site, step, v, ctx = fixture(tmp_path/"call", code)
    outcome, = step.outcomes
    size = 2 if code.startswith("ff") else 5
    following = site + size
    target = v.bv("rax") if size == 2 else following + 0x2000
    def decode(expr: TypedExpr) -> z3.ExprRef:
        return expr_to_z3(expr, v, ctx)
    prove(decode(outcome.target) == target)
    prove(decode(outcome.updates["rsp"]) == v.bv("rsp") - 8)
    prove(decode(outcome.updates["mem"]) ==
          store(v.memory, v.bv("rsp")-8, z3.BitVecVal(following, 64, ctx), 8))
    if code.endswith("c3"):
        ret, = api.step(image, following).outcomes
        prove(decode(ret.target) == word(v.memory, v.bv("rsp"), 8))
        prove(decode(ret.updates["rsp"]) == v.bv("rsp")+8)


def test_nested_symbolic_read_observes_overlapping_stores(tmp_path: Path) -> None:
    from angr import claripy
    from archinfo import Endness
    from elf import write_fixture
    from equanimity._loaded_image import load_object_set
    from equanimity._state import (
        _globals, _memory_replacements, _resolve_memory_reads, canonical_memory, canonical_register,
        claripy_to_z3, fresh_instruction_state,
    )
    path = tmp_path / "image"
    write_fixture(path, [("entry", 0, b"\x90")])
    state = fresh_instruction_state(load_object_set(path), 0x401000)
    p = claripy.BVS("rdi", 64, explicit_name=True)
    q = claripy.BVS("rsi", 64, explicit_name=True)
    before = state.memory.load(p, 2, endness=Endness.LE)
    state.memory.store(p, claripy.BVV(0xDE42A713, 32), size=4, endness=Endness.LE)
    state.memory.store(p + 1, claripy.BVV(0xBC81, 16), size=2, endness=Endness.LE)
    after = state.memory.load(q, 4, endness=Endness.LE)
    nested = state.memory.load(before.zero_extend(48), 1)

    replacements = _memory_replacements(_globals(state)["_eq_memory_reads"])
    memory = canonical_memory()
    a, b = canonical_register("rdi"), canonical_register("rsi")
    old = word(memory, a, 2)
    expected = store(memory, a, z3.BitVecVal(0xDEBC8113, 32, ctx=a.ctx), 4)
    prove(_resolve_memory_reads(claripy_to_z3(before), replacements) == old)
    prove(_resolve_memory_reads(claripy_to_z3(after), replacements) == word(expected, b, 4))
    prove(_resolve_memory_reads(claripy_to_z3(nested), replacements) == expected[z3.ZeroExt(48, old)])
