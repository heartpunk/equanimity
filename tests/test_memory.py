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
    write, = outcome.writes
    def decode(expr: TypedExpr) -> z3.ExprRef:
        return expr_to_z3(expr, v, ctx)
    def low(name: str) -> z3.BitVecRef:
        return z3.Extract(31, 0, v.bv(name))
    address = v.bv("r9") if size == 4 else v.bv("rdi")
    old = word(v.memory, address, size)
    expected = low("rax") if size == 4 else z3.Concat(low("rdx"), low("rax"))
    desired = low("rcx") if size == 4 else z3.Concat(low("rcx"), low("rbx"))
    match = old == expected
    assert write.size == size
    prove(decode(write.address) == address)
    prove(decode(write.value) == desired)
    assert write.condition is not None
    prove(decode(write.condition) == match)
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


def test_write_evidence_survives_json(tmp_path: Path) -> None:
    import json
    _, _, _, step, _, _ = fixture(tmp_path/"cmp", "f0410fb109c3")
    wire = json.loads(json.dumps(step.to_data()))
    write, = wire["outcomes"][0]["writes"]
    assert write["size"] == 4
    dag = wire["expression_dag"]
    for field in ("address", "value", "condition"):
        assert type(write[field]) is int
        node = dag["nodes"][dag["roots"][write[field]]]
        assert node["sort"]["kind"] == ("bool" if field == "condition" else "bv")


@pytest.mark.parametrize("code", ["ffd0", "e800200000", "ffd0c3", "e800200000c3"])
def test_open_call_stack_return_and_target(tmp_path: Path, code: str) -> None:
    api, image, cfg, step, v, ctx = fixture(tmp_path/"call", code)
    outcome, = step.outcomes
    size = 2 if code.startswith("ff") else 5
    site = cfg.occurrences[0]
    following = site.canonical_address + size
    target = v.bv("rax") if size == 2 else following + 0x2000
    if code == "e800200000":
        root = cfg.graph["roots"]["_fixture"]
        call, = root["calls"]
        assert (call["address"], call["kind"], call["target"]) == (site.canonical_address, "open", target)
        block, = root["blocks"]
        assert block["address"] + block["size"] == following == root["address"] + root["size"]
        assert block["successors"] == []

    def decode(expr: TypedExpr) -> z3.ExprRef:
        return expr_to_z3(expr, v, ctx)
    prove(decode(outcome.target) == target)
    prove(decode(outcome.updates["rsp"]) == v.bv("rsp") - 8)
    prove(decode(outcome.updates["mem"]) ==
          store(v.memory, v.bv("rsp")-8, z3.BitVecVal(following, 64, ctx), 8))
    if code.endswith("c3"):
        ret, = api.step(image, cfg.occurrences[-1]).outcomes
        prove(decode(ret.target) == word(v.memory, v.bv("rsp"), 8))
        prove(decode(ret.updates["rsp"]) == v.bv("rsp")+8)
