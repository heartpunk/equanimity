"""Check the GDB SHA1RNDS4 instruction through the public step interface."""

from pathlib import Path

import z3
from ayxg.z3 import expr_to_z3
from test_interface import fixture, prove


def test_gdb_sha1rnds4_register_step(tmp_path: Path) -> None:
    # SHA1RNDS4 xmm2, xmm0, 0
    _, _, pc, step, variables, ctx = fixture(tmp_path / "sha1rnds4", "0f3accd000")
    outcome, = step.outcomes
    assert outcome.jumpkind == "Ijk_Boring"
    assert outcome.fault_kind is None
    assert outcome.target_value == pc + 5
    prove(expr_to_z3(step.source_guard, variables, ctx) == (variables.bv("rip") == pc))
    prove(expr_to_z3(outcome.guard, variables, ctx) == z3.BoolVal(True, ctx=ctx))
    prove(expr_to_z3(outcome.target, variables, ctx) == pc + 5)

    post = {name: expr_to_z3(expr, variables, ctx) for name, expr in outcome.updates.items()}
    assert set(post) == set(variables)
    assert all(post[name].eq(variables[name]) for name in post.keys() - {"zmm2", "rip"})
    prove(post["rip"] == pc + 5)
    destination = post["zmm2"]
    assert isinstance(destination, z3.BitVecRef)
    prove(z3.Extract(511, 128, destination) == z3.Extract(511, 128, variables.bv("zmm2")))

    # The expected low 128 bits were measured on a CPU with Intel SHA extensions.
    initial_destination = z3.BitVecVal(0x0123456789abcdeffedcba9876543210, 512, ctx)
    initial_source = z3.BitVecVal(0x112233445566778899aabbccddeeff00, 512, ctx)
    actual = z3.simplify(z3.substitute(
        z3.Extract(127, 0, destination),
        (variables.bv("zmm2"), initial_destination),
        (variables.bv("zmm0"), initial_source),
    ))
    assert z3.is_bv_value(actual)
    assert actual.as_long() == 0x421b202d23281f18409faa7763ba8515
