"""Check single-step FPREM results and the domain of the public relation."""

from fractions import Fraction
from math import copysign, frexp, inf
from pathlib import Path
from struct import pack

import pytest
import z3
from ayxg.z3 import declaration_variables, expr_to_z3

from elf import write_fixture
from equanimity import AddressRange, Equanimity, LoadRequest, StaticScanScope
from test_interface import Symbols, fixture


BASE = 0x401000


def bits(value: float) -> int:
    return int.from_bytes(pack(">d", value), "big")


def expected_step(dividend: float, divisor: float) -> tuple[int, int]:
    """Use exact rational arithmetic independently of the bit-vector lift."""
    if dividend == 0 or abs(dividend) < abs(divisor):
        return bits(dividend), 0
    delta = frexp(dividend)[1] - frexp(divisor)[1]
    partial = delta >= 64
    modulus = Fraction(abs(divisor)) * (1 << (delta - 32 - delta % 32) if partial else 1)
    quotient, remainder = divmod(Fraction(abs(dividend)), modulus)
    flags = 0x400 if partial else ((quotient & 4) << 6 |
                                    (quotient & 2) << 13 | (quotient & 1) << 9)
    return bits(copysign(float(remainder), dividend)), flags


@pytest.mark.parametrize(("mode", "encoding"), [
    ("address", "d9f8"), ("scan", "d9f8"), ("occurrence", "d9f8"),
    ("address", "66d9f8"), ("scan", "67d9f8"), ("occurrence", "40d9f8"),
])
def test_fprem_step(tmp_path: Path, mode: str, encoding: str) -> None:
    path = tmp_path / "fprem"
    successor = BASE + len(bytes.fromhex(encoding))
    code = encoding + "c3"
    if mode == "occurrence":
        _, _, _, step, v, ctx = fixture(path, code)
    else:
        write_fixture(path, [("entry", 0, bytes.fromhex(code))])
        api = Equanimity()
        scope = StaticScanScope((AddressRange(BASE, successor),)) if mode == "scan" else None
        image = api.load(LoadRequest(path, static_scan=scope))
        step = api.step(image, BASE)
        ctx = z3.Context()
        v = Symbols(declaration_variables(image.declarations, ctx))

    outcome, = step.outcomes
    assert (outcome.fault_kind, outcome.jumpkind, outcome.target_value) == (
        None, "Ijk_Boring", successor,
    )
    guard = expr_to_z3(outcome.guard, v, ctx)
    post = {name: expr_to_z3(value, v, ctx) for name, value in outcome.updates.items()}
    assert set(post) == set(v)
    assert all(post[name].eq(v[name]) for name in post.keys() - {"fpreg", "fc3210", "rip"})
    assert z3.is_true(z3.simplify(post["rip"] == successor))

    def evaluate(dividend: float, divisor: float, top: int, tags: int = 0x0101010101010101
                 ) -> tuple[z3.ExprRef, int, int, tuple[tuple[z3.BitVecRef, z3.BitVecRef], ...]]:
        second = (top + 1) & 7
        lanes = [bits(123.0 + i) for i in range(8)]
        lanes[top], lanes[second] = bits(dividend), bits(divisor)
        packed = sum(lane << (64 * i) for i, lane in enumerate(lanes))
        bindings = tuple(
            (v.bv(name), z3.BitVecVal(value, v.bv(name).size(), ctx))
            for name, value in (("ftop", 0x100 | top), ("fpreg", packed), ("fptag", tags))
        )
        return z3.simplify(z3.substitute(guard, *bindings)), packed, lanes[top], bindings

    for dividend, divisor in (
        (7.0, 2.0), (-7.0, 2.0), (15.0, -2.0), (-12.0, -3.0),
        (-0.0, 2.0), (1.0, -inf), (0.25, 1.0),
        (float(1 << 64), 3.0), (float(1 << 65), 3.0), (float(1 << 66), 3.0),
        (float.fromhex("0x1.0000000000001p-1022"), float.fromhex("0x1p-1022")),
        (float.fromhex("0x0.0000000000007p-1022"), float.fromhex("0x0.0000000000003p-1022")),
    ):
        expected_bits, flags = expected_step(dividend, divisor)
        for top in range(8):
            admitted, packed, old_bits, bindings = evaluate(dividend, divisor, top)
            assert z3.is_true(admitted)
            expected = packed ^ ((old_bits ^ expected_bits) << (64 * top))
            assert z3.is_true(z3.simplify(z3.substitute(post["fpreg"], *bindings) == expected))
            assert z3.is_true(z3.simplify(z3.substitute(post["fc3210"], *bindings) == flags))

    for dividend, divisor, tags in (
        (7.0, -0.0, 0x0101010101010101),
        (inf, 2.0, 0x0101010101010101),
        (float("nan"), 2.0, 0x0101010101010101),
        (7.0, float("nan"), 0x0101010101010101),
        (7.0, 2.0, 0x0101010101010100),  # Empty ST(1) with TOP=7.
        (7.0, 2.0, 0x0001010101010101),  # Empty ST(0).
    ):
        assert z3.is_false(evaluate(dividend, divisor, 7, tags)[0])
