"""Verify the legacy PCLMULQDQ relation through public load and step."""
from pathlib import Path

import pytest
import z3
from ayxg.z3 import declaration_variables, expr_to_z3

from elf import write_fixture
from equanimity import AddressRange, Equanimity, LoadRequest, StaticScanScope, UnsupportedInstructionError
from test_interface import Symbols, prove


BASE = 0x401000


def product_coefficient(left: z3.BitVecRef, right: z3.BitVecRef, degree: int) -> z3.BitVecRef:
    """Compute one coefficient by convolving the input bits at that degree."""
    coefficient: z3.BitVecRef = z3.BitVecVal(0, 1, ctx=left.ctx)
    for j in range(max(0, degree - 63), min(63, degree) + 1):
        i = degree - j
        coefficient ^= z3.Extract(i, i, left) & z3.Extract(j, j, right)
    return coefficient


@pytest.mark.parametrize(("encoding", "dst", "src", "dst_lane", "src_lane"), [
    ("660f3a44c100", "zmm0", "zmm1", 0, 0),
    ("660f3a44c101", "zmm0", "zmm1", 1, 0),
    ("660f3a44c110", "zmm0", "zmm1", 0, 1),
    ("660f3a44c111", "zmm0", "zmm1", 1, 1),
    ("660f3a44c1ee", "zmm0", "zmm1", 0, 0),
    ("660f3a44c1ef", "zmm0", "zmm1", 1, 0),
    ("660f3a44c1fe", "zmm0", "zmm1", 0, 1),
    ("660f3a44c1ff", "zmm0", "zmm1", 1, 1),
    ("66450f3a44c111", "zmm8", "zmm9", 1, 1),
    ("660f3a44c001", "zmm0", "zmm0", 1, 0),
    # REX.X is ignored for a register source. Both operands are xmm15.
    ("66470f3a44ffff", "zmm15", "zmm15", 1, 1),
])
def test_legacy_register_pclmul(
    tmp_path: Path, encoding: str, dst: str, src: str, dst_lane: int, src_lane: int,
) -> None:
    code = bytes.fromhex(encoding)
    path = tmp_path / "pclmul"
    write_fixture(path, [("entry", 0, code)])
    api = Equanimity()
    target = BASE + len(code)
    image = api.load(LoadRequest(path, static_scan=StaticScanScope((AddressRange(BASE, target),))))
    step = api.step(image, BASE)
    assert step.address == BASE
    outcome, = step.outcomes
    assert outcome.jumpkind == "Ijk_Boring"
    assert outcome.fault_kind is None
    assert outcome.target_value == target

    ctx = z3.Context()
    variables = Symbols(declaration_variables(image.declarations, ctx))
    post = {name: expr_to_z3(expr, variables, ctx) for name, expr in outcome.updates.items()}
    prove(expr_to_z3(step.source_guard, variables, ctx) == (variables.bv("rip") == BASE))
    prove(expr_to_z3(outcome.guard, variables, ctx) == z3.BoolVal(True, ctx=ctx))
    prove(expr_to_z3(outcome.target, variables, ctx) == target)
    prove(post["rip"] == target)

    left = z3.Extract(64 * dst_lane + 63, 64 * dst_lane, variables.bv(dst))
    right = z3.Extract(64 * src_lane + 63, 64 * src_lane, variables.bv(src))
    destination = post[dst]
    assert isinstance(destination, z3.BitVecRef)
    prove(z3.Extract(511, 128, destination) == z3.Extract(511, 128, variables.bv(dst)))
    for degree in range(128):
        actual = z3.Extract(degree, degree, destination)
        expected = product_coefficient(left, right, degree)
        prove(z3.simplify(actual == expected))
    assert set(post) == set(variables)
    assert all(post[name].eq(variables[name]) for name in post.keys() - {dst, "rip"})


def test_legacy_register_pclmul_at_public_scan_and_address(tmp_path: Path) -> None:
    path = tmp_path / "pclmul"
    write_fixture(path, [("entry", 0, bytes.fromhex("660f3a44c100c3"))])
    api = Equanimity()
    scan = StaticScanScope((AddressRange(BASE, BASE + 7),))
    scan_step = api.step(api.load(LoadRequest(path, static_scan=scan)), BASE)
    image = api.load(LoadRequest(path))
    step = api.step(image, BASE)
    assert step == scan_step
    wire = step.to_data()
    dag = wire["expression_dag"]
    assert dag["encoding"] == "typed-expr-roots-dag-v1"
    assert any(node["op"] == "bv_xor" for node in dag["nodes"])


@pytest.mark.parametrize(("encoding", "reason"), [
    ("660f3a440000", "calculate_pclmul"),  # PCLMULQDQ xmm0, [rax], 0
    ("66480f3a44c100", "calculate_pclmul"),  # Legacy REX.W
    ("c4e36944c100", "calculate_pclmul"),  # VPCLMULQDQ xmm0, xmm2, xmm1, 0
    ("c4e36d44c100", "cannot lift"),       # VPCLMULQDQ ymm0, ymm2, ymm1, 0
    ("62f36d4844c100", "calculate_pclmul"),  # VPCLMULQDQ zmm0, zmm2, zmm1, 0
])
def test_unsupported_pclmul_form_is_site_local(tmp_path: Path, encoding: str, reason: str) -> None:
    path = tmp_path / "unsupported"
    supported = bytes.fromhex("660f3a44c100")
    code = bytes.fromhex(encoding)
    write_fixture(path, [("entry", 0, supported + code + b"\x90")])
    api = Equanimity()
    image = api.load(LoadRequest(path))
    unsupported = BASE + len(supported)
    assert api.step(image, BASE).outcomes[0].target_value == unsupported
    with pytest.raises(UnsupportedInstructionError, match=reason):
        api.step(image, unsupported)
    following = unsupported + len(code)
    assert api.step(image, following).outcomes[0].target_value == following + 1
