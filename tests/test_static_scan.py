"""Exercise scoped static sites and single-site semantics through load and step."""
import json
from hashlib import sha256
from pathlib import Path
from typing import cast

import pytest
import z3
from ayxg.codec import SCHEMA, loads
from ayxg.expr import TypedExpr
from ayxg.z3 import declaration_variables, expr_to_z3

from elf import write_fixture
from equanimity import (AddressRange, Equanimity, Image, LoadRequest, StaticScanScope,
                        StepResult, UnsupportedInstructionError, exact_symbol_inventory_policy)
from equanimity import _static_scan
from test_interface import Symbols, boolean, prove

BASE = 0x401000


def test_scan_honors_exclusions_and_range_ends(tmp_path: Path) -> None:
    path = tmp_path / "bounded"
    write_fixture(path, [("entry", 0, bytes.fromhex("90b8909090900f3190b80000000090"))])
    api = Equanimity()
    first = AddressRange(BASE, BASE + 9)
    truncated = AddressRange(BASE + 9, BASE + 11)
    last = AddressRange(BASE + 14, BASE + 15)
    excluded = AddressRange(BASE + 3, BASE + 6)
    image = api.load(LoadRequest(path, static_scan=StaticScanScope((last, truncated, first), (excluded,))))
    scan = image.static_scan
    assert scan is not None
    assert [(site.address, site.size, site.instruction_bytes.hex(), site.mnemonic) for site in scan.sites] == [
        (BASE, 1, "90", "nop"), (BASE + 6, 2, "0f31", "rdtsc"),
        (BASE + 8, 1, "90", "nop"), (BASE + 14, 1, "90", "nop"),
    ]
    assert scan.unresolved == (AddressRange(BASE + 1, BASE + 2), AddressRange(BASE + 9, BASE + 10))
    assert scan.unexamined == (AddressRange(BASE + 2, BASE + 3), AddressRange(BASE + 10, BASE + 11))
    assert api.step(image, BASE).outcomes[0].target_value == BASE + 1
    for offset in (1, 2, 3, 7, 9, 13):
        with pytest.raises(ValueError, match="no known instruction boundary"):
            api.step(image, BASE + offset)
    with pytest.raises(UnsupportedInstructionError, match="external clock"):
        api.step(image, BASE + 6)
    assert api.step(image, BASE + 8).outcomes[0].target_value == BASE + 9


def test_scan_preserves_identity_and_does_not_claim_vex_support(tmp_path: Path) -> None:
    path = tmp_path / "fprem1"
    write_fixture(path, [("entry", 0, bytes.fromhex("d9f5b8010000000f0b"))])
    api = Equanimity()
    image = api.load(LoadRequest(path, static_scan=StaticScanScope((AddressRange(BASE, BASE + 9),))))
    scan = image.static_scan
    assert scan is not None
    fprem1, mov, ud2 = scan.sites
    assert (fprem1.mnemonic, fprem1.size, mov.address) == ("fprem1", 2, BASE + 2)
    assert (mov.operands, mov.instruction_bytes.hex()) == ("eax, 1", "b801000000")
    assert image.loaded_image is not None
    obj, = image.loaded_image["objects"]
    assert all((site.image_sha256, site.mapped_base) == (obj["sha256"], obj["mapped_base"])
               for site in scan.sites)
    assert not scan.unresolved and not scan.unexamined
    with pytest.raises(UnsupportedInstructionError, match="Iop_PRem1F64"):
        api.step(image, fprem1.address)
    assert api.step(image, mov.address).outcomes[0].target_value == ud2.address
    assert api.step(image, ud2.address).outcomes[0].fault_kind == "invalid_opcode"


def test_step_rejects_unmodeled_port_input(tmp_path: Path) -> None:
    path = tmp_path / "port-input"
    write_fixture(path, [("entry", 0, bytes.fromhex("90ec90"))])  # NOP; IN AL, DX; NOP
    api = Equanimity()
    image = api.load(LoadRequest(path))

    with pytest.raises(UnsupportedInstructionError, match="port input"):
        api.step(image, BASE + 1)
    assert api.step(image, BASE + 2).outcomes[0].target_value == BASE + 3


def test_scan_steps_unsigned_division_at_selected_address(tmp_path: Path) -> None:
    path = tmp_path / "div"
    # DIV EBX; DIV ECX; RET. Only the second instruction is in scope.
    write_fixture(path, [("entry", 0, bytes.fromhex("f7f3f7f1c3"))])
    api = Equanimity()
    span = AddressRange(BASE + 2, BASE + 4)
    image = api.load(LoadRequest(path, static_scan=StaticScanScope((span,))))
    assert image.static_scan is not None
    site, = image.static_scan.sites
    assert site.image_sha256 == sha256(path.read_bytes()).hexdigest()
    assert (site.address, site.instruction_bytes.hex(), site.mnemonic, site.operands) == (
        span.start, "f7f1", "div", "ecx",
    )

    step = api.step(image, site.address)
    assert step.address == site.address
    ctx = z3.Context()
    v = Symbols(declaration_variables(image.declarations, ctx))
    at = v.bv("rip") == span.start
    source = boolean(expr_to_z3(step.source_guard, v, ctx))
    prove(source == at)
    fits = z3.ULT(z3.Extract(31, 0, v.bv("rdx")), z3.Extract(31, 0, v.bv("rcx")))
    normal: list[z3.BoolRef] = []
    faults: list[z3.BoolRef] = []
    for outcome in step.outcomes:
        guard = z3.And(source, boolean(expr_to_z3(outcome.guard, v, ctx)))
        if outcome.fault_kind is None:
            normal.append(guard)
            target = span.end
        else:
            assert outcome.fault_kind == "integer_division"
            faults.append(guard)
            target = span.start
        assert outcome.target_value == target
        prove(z3.Implies(guard, expr_to_z3(outcome.target, v, ctx) == target))
    prove(z3.Or(z3.BoolVal(False, ctx), *normal) == z3.And(at, fits))
    prove(z3.Or(z3.BoolVal(False, ctx), *faults) == z3.And(at, ~fits))


def test_no_scan_load_keeps_single_site_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "no-scan"
    write_fixture(path, [("entry", 0, bytes.fromhex("90c3"))])
    api = Equanimity()

    def reject_decode(*args: object) -> None:
        pytest.fail("load without a static scan decoded an instruction")

    with monkeypatch.context() as patch:
        patch.setattr(_static_scan, "_decode", reject_decode)
        image = api.load(LoadRequest(path))
    assert image.static_scan is None
    assert api.step(image, BASE).outcomes[0].target_value == BASE + 1
    with pytest.raises(ValueError, match="one executable image segment"):
        api.load(LoadRequest(path, static_scan=StaticScanScope((AddressRange(BASE, BASE + 3),))))


type RcrPoststate = tuple[Symbols, dict[str, z3.ExprRef], z3.Context]


def _serialized_rcr_poststate(image: Image, step: StepResult) -> RcrPoststate:
    successor = BASE + 3
    wire = step.to_data()
    assert wire["address"] == BASE
    outcome, = step.outcomes
    wire_outcome, = wire["outcomes"]
    assert (wire_outcome["jumpkind"], wire_outcome["fault_kind"], wire_outcome["target_value"]) == (
        "Ijk_Boring", None, successor,
    )
    dag = wire["expression_dag"]
    roots = cast(list[TypedExpr], loads(json.dumps({
        "schema": SCHEMA,
        "expression_dag": dag,
        "payload": [{"$expr": i} for i in range(len(dag["roots"]))],
    })))
    ctx = z3.Context()
    v = Symbols(declaration_variables(image.declarations, ctx))
    memo: dict[object, tuple[TypedExpr, z3.ExprRef]] = {}

    def decode(root: int) -> z3.ExprRef:
        return expr_to_z3(roots[root], v, ctx, memo=memo)

    prove(decode(wire["source_guard"]) == (v.bv("rip") == BASE))
    prove(boolean(decode(wire_outcome["guard"])))
    prove(decode(wire_outcome["target"]) == successor)
    assert set(outcome.updates) == set(v)
    post = {d.name: decode(root)
            for d, root in zip(image.declarations, wire_outcome["updates"], strict=True)}
    return v, post, ctx


@pytest.mark.parametrize("mode", ["address", "scan", "occurrence"])
@pytest.mark.parametrize(("encoding", "destination"), [("48d1db", "rbx"), ("49d1d8", "r8")])
def test_step_rcr_one_transports_lifted_state(
    tmp_path: Path, mode: str, encoding: str, destination: str,
) -> None:
    path = tmp_path / "rcr"
    write_fixture(path, [("entry", 0, bytes.fromhex(encoding + "c3"))])
    api = Equanimity()
    successor = BASE + 3
    if mode == "occurrence":
        image = api.load(LoadRequest(path, exact_symbol_inventory_policy(("entry",))))
        site = api.cfg(image).occurrences[0]
        assert site.instruction_bytes == encoding
        step = api.step(image, site)
    else:
        scope = StaticScanScope((AddressRange(BASE, successor),)) if mode == "scan" else None
        image = api.load(LoadRequest(path, static_scan=scope))
        step = api.step(image, BASE)

    v, post, ctx = _serialized_rcr_poststate(image, step)
    operand, cf = v.bv(destination), v.bv("rflags_CF")
    expected = dict(v)
    expected[destination] = z3.Concat(cf, z3.Extract(63, 1, operand))
    expected.update(
        rflags_CF=z3.Extract(0, 0, operand),
        rflags_OF=z3.If(cf == z3.Extract(63, 63, operand),
                       z3.BitVecVal(0, 1, ctx), z3.BitVecVal(1, 1, ctx)),
        rip=z3.BitVecVal(successor, 64, ctx),
    )
    for name, expression in expected.items():
        prove(post[name] == expression)


@pytest.fixture(scope="module")
def rcr_cl(tmp_path_factory: pytest.TempPathFactory) -> RcrPoststate:
    path = tmp_path_factory.mktemp("rcr_cl") / "input"
    write_fixture(path, [("entry", 0, bytes.fromhex("48d3dbc3"))])
    api = Equanimity()
    image = api.load(LoadRequest(path, static_scan=StaticScanScope((AddressRange(BASE, BASE + 3),))))
    return _serialized_rcr_poststate(image, api.step(image, BASE))


def _prove_cl_case(
    state: RcrPoststate, raw_cl: int, expected: dict[str, z3.ExprRef],
) -> None:
    v, post, ctx = state
    rcx = v.bv("rcx")
    # Keep every input symbolic except CL, including the upper bits of RCX.
    with_cl = z3.Concat(z3.Extract(63, 8, rcx), z3.BitVecVal(raw_cl, 8, ctx))
    relation = z3.And(*(post[name] == value for name, value in expected.items()))
    prove(z3.simplify(z3.substitute(relation, (rcx, with_cl))))


def test_step_rcr_cl_masked_zero_preserves_state(rcr_cl: RcrPoststate) -> None:
    v, post, ctx = rcr_cl
    expected = dict(v)
    expected["rip"] = z3.BitVecVal(BASE + 3, 64, ctx)
    # A 64-bit rotate through carry uses only the low six bits of CL.
    masked_count = z3.Extract(5, 0, v.bv("rcx"))
    poststate_matches = z3.And(*(post[name] == value for name, value in expected.items()))
    prove(z3.Implies(masked_count == 0, poststate_matches))


def test_step_rcr_cl_over_mask_width_rotates_once(rcr_cl: RcrPoststate) -> None:
    v, _, ctx = rcr_cl
    rbx, cf = v.bv("rbx"), v.bv("rflags_CF")
    expected = dict(v)
    expected.update(
        rbx=z3.Concat(cf, z3.Extract(63, 1, rbx)),
        rflags_CF=z3.Extract(0, 0, rbx),
        rflags_OF=z3.If(cf == z3.Extract(63, 63, rbx),
                       z3.BitVecVal(0, 1, ctx), z3.BitVecVal(1, 1, ctx)),
        rip=z3.BitVecVal(BASE + 3, 64, ctx),
    )
    _prove_cl_case(rcr_cl, 65, expected)


def test_step_rcr_cl_max_byte_rotates_sixty_three(rcr_cl: RcrPoststate) -> None:
    v, _, ctx = rcr_cl
    rbx, cf = v.bv("rbx"), v.bv("rflags_CF")
    expected = dict(v)
    del expected["rflags_OF"]  # Undefined for effective counts above one.
    # 63 right rotations of the 65-bit carry ring equal two left rotations.
    expected.update(
        rbx=z3.Concat(z3.Extract(61, 0, rbx), cf, z3.Extract(63, 63, rbx)),
        rflags_CF=z3.Extract(62, 62, rbx),
        rip=z3.BitVecVal(BASE + 3, 64, ctx),
    )
    _prove_cl_case(rcr_cl, 255, expected)
