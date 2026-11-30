"""Exercise scoped static sites and single-site semantics through load and step."""
from hashlib import sha256
from pathlib import Path

import pytest
import z3
from ayxg.z3 import declaration_variables, expr_to_z3

from elf import write_fixture
from equanimity import (AddressRange, Equanimity, LoadRequest, StaticScanScope,
                        UnsupportedInstructionError, exact_symbol_inventory_policy)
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
    path = tmp_path / "fprem"
    write_fixture(path, [("entry", 0, bytes.fromhex("d9f8b8010000000f0b"))])
    api = Equanimity()
    image = api.load(LoadRequest(path, static_scan=StaticScanScope((AddressRange(BASE, BASE + 9),))))
    scan = image.static_scan
    assert scan is not None
    fprem, mov, ud2 = scan.sites
    assert (fprem.mnemonic, fprem.size, mov.address) == ("fprem", 2, BASE + 2)
    assert (mov.operands, mov.instruction_bytes.hex()) == ("eax, 1", "b801000000")
    assert image.loaded_image is not None
    obj, = image.loaded_image["objects"]
    assert all((site.image_sha256, site.mapped_base) == (obj["sha256"], obj["mapped_base"])
               for site in scan.sites)
    assert not scan.unresolved and not scan.unexamined
    with pytest.raises(UnsupportedInstructionError, match="Iop_PRemF64"):
        api.step(image, fprem.address)
    assert api.step(image, mov.address).outcomes[0].target_value == ud2.address
    assert api.step(image, ud2.address).outcomes[0].fault_kind == "invalid_opcode"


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


@pytest.mark.parametrize("mode", ["address", "scan", "occurrence"])
def test_step_rcr_rbx_one_transports_lifted_state(tmp_path: Path, mode: str) -> None:
    path = tmp_path / "rcr"
    write_fixture(path, [("entry", 0, bytes.fromhex("48d1dbc3"))])
    api = Equanimity()
    successor = BASE + 3
    if mode == "occurrence":
        image = api.load(LoadRequest(path, exact_symbol_inventory_policy(("entry",))))
        site = api.cfg(image).occurrences[0]
        assert site.instruction_bytes == "48d1db"
        step = api.step(image, site)
    else:
        scope = StaticScanScope((AddressRange(BASE, successor),)) if mode == "scan" else None
        image = api.load(LoadRequest(path, static_scan=scope))
        step = api.step(image, BASE)

    assert step.address == BASE
    outcome, = step.outcomes
    assert (outcome.jumpkind, outcome.fault_kind, outcome.target_value) == (
        "Ijk_Boring", None, successor,
    )
    ctx = z3.Context()
    v = Symbols(declaration_variables(image.declarations, ctx))
    prove(expr_to_z3(step.source_guard, v, ctx) == (v.bv("rip") == BASE))
    prove(boolean(expr_to_z3(outcome.guard, v, ctx)))
    prove(expr_to_z3(outcome.target, v, ctx) == successor)
    rbx, cf = v.bv("rbx"), v.bv("rflags_CF")
    expected = dict(v)
    expected.update(
        rbx=z3.Concat(cf, z3.Extract(63, 1, rbx)),
        rflags_CF=z3.Extract(0, 0, rbx),
        rflags_OF=z3.If(cf == z3.Extract(63, 63, rbx),
                       z3.BitVecVal(0, 1, ctx), z3.BitVecVal(1, 1, ctx)),
        rip=z3.BitVecVal(successor, 64, ctx),
    )
    assert set(outcome.updates) == set(expected)
    for name, expression in outcome.updates.items():
        prove(expr_to_z3(expression, v, ctx) == expected[name])
    assert step.to_data()["expression_dag"]["encoding"] == "typed-expr-roots-dag-v1"
