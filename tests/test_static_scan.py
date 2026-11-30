"""Exercise scoped static sites and single-site semantics through load and step."""
from pathlib import Path

import pytest

from elf import write_fixture
from equanimity import AddressRange, Equanimity, LoadRequest, StaticScanScope, UnsupportedInstructionError
from equanimity import _static_scan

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
