import json
from pathlib import Path

import pytest

from equanimity import Equanimity, LoadRequest, exact_symbol_inventory_policy
from dispatch_elf import write_fixture as dispatch_elf
from elf import write_fixture

PC = 0x401000


def discover(path, name, *, open_transfers=True, ranges=None):
    api = Equanimity()
    policy = exact_symbol_inventory_policy((name,), open_transfers=open_transfers, discover_direct_targets=False)
    image = api.load(LoadRequest(path, policy, code_ranges=ranges))
    return api, image, api.cfg(image)


@pytest.mark.parametrize("relative", [False, True])
@pytest.mark.parametrize("sized", [False, True])
def test_sized_table_only_seeds_decode(tmp_path, relative, sized):
    path = tmp_path/"table"
    _, _, first, second = dispatch_elf(path, relative, sized)
    api, image, cfg = discover(path, "dispatch")
    root = cfg.graph["roots"]["dispatch"]
    assert root["blocks"][0]["successors"] == ([first, second] if sized else [])
    jump, = root["extraction_coverage"]["unresolved_indirect_sites"]
    assert root["extraction_coverage"]["status"] == "partial-indirect"
    occurrence, = [o for o in cfg.occurrences if o.canonical_address == jump]
    assert api.step(image, occurrence).outcomes[0].target_value is None


def test_actual_qemu_dispatch(tmp_path):
    data = json.loads((Path(__file__).parent/"fixtures/qemu-11.1.2-relative-dispatch/fixture.json").read_text())
    entry, targets = data["entry"], data["targets"]
    code = bytearray(b"\x90" * (max(targets) - entry + 1))
    original = bytes.fromhex(data["code_hex"])
    code[:len(original)] = original
    for target in targets:
        code[target-entry] = 0xc3
    path = tmp_path/"qemu-table"
    write_fixture(path, [("dispatch", entry % 4096, code)],
                  base=(entry & ~4095) - 4096,
                  extra=bytes(data["table"]-entry-len(code)) + bytes.fromhex(data["table_hex"]))
    api, image, cfg = discover(path, "dispatch")
    root = cfg.graph["roots"]["dispatch"]
    jump = entry + len(original) - 2
    assert root["blocks"][0]["successors"] == sorted(targets)
    assert root["extraction_coverage"]["unresolved_indirect_sites"] == [jump]
    site, = [o for o in cfg.occurrences if o.canonical_address == jump]
    assert api.step(image, site).outcomes[0].target_value is None


@pytest.mark.parametrize("code, ranges, expected", [
    ("eb030f0b90c3", [(0, 2), (5, 6)], [0, 5]),
    ("900f0bc3", [(0, 1), (3, 4)], [0]),
    ("f390", None, [0]), ("ffd0", None, [0]), ("ffd0c3", None, [0, 2]),
    ("7402b89090909090c3", None, [0, 2, 4, 5, 6, 7, 8]),
])
def test_decode_scope(tmp_path, code, ranges, expected):
    path = tmp_path/"extent"
    write_fixture(path, [("fixture", 0, bytes.fromhex(code))])
    options = {"fixture": tuple((PC + a, PC + b) for a, b in ranges)} if ranges else None
    _, _, cfg = discover(path, "fixture", ranges=options)
    assert [o.canonical_address-PC for o in cfg.occurrences] == expected
    if code in ("f390", "ffd0"):
        assert cfg.graph["roots"]["fixture"]["blocks"][0]["successors"] == []
    if code == "f390":
        with pytest.raises(RuntimeError, match="PAUSE fallthrough leaves"):
            discover(path, "fixture", open_transfers=False)
