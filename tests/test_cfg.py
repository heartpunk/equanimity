from __future__ import annotations

from equanimity import Catalog, Image
from equanimity._records import Ranges
import json
from pathlib import Path

import pytest

from equanimity import Equanimity, LoadRequest, exact_symbol_inventory_policy
from dispatch_elf import write_fixture as dispatch_elf
from elf import write_fixture

PC = 0x401000


def discover(path: Path, name: str, *, open_transfers: bool=True, ranges: Ranges | None=None) -> tuple[Equanimity, Image, Catalog]:
    api = Equanimity()
    policy = exact_symbol_inventory_policy((name,), open_transfers=open_transfers, discover_direct_targets=False)
    image = api.load(LoadRequest(path, policy, code_ranges=ranges))
    return api, image, api.cfg(image)


@pytest.mark.parametrize("relative", [False, True])
@pytest.mark.parametrize("sized", [False, True])
def test_sized_table_only_seeds_decode(tmp_path: Path, relative: bool, sized: bool) -> None:
    path = tmp_path/"table"
    _, _, first, second = dispatch_elf(path, relative, sized)
    api, image, cfg = discover(path, "dispatch")
    root = cfg.graph["roots"]["dispatch"]
    assert root["blocks"][0]["successors"] == ([first, second] if sized else [])
    jump, = root["extraction_coverage"]["unresolved_indirect_sites"]
    assert root["extraction_coverage"]["status"] == "partial-indirect"
    occurrence, = [o for o in cfg.occurrences if o.canonical_address == jump]
    assert api.step(image, occurrence).outcomes[0].target_value is None


def test_actual_qemu_dispatch(tmp_path: Path) -> None:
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
def test_decode_scope(tmp_path: Path, code: str, ranges: list[tuple[int, int]] | None, expected: list[int]) -> None:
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


@pytest.mark.parametrize("change", ["none", "unbounded", "zero-base", "incompatible-store", "compatible-store", "ambiguous-store"])
def test_relative_hint_witnesses(tmp_path: Path, change: str) -> None:
    import struct
    table = PC + 0x100
    first, second = PC + 0x40, PC + 0x50
    code = b"\x48\x8d\x15" + struct.pack("<i", table - (PC + 7)) + b"\x48\x89\xf0"
    if change != "unbounded":
        code += b"\x83\xe0\x01"
    if change.endswith("store"):
        code += b"\xc7\x07" if change == "ambiguous-store" else b"\xc7\x02"
        code += struct.pack("<i", first - table if change == "compatible-store" else 0)
    if change == "zero-base":
        code += b"\x31\xd2"
    code += b"\x48\x63\x04\x82\x48\x01\xd0\xff\xe0"
    body = bytearray(b"\x90" * 0x51)
    body[:len(code)] = code
    body[0x40] = body[0x50] = 0xc3
    data = bytes(0x100-len(body)) + struct.pack("<ii", first-table, second-table)
    path = tmp_path/"relative"
    write_fixture(path, [("relative", 0, body)], extra=data)
    _, _, cfg = discover(path, "relative")
    root = cfg.graph["roots"]["relative"]
    expected = ([] if change in ("unbounded", "zero-base") else
                [second] if change == "incompatible-store" else [first, second])
    assert root["blocks"][0]["successors"] == expected
    assert root["extraction_coverage"]["unresolved_indirect_sites"] == [PC+len(code)-2]


def test_folded_indirect_keeps_coverage(tmp_path: Path) -> None:
    path = tmp_path/"folded"
    code = bytes.fromhex("b807104000ffe0c3")
    write_fixture(path, [("folded", 0, code)])
    api, image, cfg = discover(path, "folded")
    root = cfg.graph["roots"]["folded"]
    assert root["extraction_coverage"]["unresolved_indirect_sites"] == [PC + 5]
    jump, = [o for o in cfg.occurrences if o.canonical_address == PC+5]
    assert api.step(image, jump).outcomes[0].target_value is None


def test_manifest_pins_bytes(tmp_path: Path) -> None:
    path, manifest = tmp_path/"image", tmp_path/"inventory.json"
    write_fixture(path, [("fixture", 0, b"\x90\xc3")])
    api, image, _ = discover(path, "fixture")
    manifest.write_text(json.dumps(image.manifest))
    policy = exact_symbol_inventory_policy(("fixture",), open_transfers=True, discover_direct_targets=False)
    api.cfg(api.load(LoadRequest(path, policy, provider_manifest=manifest)))
    write_fixture(path, [("fixture", 0, b"\x91\xc3")])
    with pytest.raises(RuntimeError, match="differs"):
        api.load(LoadRequest(path, policy, provider_manifest=manifest))


def test_gap_bytes_do_not_participate_in_load_discovery(tmp_path: Path) -> None:
    path = tmp_path/"gap"
    # An incomplete opcode lies between the branch and its selected destination.
    write_fixture(path, [("gap", 0, b"\xeb\x01\x0f\xc3")])
    _, _, cfg = discover(path, "gap", ranges={"gap": [(PC, PC+2), (PC+3, PC+4)]})
    assert [o.canonical_address for o in cfg.occurrences] == [PC, PC+3]


@pytest.mark.parametrize("symbol", ["ap_expr_yyrestart.cold", "ap_expr_yylex.cold"])
def test_apache_exact_terminal(tmp_path: Path, symbol: str) -> None:
    import hashlib
    directory = Path(__file__).parent/"fixtures/apache-httpd-2.4.69"
    record = json.loads((directory/(symbol+".json")).read_text())
    data = (directory/record["fixture_file"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == record["fixture_sha256"]
    entry = record["address"]
    path = tmp_path/"cold"
    write_fixture(path, [(symbol, entry % 4096, data)], base=(entry & ~4095)-4096)
    api, image, cfg = discover(path, symbol)
    site = cfg.occurrences[-1]
    assert site.instruction_bytes == "0f0b"
    assert site.canonical_address == entry + len(data) - 2
    assert cfg.graph["roots"][symbol]["blocks"][-1]["successors"] == []
    fault, = api.step(image, site).outcomes
    assert (fault.fault_kind, fault.jumpkind, fault.target_value) == ("invalid_opcode", "Ijk_SigILL", site.canonical_address)


@pytest.mark.parametrize("prefix", range(3))
@pytest.mark.parametrize("tail", range(1,4))
def test_overlapping_streams_share_occurrences(tmp_path: Path, prefix: int, tail: int) -> None:
    path = tmp_path/"overlap"
    code = b"\x90"*prefix + b"\x74\x02\xb8" + b"\x90"*(4+tail) + b"\xc3"
    write_fixture(path, [("_owner", 0, code)])
    _, _, cfg = discover(path, "_owner")
    starts = [o.canonical_address-PC for o in cfg.occurrences]
    assert starts == [*range(prefix+1), prefix+2, *range(prefix+4,len(code))]
    assert [o.static_occurrence_id for o in cfg.occurrences] == list(range(len(starts)))


@pytest.mark.parametrize("ranges", [[], [(1, 2)], [(0, 3)]])
def test_bad_recovered_range(tmp_path: Path, ranges: list[tuple[int, int]]) -> None:
    path = tmp_path/"range"
    write_fixture(path, [("scope", 0, b"\x90\xc3")])
    with pytest.raises(RuntimeError, match="code ranges|code range"):
        discover(path, "scope", ranges={"scope": [(PC+a, PC+b) for a,b in ranges]})
