from __future__ import annotations

from pathlib import Path

import pytest

from equanimity import Equanimity, MapRequest
from elf import write_fixture
from dispatch_elf import write_fixture as write_table

PC = 0x401000


def test_entry_edges_and_step_without_cfg(tmp_path: Path) -> None:
    path = tmp_path / "branch"
    write_fixture(path, [("entry", 0, bytes.fromhex("740390eb0190c30f0b"))])
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(path))
    # No path from the entry reaches the trailing UD2.
    path.unlink()
    assert api.step(image, PC + 7).outcomes[0].fault_kind == "invalid_opcode"
    flow = api.cfg(image)
    assert api.cfg(image) is flow
    assert flow.root == PC
    entry = flow.graph.get_any_node(PC)
    assert entry is not None
    assert {node.addr for node in flow.graph.get_successors(entry)} == {PC + 2, PC + 5}
    assert flow.graph.get_any_node(PC + 7) is None


@pytest.mark.parametrize("code,count,fault", [
    ("4801d8", 1, None), ("660ff6c1", 1, None), ("db07", 8, None),
    ("0f0b", 1, "invalid_opcode"), ("f4", 1, "general_protection"),
    ("f0410fb109", 1, None),
])
def test_fast_step(tmp_path: Path, code: str, count: int, fault: str | None) -> None:
    path = tmp_path / "step"
    write_fixture(path, [("entry", 0, bytes.fromhex(code))])
    api = Equanimity.for_backend("cfgfast")
    result = api.step(api.load(MapRequest(path)), PC)
    assert len(result.outcomes) == count
    assert all(o.fault_kind == fault for o in result.outcomes)
    assert all(o.target_value == PC + (0 if fault else len(bytes.fromhex(code))) for o in result.outcomes)


@pytest.mark.parametrize("relative", [False, True])
@pytest.mark.parametrize("sized", [False, True])
def test_indirect_table(tmp_path: Path, relative: bool, sized: bool) -> None:
    path = tmp_path / "table"
    _, sizes, first, second = write_table(path, relative, sized)
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(path))
    flow = api.cfg(image)
    jump = PC + (sum(sizes[:3]) if relative else sizes[0])
    assert flow.root == PC
    assert api.step(image, jump).outcomes[0].target_value is None
    assert flow.graph.get_any_node(PC) is not None


def test_stock_split_symbols(tmp_path: Path) -> None:
    import os
    import shutil
    from hashlib import sha1

    root = Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"]
    runtime, debug = root / "fixture.runtime", root / "fixture.debug"
    api = Equanimity.for_backend("cfgfast")
    bare = api.cfg(api.load(MapRequest(runtime, debug_store=tmp_path)))
    assert bare.root is not None
    address = bare.root + 16
    assert bare.graph.get_any_node(address) is None
    with pytest.raises(ValueError, match="build ID mismatch"):
        api.load(MapRequest(runtime, debug_symbols=root / "fixture.other"))
    with pytest.raises(FileNotFoundError):
        api.load(MapRequest(runtime, debug_symbols=tmp_path / "missing"))
    # The linker embeds a 20-byte SHA-1 build ID in a GNU note.
    raw = debug.read_bytes()
    marker = bytes.fromhex("040000001400000003000000") + b"GNU\0"
    note_start = raw.index(marker) + len(marker)
    identity = raw[note_start:note_start + sha1().digest_size].hex()
    cached = tmp_path / ".build-id" / identity[:2] / (identity[2:] + ".debug")
    cached.parent.mkdir(parents=True)
    shutil.copyfile(debug, cached)
    for request in (MapRequest(runtime, debug_symbols=debug), MapRequest(runtime, debug_store=tmp_path)):
        image = api.load(request)
        flow = api.cfg(image)
        assert flow.root == bare.root
        assert flow.graph.get_any_node(address) is not None
        assert api.step(image, address).outcomes[0].target_value == address + 3


def test_library_without_entry(tmp_path: Path) -> None:
    path = tmp_path / "library"
    write_fixture(path, [("exported", 0, b"\xc3")])
    contents = bytearray(path.read_bytes())
    contents[16:18] = (3).to_bytes(2, "little")
    contents[24:32] = bytes(8)
    path.write_bytes(contents)
    api = Equanimity.for_backend("cfgfast")
    flow = api.cfg(api.load(MapRequest(path)))
    assert flow.root is None
    assert flow.graph.get_any_node(PC) is not None
