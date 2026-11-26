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
