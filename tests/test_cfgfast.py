from __future__ import annotations

from pathlib import Path

import pytest

from equanimity import Address, Discovery, Equanimity, LoadedObjectIdentity, MapRequest, Transfer
from elf import write_fixture
from dispatch_elf import write_fixture as write_table

PC = 0x401000


def exits(flow: Discovery, pc: int) -> set[Transfer]:
    return {t for f in flow.functions for b in f.blocks for t in b.exits if t.site.mapped == pc}


def facts(flow: Discovery, pc: int) -> set[tuple[str, str, int | None]]:
    return {(t.kind, t.evidence, t.target.mapped if t.target else None) for t in exits(flow, pc)}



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
    assert flow.root is not None and flow.root.mapped == PC
    assert facts(flow, PC) == {("fallthrough", "recovered", PC + 2), ("branch", "recovered", PC + 5)}
    assert PC + 7 not in {s.pc.mapped for f in flow.functions for b in f.blocks for s in b.sites}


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
    expected = {first, second} if sized else (set() if relative else {first})
    assert facts(flow, jump) == {("branch", "open", None), *(("branch", "candidate", pc) for pc in expected)}
    assert not exits(flow, jump - 1)
    assert flow.root is not None and flow.root.mapped == PC
    assert api.step(image, jump).outcomes[0].target_value is None
    assert PC in {f.entry.mapped for f in flow.functions}


def test_stock_split_symbols(tmp_path: Path) -> None:
    import os
    import shutil
    from hashlib import sha1

    root = Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"]
    root = root / "tests" / "split_debug"
    runtime, debug = root / "fixture.runtime", root / "fixture.debug"
    api = Equanimity.for_backend("cfgfast")
    bare = api.cfg(api.load(MapRequest(runtime, debug_store=tmp_path)))
    assert bare.root is not None
    address = bare.root.mapped + 16
    assert address not in {f.entry.mapped for f in bare.functions}
    assert all(not f.names for f in bare.functions)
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
        assert "companion_only" in next(f.names for f in flow.functions if f.entry.mapped == address)
        assert api.step(image, address).outcomes[0].target_value == address + 3


def test_library_without_entry(tmp_path: Path) -> None:
    path = tmp_path / "library"
    write_fixture(path, [("exported", 0, b"\xc3"), ("alias", 0, b"\xc3")])
    contents = bytearray(path.read_bytes())
    contents[16:18] = (3).to_bytes(2, "little")
    contents[24:32] = bytes(8)
    path.write_bytes(contents)
    api = Equanimity.for_backend("cfgfast")
    flow = api.cfg(api.load(MapRequest(path)))
    assert flow.root is None
    assert next(f.names for f in flow.functions if f.entry.mapped == PC) == ("alias", "exported")


def test_direct_call_and_cli(tmp_path: Path) -> None:
    import json
    import os
    import subprocess

    path = tmp_path / "call"
    write_fixture(path, [("caller", 0, bytes.fromhex("e80b000000c3")), ("callee", 16, b"\xc3")])
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(path))
    flow = api.cfg(image)
    assert facts(flow, PC) == {("call", "recovered", PC + 16), ("fallthrough", "inferred_continuation", PC + 5)}
    assert facts(flow, PC + 16) == {("return", "open", None)}
    target, = api.step(image, PC).outcomes
    assert (target.jumpkind, target.target_value) == ("Ijk_Call", PC + 16)
    cli = Path(os.environ["TEST_SRCDIR"]) / os.environ["TEST_WORKSPACE"] / "cfg"
    for backend, extra in (("cfgfast", []), ("bullshit", ["--comparison-symbol", "caller"])):
        output = subprocess.check_output([cli, f"--cfg-backend={backend}", *extra, path])
        record = json.loads(output)
        assert record["backend"] == backend
        if backend == "cfgfast":
            assert record["root"] == PC and record["functions"] == len(flow.functions)
        else:
            assert "caller" in record["roots"]


def test_relative_qemu_fixture(tmp_path: Path) -> None:
    import json
    data = json.loads((Path(__file__).parent / "fixtures/qemu-11.1.2-relative-dispatch/fixture.json").read_text())
    entry, targets = data["entry"], data["targets"]
    code = bytearray(b"\x90" * (max(targets) - entry + 1))
    original = bytes.fromhex(data["code_hex"])
    code[:len(original)] = original
    for target in targets:
        code[target-entry] = 0xc3
    path = tmp_path / "qemu-table"
    write_fixture(path, [("dispatch", entry % 4096, code)], base=(entry & ~4095) - 4096,
                  extra=bytes(data["table"]-entry-len(code)) + bytes.fromhex(data["table_hex"]))
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(path))
    flow = api.cfg(image)
    assert flow.root is not None and flow.root.mapped == entry & ~4095  # The fixture ELF starts before its named function.
    jump = entry + len(original) - 2
    assert api.step(image, jump).outcomes[0].target_value is None
    assert facts(flow, jump) == {("branch", "open", None), *(("branch", "candidate", pc) for pc in targets)}


def test_external_object_identity_and_mapped_code(tmp_path: Path) -> None:
    import json
    from hashlib import sha256

    main, library, spec = tmp_path / "main", tmp_path / "library", tmp_path / "objects.json"
    write_fixture(main, [("main", 0, b"\xc3")])
    write_fixture(library, [("library_fn", 0, bytes.fromhex("4801d8c30f0b"))], base=0)
    contents = bytearray(library.read_bytes())
    contents[16:18] = (3).to_bytes(2, "little")
    contents[24:32] = bytes(8)
    library.write_bytes(contents)
    record = {"path": str(library), "base_addr": 0x900000, "sha256": sha256(contents).hexdigest()}
    spec.write_text(json.dumps([record]))
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(main, objects=spec))
    expected = {main: sha256(main.read_bytes()).hexdigest(), library: sha256(contents).hexdigest()}
    record["sha256"] = "0" * 64
    spec.write_text(json.dumps([record]))
    with pytest.raises(ValueError, match="object hash mismatch"):
        api.load(MapRequest(main, objects=spec))
    main.unlink()
    library.unlink()
    spec.unlink()
    objects = {Path(obj["path"]): obj for obj in image.loaded_image["objects"]}
    assert {path: obj["sha256"] for path, obj in objects.items()} == expected
    assert (objects[library]["linked_base"], objects[library]["mapped_base"]) == (0, 0x900000)
    segment, = objects[library]["segments"]
    assert segment["executable"] and segment["address"] == 0x900000
    assert bytes.fromhex(segment["bytes"])[0x1000:0x1006] == bytes.fromhex("4801d8c30f0b")
    flow = api.cfg(image)
    assert flow.root is not None and flow.root.mapped == PC
    fn = next(f for f in flow.functions if "library_fn" in f.names)
    identity = LoadedObjectIdentity(expected[library], 0x900000)
    assert fn.entry == Address(0x901000, identity, 0x1000)
    block, = fn.blocks
    assert (block.start, block.end) == (fn.entry, Address(0x901004, identity, 0x1004))
    assert [(s.pc.linked, s.size, s.mnemonic, s.operands) for s in block.sites] == [
        (0x1000, 3, "add", "rax, rbx"), (0x1003, 1, "ret", "")]
    assert block.exits[0].site == Address(0x901003, identity, 0x1003)
    assert api.step(image, 0x901000).outcomes[0].target_value == 0x901003
    assert api.step(image, 0x901004).outcomes[0].fault_kind == "invalid_opcode"


def test_cfg_runs_once_and_only_on_demand(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from equanimity import _profile
    from equanimity._cfgfast import CFGFastAnalysis, FastCFGRequest
    from equanimity.stages import Engine

    def unexpected_inventory(*args: object, **kwargs: object) -> None:
        pytest.fail("the fast backend invoked the comparison inventory")

    original = CFGFastAnalysis.perform
    calls = 0
    def count(stage: CFGFastAnalysis, engine: Engine, request: FastCFGRequest) -> Discovery:
        nonlocal calls
        calls += 1
        return original(stage, engine, request)

    monkeypatch.setattr(_profile, "inventory_project", unexpected_inventory)
    monkeypatch.setattr(CFGFastAnalysis, "perform", count)
    path = tmp_path / "lazy"
    write_fixture(path, [("entry", 0, bytes.fromhex("4801d8c3"))])
    api = Equanimity.for_backend("cfgfast")
    image = api.load(MapRequest(path))
    step = api.step(image, PC)
    from ayxg.z3 import declaration_variables, expr_to_z3
    import z3
    ctx = z3.Context()
    variables = declaration_variables(image.declarations, ctx)
    left, right = variables["rax"], variables["rbx"]
    assert isinstance(left, z3.BitVecRef) and isinstance(right, z3.BitVecRef)
    solver = z3.Solver(ctx=ctx)
    solver.add(expr_to_z3(step.outcomes[0].updates["rax"], variables, ctx) != left + right)
    assert solver.check() == z3.unsat
    assert calls == 0
    assert api.cfg(image) is api.cfg(image)
    assert calls == 1

def test_terminal_call_and_detached_discovery(tmp_path: Path) -> None:
    from dataclasses import replace
    from equanimity.unsafe.angr import raw_cfgfast

    path = tmp_path / "terminal"
    write_fixture(path, [("entry", 0, bytes.fromhex("e800200000"))])
    api = Equanimity.for_backend("cfgfast")
    flow = api.cfg(api.load(MapRequest(path)))
    call, = exits(flow, PC)
    assert (call.kind, call.evidence, call.target) == ("call", "recovered", Address(PC + 0x2005, None, None))
    block = flow.functions[0].blocks[0]
    assert block.end == Address(PC + 5, block.start.object, PC + 5)
    assert raw_cfgfast(flow).model.get_any_node(PC) is not None
    detached = replace(flow)
    assert detached != flow and detached.functions == flow.functions
    with pytest.raises(ValueError, match="no live CFGFast backing"):
        raw_cfgfast(detached)


def test_overlapping_instruction_streams(tmp_path: Path) -> None:
    path = tmp_path / "overlap"
    # The branch lands inside MOV EAX, 0x90909090, starting a second legal decode.
    write_fixture(path, [("entry", 0, bytes.fromhex("7401b890909090c3"))])
    api = Equanimity.for_backend("cfgfast")
    flow = api.cfg(api.load(MapRequest(path)))
    blocks = next(f.blocks for f in flow.functions if f.entry.mapped == PC)
    sites = {s.pc.mapped: s for b in blocks for s in b.sites}
    assert sites[PC + 2].size == 5
    assert ("branch", "recovered", PC + 3) in facts(flow, PC)
    assert any(b.start.mapped == PC + 2 and b.end.mapped > PC + 3 for b in blocks)

def test_shared_suffix_membership(tmp_path: Path) -> None:
    path = tmp_path / "shared"
    # The taken path enters the suffix of ADD; INC; RET at the INC boundary.
    write_fixture(path, [("entry", 0, bytes.fromhex("74034801d848ffc0c3"))])
    api = Equanimity.for_backend("cfgfast")
    flow = api.cfg(api.load(MapRequest(path)))
    blocks = next(f.blocks for f in flow.functions if f.entry.mapped == PC)
    streams = {b.start.mapped: tuple(s.pc.mapped for s in b.sites) for b in blocks}
    assert streams[PC + 2] == (PC + 2, PC + 5, PC + 8)
    assert streams[PC + 5] == (PC + 5, PC + 8)


@pytest.mark.parametrize("code,kind", [("ffd0", "call"), ("f4", "unknown")])
def test_open_terminal_transfer(tmp_path: Path, code: str, kind: str) -> None:
    path = tmp_path / "open"
    write_fixture(path, [("entry", 0, bytes.fromhex(code))])
    api = Equanimity.for_backend("cfgfast")
    flow = api.cfg(api.load(MapRequest(path)))
    assert facts(flow, PC) == {(kind, "open", None)}
