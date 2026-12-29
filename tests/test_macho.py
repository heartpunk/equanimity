"""AArch64 instruction semantics through the public Equanimity API."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest
import z3
from ayxg.expr import TypedExpr
from ayxg.z3 import declaration_variables, expr_to_z3

from equanimity import Equanimity, LoadRequest, UnsupportedInstructionError, instruction_ranges
from test_interface import Symbols, boolean, prove

# cmp x0,#1; b.eq .+8; add x0,x0,#1; ret; stp x0,x1,[sp,#-16]!;
# ldp x2,x3,[sp],#16; svc #0. No Darwin SDK or host binary needed.
CODE = bytes.fromhex("1f0400f14000005400040091c0035fd6e007bfa9e20fc1a8010000d4200020d47f2303d5")


def macho(path: Path, kind: int, dependency: bytes = b"") -> int:
    base = 0x100000000 if kind == 2 else 0
    start = 0x200
    cmds = struct.pack("<II16sQQQQIIII", 25, 152, b"__TEXT", base, 4096,
                       0, start + len(CODE), 5, 5, 1, 0)
    cmds += struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", base + start,
                        len(CODE), start, 2, 0, 0, 0x80000400, 0, 0, 0)
    if kind == 2:
        cmds += struct.pack("<IIQQ", 0x80000028, 24, start, 0)
    if dependency:
        length = (len(dependency) + 25 + 7) & ~7
        cmds += (struct.pack("<6I", 12, length, 24, 0, 0, 0) + dependency).ljust(length, b"\0")
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, kind,
                         1 + (kind == 2) + bool(dependency), len(cmds),
                         0x200085 if kind == 2 else 0x85, 0)
    path.write_bytes((header + cmds).ljust(start, b"\0") + CODE)
    return base + start


@pytest.mark.parametrize("kind", [2, 6, 8])
def test_a64_control_and_memory(tmp_path: Path, kind: int) -> None:
    path = tmp_path / "thin"
    base = macho(path, kind)
    engine = Equanimity()
    image = engine.load(LoadRequest(path, runtime_files=(), strict_deps=True))
    obj, = image.loaded_image["objects"]
    assert tuple(instruction_ranges(obj)) == ((base, base + len(CODE)),)
    assert bytes.fromhex(obj["segments"][0]["bytes"])[12:16] == kind.to_bytes(4, "little")
    assert image.architecture["name"] == "AARCH64"
    assert image.architecture["ip_view"] == "pc"
    assert image.architecture["sp_view"] == "xsp"
    ctx = z3.Context()
    v = Symbols(declaration_variables(image.declarations, ctx))
    assert "rip" not in v and "cc_op" not in v and "w0" not in v
    assert {n for n in v if n.startswith("nzcv_")} == {"nzcv_" + n for n in "NZCV"}

    def term(expr: TypedExpr) -> z3.ExprRef:
        return expr_to_z3(expr, v, ctx)

    cmp = engine.step(image, base)
    prove(term(cmp.source_guard) == (v.bv("pc") == base))
    comparison, = cmp.outcomes
    x = v.bv("x0")
    prove((term(comparison.updates["nzcv_Z"]) == 1) == (x == 1))
    prove((term(comparison.updates["nzcv_N"]) == 1) == (x - 1 < 0))
    prove((term(comparison.updates["nzcv_C"]) == 1) == (x != 0))
    prove((term(comparison.updates["nzcv_V"]) == 1) == (x == (1 << 63)))
    branch = engine.step(image, base + 4)
    assert len(branch.outcomes) == 2
    guards = {o.target_value: boolean(term(o.guard)) for o in branch.outcomes}
    prove(guards[base + 12] == (v.bv("nzcv_Z") == 1))
    prove(guards[base + 8] == (v.bv("nzcv_Z") == 0))
    add, = engine.step(image, base + 8).outcomes
    prove(term(add.updates["x0"]) == x + 1)
    for name in set(v) - {"pc", "x0"}:
        prove(term(add.updates[name]) == v[name])
    ret, = engine.step(image, base + 12).outcomes
    assert ret.target_value is None
    prove(term(ret.target) == v["x30"])
    prove(term(ret.updates["pc"]) == term(ret.target))

    store, = engine.step(image, base + 16).outcomes
    load, = engine.step(image, base + 20).outcomes
    sp = v.bv("xsp")
    prove(term(store.updates["xsp"]) == sp - 16)
    prove(term(load.updates["xsp"]) == sp + 16)
    memory = v.memory
    for i in range(16):
        low = (i % 8) * 8
        byte = z3.Extract(low + 7, low, v.bv(f"x{i // 8}"))
        memory = z3.Store(memory, sp - 16 + i, byte)
    prove(term(store.updates["mem"]) == memory)
    for i in range(2):
        word = z3.Concat(*[v.memory[sp + 8 * i + j] for j in reversed(range(8))])
        prove(term(load.updates[f"x{2 + i}"]) == word)
    with pytest.raises(UnsupportedInstructionError, match="external"):
        engine.step(image, base + 24)
    trap, = engine.step(image, base + 28).outcomes
    assert (trap.jumpkind, trap.fault_kind, trap.target_value) == ("Ijk_SigTRAP", "signal_trap", base + 28)
    prove(term(trap.updates["pc"]) == base + 28)
    with pytest.raises(UnsupportedInstructionError, match="authentication"):
        engine.step(image, base + 32)
    for outside in (base - 4, base + 1, base + len(CODE)):
        with pytest.raises(ValueError):
            engine.step(image, outside)


def test_open_install_name(tmp_path: Path) -> None:
    path = tmp_path / "plugin"
    name = "@rpath/Example.framework/Example"
    macho(path, 8, name.encode())
    api = Equanimity()
    obj = api.load(LoadRequest(path, runtime_files=())).loaded_image
    edge, = obj["dependencies"]
    assert edge["name"] == name and edge["provider"] is None
    with pytest.raises(ValueError, match="missing runtime dependency"):
        api.load(LoadRequest(path, runtime_files=(), strict_deps=True))


def test_conditional_compare(tmp_path: Path) -> None:
    path = tmp_path / "conditional"
    base = macho(path, 8)
    # ccmp x0,#1,#4,ne. With Z set the replacement NZCV literal is 0100.
    path.write_bytes(path.read_bytes()[:base] + bytes.fromhex("041841fa") + CODE[4:])
    api = Equanimity()
    im = api.load(LoadRequest(path, runtime_files=()))
    ctx = z3.Context()
    variables = Symbols(declaration_variables(im.declarations, ctx))
    one, = api.step(im, base).outcomes
    x = variables.bv("x0")
    z = variables.bv("nzcv_Z") == 1
    for name, expected in (
        ("N", z3.And(z3.Not(z), x - 1 < 0)),
        ("Z", z3.Or(z, x == 1)),
        ("C", z3.And(z3.Not(z), x != 0)),
        ("V", z3.And(z3.Not(z), x == (1 << 63))),
    ):
        expr = expr_to_z3(one.updates["nzcv_" + name], variables, ctx)
        prove((expr == 1) == expected)


def test_data_in_code_and_upward_ordinal(tmp_path: Path) -> None:
    path = tmp_path / "segments"
    start = macho(path, 8, b"/lib/one")
    raw = bytearray(path.read_bytes())
    length, = struct.unpack_from("<I", raw, 20)
    offset = 32 + length
    # Upward load counts as the second dependency. An embedded 4-byte
    # table must not be part of the selected instruction domain.
    struct.pack_into("<II", raw, 16, 4, length + 56)
    struct.pack_into("<6I16s", raw, offset, 0x80000023, 40, 24, 0, 0, 0, b"/lib/two")
    struct.pack_into("<4I", raw, offset + 40, 0x29, 16, len(raw), 8)
    path.write_bytes(raw + struct.pack("<IHH", start + 8, 4, 1))
    api = Equanimity()
    im = api.load(LoadRequest(path, runtime_files=()))
    assert [e["name"] for e in im.loaded_image["dependencies"]] == ["/lib/one", "/lib/two"]
    obj, = im.loaded_image["objects"]
    assert tuple(instruction_ranges(obj)) == ((start, start + 8), (start + 12, start + len(CODE)))
    with pytest.raises(ValueError):
        api.step(im, start + 8)


def test_arm64e_chains_preserve_open_pointer(tmp_path: Path) -> None:
    path = tmp_path / "pointers"
    start = macho(path, 6)
    raw = bytearray(path.read_bytes())
    struct.pack_into("<I", raw, 8, 2)
    struct.pack_into("<II", raw, 16, 2, 152 + 16)
    struct.pack_into("<4I", raw, 32 + 152, 0x80000034, 16, len(raw), 60)
    struct.pack_into("<QQ", raw, 0x180, (1 << 51) | start, (1 << 63) | (start + 4))
    header = struct.pack("<7I", 0, 28, 60, 60, 0, 1, 0)
    starts = struct.pack("<IIIHHQIHH", 1, 8, 24, 4096, 12, 0, 0, 1, 0x180)
    path.write_bytes(raw + header + starts)
    image = Equanimity().load(LoadRequest(path, runtime_files=()))
    obj, = image.loaded_image["objects"]
    assert [(r["address"], r["resolved"]) for r in obj["relocations"]] == [
        (0x180, True), (0x188, False)]
    slot, = obj["undefined_bytes"]
    assert slot == {"address": 0x188, "size": 8, "reason": "pointer-authentication"}
    mapped = bytes.fromhex(obj["segments"][0]["bytes"])
    assert int.from_bytes(mapped[0x180:0x188], "little") == start


def test_a64_rounding_modes_and_undefined_word(tmp_path: Path) -> None:
    path = tmp_path / "round"
    base = macho(path, 8)
    # scvtf d0, x8 / fdiv d0, d0, d1 / udf #16
    path.write_bytes(path.read_bytes()[:base] + bytes.fromhex("0001629e0018611e10000000") + CODE[12:])
    api = Equanimity()
    im = api.load(LoadRequest(path, runtime_files=()))
    ctx = z3.Context()
    vs = Symbols(declaration_variables(im.declarations, ctx))
    fpcr = vs.bv("fpcr")
    for pc in (base, base + 4):
        outcomes = api.step(im, pc).outcomes
        assert len(outcomes) == 4
        for i, o in enumerate(outcomes):
            guard = boolean(expr_to_z3(o.guard, vs, ctx))
            prove(guard == (z3.Extract(23, 22, fpcr) == i))
            if "fpcr" in o.updates:
                prove(z3.Implies(guard, expr_to_z3(o.updates["fpcr"], vs, ctx) == fpcr))
            assert "q0" in o.updates and o.target_value == pc + 4
            if pc == base:
                # 2^53+1 rounds up only for round-toward-positive here.
                val = expr_to_z3(o.updates["q0"], vs, ctx)
                expected = 0x4340000000000001 if i == 1 else 0x4340000000000000
                prove(z3.Implies(vs.bv("x8") == (1 << 53) + 1, val == expected))
    bad, = api.step(im, base + 8).outcomes
    assert (bad.fault_kind, bad.jumpkind, bad.target_value) == (
        "invalid_opcode", "Ijk_SigILL", base + 8)
