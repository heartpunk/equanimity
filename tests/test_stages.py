from __future__ import annotations

from pathlib import Path
from collections.abc import Generator
import angr
from equanimity._state import AMD64State, _PsadbwEngine, _SelectorSplitRequired, angr_successors_checked
import pytest
from pyvex import IRSB
from aspectlib import Aspect, Proceed

from equanimity.stages import Engine, Rule, Stage, current


def test_ambiguous_register_offset_is_rejected_without_constraining_state() -> None:
    import angr
    from angr import claripy
    from equanimity._state import Amd64AdapterError, _concretize_unique_register_read_offset

    project = angr.load_shellcode(b"\x90", arch="amd64", load_address=0x400000)
    state = project.factory.blank_state(addr=0x400000)
    state.globals["_eq_capture_selectors"] = True
    offset = claripy.BVS("unconstrained_offset", 32, explicit_name=True)
    state.inspect.attrs.reg_read_offset = offset
    before = tuple(state.solver.constraints)

    with pytest.raises(Amd64AdapterError, match="cannot identify selector domain"):
        _concretize_unique_register_read_offset(state)

    assert state.inspect.attrs.reg_read_offset is offset
    assert tuple(state.solver.constraints) == before


def test_split_ftop_only_bypasses_solver_for_constant_offsets(monkeypatch: pytest.MonkeyPatch) -> None:
    from angr import claripy
    from equanimity._state import Amd64AdapterError, _concretize_unique_register_read_offset, fresh_instruction_state

    project = angr.load_shellcode(b"\x90", arch="amd64", load_address=0x400000)
    state = fresh_instruction_state(project, 0x400000, selector_assignments={"ftop": 3})
    top = state.regs.ftop
    assert isinstance(top, claripy.ast.BV)
    slot = (top.zero_extend(32) % 8)[31:0]
    state.inspect.attrs.reg_read_offset = 2408 + slot * 8
    with monkeypatch.context() as patch:
        def unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("constant x87 slot queried the path solver")
        patch.setattr(type(state.solver), "eval_upto", unexpected)
        _concretize_unique_register_read_offset(state)
    assert state.inspect.attrs.reg_read_offset == 2432

    # The residue does not pin the raw counter. A constraint can fix it later.
    state.inspect.attrs.reg_read_offset = top
    with pytest.raises(Amd64AdapterError, match="cannot identify selector domain"):
        _concretize_unique_register_read_offset(state)
    state.add_constraints(top == 0x103)
    _concretize_unique_register_read_offset(state)
    assert state.inspect.reg_read_offset == 0x103


def test_nested_advice_and_restoration() -> None:
    seen = []

    class Inner(Stage[int, int]):
        def perform(self, engine: Engine, request: int) -> int:
            if request < 0:
                raise ValueError(request)
            return request + 1

    class Outer(Stage[int, int]):
        def perform(self, engine: Engine, request: int) -> int:
            return engine.call(Inner, request)

    @Aspect
    def observe(engine: Engine, request: int) -> Generator[type[Proceed], int, None]:
        seen.append(("entry", request))
        try:
            value = yield Proceed
            seen.append(("exit", value))
        finally:
            seen.append(("cleanup", request))

    engine = Engine((Inner(), Outer()), (
        Rule(Inner, lambda frame: frame.nearest_parent(Outer) is not None, observe),
    ))
    assert engine.call(Outer, 7) == 8
    with pytest.raises(ValueError):
        engine.call(Outer, -1)
    assert current.get() is None
    assert engine.call(Inner, 2) == 3
    assert seen == [("entry", 7), ("exit", 8), ("cleanup", 7),
                    ("entry", -1), ("cleanup", -1)]


def test_profile_attempt_order_and_failure_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from equanimity import _profile as stages
    from equanimity import Equanimity, LoadRequest
    from elf import write_fixture

    api = Equanimity()
    path = tmp_path/"attempts"
    write_fixture(path, [("fn", 0, bytes.fromhex("4801d8660ff6c1f7f1db070f0b"))])
    image = api.load(LoadRequest(path))
    add, sad, div, fild, ud2 = (0x401000, 0x401003, 0x401007, 0x401009, 0x40100b)

    checks = []
    original = angr_successors_checked
    def trace(project: angr.Project, state: AMD64State, source: int, vex: _PsadbwEngine | None,
              *, irsb: IRSB | None = None) -> tuple[AMD64State, ...]:
        frame = current.get()
        assert frame is not None
        assert irsb is not None
        checks.append((frame.request_for(stages.AngrAttempt).selectors, state, type(vex).__name__))
        return original(project, state, source, vex, irsb=irsb)
    monkeypatch.setattr(stages, "angr_successors_checked", trace)
    api.step(image, add)
    assert [kind for _, _, kind in checks] == ["NoneType"]
    checks.clear()
    api.step(image, sad)
    assert [kind for _, _, kind in checks] == ["_PsadbwEngine"]
    checks.clear()
    api.step(image, div)
    assert [kind for _, _, kind in checks] == ["NoneType"]
    checks.clear()
    api.step(image, ud2)
    assert not checks
    result = api.step(image, fild)
    assert [s for s, _, _ in checks] == [(), *[(("ftop", i),) for i in range(8)]]
    assert len({id(state) for _, state, _ in checks}) == 9
    assert len(result.outcomes) == 8

    def repeat(*args: object, **kwargs: object) -> None:
        raise _SelectorSplitRequired("ftop")
    monkeypatch.setattr(stages, "angr_successors_checked", repeat)
    with pytest.raises(_SelectorSplitRequired):
        api.step(image, fild)
    def unrelated(*args: object, **kwargs: object) -> None:
        raise ArithmeticError("injected adapter failure")
    monkeypatch.setattr(stages, "angr_successors_checked", unrelated)
    with pytest.raises(ArithmeticError, match="adapter failure"):
        api.step(image, add)
    assert current.get() is None
