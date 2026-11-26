import pytest
from aspectlib import Aspect, Proceed

from equanimity.stages import Engine, Rule, Stage, current


def test_ambiguous_register_offset_is_rejected_without_constraining_state():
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


def test_nested_advice_and_restoration():
    seen = []

    class Inner(Stage[int, int]):
        def run(self, engine, request):
            if request < 0:
                raise ValueError(request)
            return request + 1

    class Outer(Stage[int, int]):
        def run(self, engine, request):
            return engine.call(Inner, request)

    @Aspect
    def observe(engine, request):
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


def test_profile_attempt_order_and_failure_scope(tmp_path, monkeypatch):
    from equanimity import _profile as stages
    from equanimity import Equanimity, LoadRequest, exact_symbol_inventory_policy
    from elf import write_fixture

    api = Equanimity()
    path = tmp_path/"attempts"
    write_fixture(path, [("fn", 0, bytes.fromhex("4801d8660ff6c1db070f0b"))])
    image = api.load(LoadRequest(path, exact_symbol_inventory_policy(("fn",), open_transfers=True)))
    add, sad, fild, ud2 = api.cfg(image).occurrences

    checks = []
    original = stages.angr_successors_checked
    def trace(project, state, source, vex):
        frame = current.get()
        checks.append((frame.request.selectors, state, type(vex).__name__))
        return original(project, state, source, vex)
    monkeypatch.setattr(stages, "angr_successors_checked", trace)
    api.step(image, add)
    assert [kind for _, _, kind in checks] == ["NoneType"]
    checks.clear()
    api.step(image, sad)
    assert [kind for _, _, kind in checks] == ["_PsadbwEngine"]
    checks.clear()
    api.step(image, ud2)
    assert not checks
    result = api.step(image, fild)
    assert [s for s, _, _ in checks] == [(), *[(("ftop", i),) for i in range(8)]]
    assert len({id(state) for _, state, _ in checks}) == 9
    assert len(result.outcomes) == 8

    def repeat(*args):
        raise stages._SelectorSplitRequired("ftop")
    monkeypatch.setattr(stages, "angr_successors_checked", repeat)
    with pytest.raises(stages._SelectorSplitRequired):
        api.step(image, fild)
    def unrelated(*args):
        raise ArithmeticError("injected adapter failure")
    monkeypatch.setattr(stages, "angr_successors_checked", unrelated)
    with pytest.raises(ArithmeticError, match="adapter failure"):
        api.step(image, add)
    assert current.get() is None


def test_hint_ancestry_and_hint_free_profile(tmp_path, monkeypatch):
    from equanimity import _profile as stages
    from equanimity import Equanimity, LoadRequest, exact_symbol_inventory_policy
    from equanimity.stages import Invocation
    from dispatch_elf import write_fixture

    path = tmp_path/"indirect"
    write_fixture(path, sized=False)
    policy = exact_symbol_inventory_policy(("dispatch",), open_transfers=True)
    api = Equanimity()
    image = api.load(LoadRequest(path, policy))
    other = api.load(LoadRequest(path, policy))
    foreign = api._session(other).pinned
    seen = []
    def summarize(pinned, instructions, *, summarize):
        frame = current.get()
        seen.append(type(frame.stage))
        assert stages.under_open_cfg(frame)
        assert not stages.under_open_cfg(Invocation(frame.stage, stages.HintRequest(foreign, ()), frame.parent))
        assert not stages.under_open_cfg(Invocation(frame.stage, frame.request, None))
        summarize(instructions[0]["address"])
        return []
    original = stages.angr_successors_checked
    def attempt(*args):
        frame = current.get()
        seen.append(type(frame.stage))
        assert frame.nearest_parent(stages.Step) is not None
        assert frame.nearest_parent(stages.DispatchHints) is not None
        return original(*args)
    monkeypatch.setattr(stages, "recover_block_dispatch", summarize)
    monkeypatch.setattr(stages, "angr_successors_checked", attempt)
    cfg = api.cfg(image)
    assert seen == [stages.DispatchHints, stages.AngrAttempt]
    assert cfg.graph["roots"]["dispatch"]["extraction_coverage"]["status"] == "partial-indirect"
    assert current.get() is None
