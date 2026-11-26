import pytest
from aspectlib import Aspect, Proceed

from equanimity.stages import Engine, Rule, Stage, current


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
