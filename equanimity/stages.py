from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, cast


class Stage[Q, R](ABC):
    @abstractmethod
    def run(self, engine: Engine, request: Q) -> R: ...


class RuntimePhase[Q, R](Stage[Q, R]):
    pass


class Analysis[Q, R](Stage[Q, R]):
    pass


@dataclass(frozen=True)
class Invocation:
    stage: Stage[Any, Any]
    request: Any
    parent: Invocation | None

    def nearest_parent(self, kind: type[Stage[Any, Any]]) -> Invocation | None:
        cur = self.parent
        while cur is not None:
            if isinstance(cur.stage, kind):
                return cur
            cur = cur.parent
        return None


current: ContextVar[Invocation | None] = ContextVar("equanimity", default=None)


@dataclass(frozen=True)
class Rule:
    stage: type[Stage[Any, Any]]
    matches: Callable[[Invocation], bool]
    around: Callable[[Callable[..., Any]], Callable[..., Any]]


def wrap(next_run, rule):
    advised = rule.around(next_run)

    def run(engine, request):
        here = current.get()
        assert here is not None
        return (advised if rule.matches(here) else next_run)(engine, request)

    return run


class Engine:
    def __init__(self, stages, rules):
        # Profile is fixed for this engine. First registered advice is outermost.
        self._bound = {}
        self.backend_cache = {}  # confined to the worker's engine instance
        for stage in stages:
            kind = type(stage)
            if kind in self._bound:
                raise ValueError(f"duplicate stage class: {kind}")
            run = stage.run
            for rule in reversed(rules):
                if isinstance(stage, rule.stage):
                    run = wrap(run, rule)
            self._bound[kind] = stage, run

    def call[Q, R](self, kind: type[Stage[Q, R]], request: Q) -> R:
        stage, run = self._bound[kind]
        token = current.set(Invocation(stage, request, current.get()))
        try:
            return cast(R, run(self, request))
        finally:
            current.reset(token)
