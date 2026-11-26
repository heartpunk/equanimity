from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, cast


class Stage[Q, R](ABC):
    @abstractmethod
    def perform(self, engine: Engine, request: Q) -> R: ...


class RuntimePhase[Q, R](Stage[Q, R]):
    pass


class Analysis[Q, R](Stage[Q, R]):
    pass


@dataclass(frozen=True)
class Invocation:
    stage: Stage[Any, Any]
    request: object
    parent: Invocation | None

    def request_for[Q, R](self, kind: type[Stage[Q, R]]) -> Q:
        assert isinstance(self.stage, kind)
        return cast(Q, self.request)

    def nearest_parent(self, kind: type[Stage[Any, Any]]) -> Invocation | None:
        cur = self.parent
        while cur is not None:
            if isinstance(cur.stage, kind):
                return cur
            cur = cur.parent
        return None


current: ContextVar[Invocation | None] = ContextVar("equanimity", default=None)


@dataclass(frozen=True)
class Rule[Q, R]:
    stage: type[Stage[Q, R]]
    matches: Callable[[Invocation], bool]
    around: Callable[[Callable[[Engine, Q], R]], Callable[[Engine, Q], R]]


type BoundRun = Callable[[Engine, object], object]


def wrap(next_run: BoundRun, rule: Rule[Any, Any]) -> BoundRun:
    advised = rule.around(next_run)

    def perform(engine: Engine, request: object) -> object:
        here = current.get()
        assert here is not None
        return (advised if rule.matches(here) else next_run)(engine, request)

    return perform


class Engine:
    def __init__(self, stages: Iterable[Stage[Any, Any]], rules: tuple[Rule[Any, Any], ...]) -> None:
        # Profile is fixed for this engine. First registered advice is outermost.
        self._bound: dict[type[Stage[Any, Any]], tuple[Stage[Any, Any], BoundRun]] = {}
        self.backend_cache: dict[tuple[type, object], object] = {}  # confined to the worker's engine instance
        for stage in stages:
            kind = type(stage)
            if kind in self._bound:
                raise ValueError(f"duplicate stage class: {kind}")
            perform: BoundRun = stage.perform
            for rule in reversed(rules):
                if isinstance(stage, rule.stage):
                    perform = wrap(perform, rule)
            self._bound[kind] = stage, perform

    def call[Q, R](self, kind: type[Stage[Q, R]], request: Q) -> R:
        stage, perform = self._bound[kind]
        token = current.set(Invocation(stage, request, current.get()))
        try:
            return cast(R, perform(self, request))
        finally:
            current.reset(token)
