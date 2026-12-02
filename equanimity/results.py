"""Backend-independent simultaneous instruction relations."""
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TypedDict, cast

from ayxg.codec import typed_expr_roots_dag
from ayxg.expr import TypedExpr


@dataclass(frozen=True)
class Outcome:
    outcome_id: int
    guard: TypedExpr
    updates: Mapping[str, TypedExpr]
    target: TypedExpr
    target_value: int | None
    jumpkind: str
    fault_kind: str | None


class ExpressionDAG(TypedDict):
    encoding: str
    roots: list[int]
    nodes: list[dict[str, object]]


class OutcomeWire(TypedDict):
    outcome_id: int
    guard: int
    updates: list[int]
    target: int
    target_value: int | None
    jumpkind: str
    fault_kind: str | None


class StepWire(TypedDict):
    kind: str
    address: int
    source_guard: int
    expression_dag: ExpressionDAG
    outcomes: list[OutcomeWire]


@dataclass(frozen=True)
class StepResult:
    address: int
    source_guard: TypedExpr
    outcomes: tuple[Outcome, ...]

    def to_data(self) -> StepWire:
        roots = [self.source_guard]
        def add(expr: TypedExpr) -> int:
            roots.append(expr)
            return len(roots) - 1

        outcomes: list[OutcomeWire] = []
        for item in self.outcomes:
            outcomes.append({
                "outcome_id": item.outcome_id, "guard": add(item.guard),
                "updates": [add(expr) for expr in item.updates.values()],
                "target": add(item.target), "target_value": item.target_value,
                "jumpkind": item.jumpkind, "fault_kind": item.fault_kind,
            })
        return {"kind": "step", "address": self.address, "source_guard": 0,
                "expression_dag": cast(ExpressionDAG, typed_expr_roots_dag(tuple(roots))), "outcomes": outcomes}
