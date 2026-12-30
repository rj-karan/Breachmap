"""Minimize remediation cost over explicitly reviewed alternatives."""

import json
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints

from breachmap.types import EvidenceLevel

type Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
type Count = Annotated[int, Field(strict=True, ge=0)]


class Fix(BaseModel):
    """A reviewed change with cost and affected resources."""

    model_config = ConfigDict(extra="forbid")
    cost: Count
    workloads: frozenset[Label]
    files: frozenset[Label]
    removable: StrictBool = True


class Review(BaseModel):
    """Each listed alternative can independently resolve this case."""

    model_config = ConfigDict(extra="forbid")
    levels: list[EvidenceLevel] = Field(min_length=1)
    alternatives: frozenset[Label] = Field(min_length=1)

    @property
    def level(self) -> EvidenceLevel:
        """Use the weakest supplied evidence."""
        return min(self.levels, key=lambda level: level.rank)


class Portfolio(BaseModel):
    """A bounded small-lab optimization problem."""

    model_config = ConfigDict(extra="forbid")
    fixes: dict[Label, Fix] = Field(min_length=1)
    cases: dict[Label, Review] = Field(min_length=1)

    def rank(self, choice: tuple[str, ...]) -> tuple[int, int, int, tuple[str, ...]]:
        """Count shared costs and the union of affected workloads and files."""
        changes = [self.fixes[name] for name in choice]
        return (
            sum(change.cost for change in changes),
            len({w for change in changes for w in change.workloads}),
            len({f for change in changes for f in change.files}),
            choice,
        )

    def choose(self, requirements: list[frozenset[str]]) -> tuple[str, ...]:
        """Search candidate covers, keeping the best exact result."""
        if not requirements:
            return ()
        best: tuple[str, ...] | None = None
        pending = [frozenset[str]()]
        seen: set[frozenset[str]] = set()
        while pending:
            choice = pending.pop()
            if choice in seen:
                continue
            seen.add(choice)
            if len(seen) > 100000:
                raise ValueError("review exceeds the exact planning budget")
            names = tuple(sorted(choice))
            if best is not None and self.rank(names)[:3] > self.rank(best)[:3]:
                continue
            unmet = next((group for group in requirements if group.isdisjoint(choice)), None)
            if unmet is None:
                if best is None or self.rank(names) < self.rank(best):
                    best = names
            else:
                pending.extend(choice | {item} for item in sorted(unmet, reverse=True))
        if best is None:
            raise ValueError("no feasible cover")
        return best

    def plan(self) -> dict[str, object]:
        """Separate uncertain and disputed cases before optimization."""
        groups: list[frozenset[str]] = []
        held: list[str] = []
        confirm: dict[str, list[str]] = {}
        for name, review in sorted(self.cases.items()):
            if review.alternatives - self.fixes.keys():
                raise ValueError(f"unknown alternative for {name}")
            options = frozenset(key for key in review.alternatives if self.fixes[key].removable)
            if review.level == EvidenceLevel.DISPUTED:
                held.append(name)
            elif review.level == EvidenceLevel.POSSIBLE:
                confirm[name] = sorted(options)
            elif not options:
                raise ValueError(f"no removable alternative for {name}")
            else:
                groups.append(options)
        selected = self.choose(sorted(groups, key=len))
        cost, workloads, files, _ = self.rank(selected)
        return {
            "selected": list(selected),
            "cost": cost,
            "workloads": workloads,
            "files": files,
            "needs_confirmation": confirm,
            "disputed": held,
        }


def run(source: Path) -> int:
    """Print a deterministic review plan."""
    print(json.dumps(Portfolio.model_validate_json(source.read_bytes()).plan(), indent=2))
    return 0
