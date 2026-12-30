"""Classify recorded decisions without contacting an external service."""

import argparse
import hashlib
from collections import Counter
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from breachmap.types import EvidenceLevel

type Decision = Literal["allow", "deny"]
type Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
type Oracle = Literal["simulator", "access-analyzer", "subject-access-review"]


class Comparison(BaseModel):
    """One recorded evaluation with explicit independent checks."""

    model_config = ConfigDict(extra="forbid", strict=True)
    case: Name
    evidence: Name
    evaluator: Decision
    expected: list[Oracle]
    observed: dict[Oracle, Decision]
    unknowns: list[Name] = Field(default_factory=list)
    eks_only: bool = False

    @model_validator(mode="after")
    def consistent(self) -> Self:
        """Reject contradictory records before assigning a level."""
        if len(self.expected) != len(set(self.expected)) or self.observed.keys() - set(
            self.expected
        ):
            raise ValueError("expected checks must be unique and include every result")
        if self.eks_only and self.expected:
            raise ValueError("EKS-only cases have no independent oracle")
        return self

    @property
    def level(self) -> EvidenceLevel:
        """Apply the evidence decision tree to a recorded case."""
        if self.unknowns:
            return EvidenceLevel.POSSIBLE
        if not self.expected:
            return EvidenceLevel.DERIVED
        if any(value != self.evaluator for value in self.observed.values()):
            return EvidenceLevel.DISPUTED
        if len(self.observed) < len(self.expected):
            return EvidenceLevel.POSSIBLE
        return EvidenceLevel.VERIFIED


class Batch(BaseModel):
    """A single comparison run, counted once per case."""

    model_config = ConfigDict(extra="forbid")
    cases: list[Comparison] = Field(min_length=1)

    @model_validator(mode="after")
    def unique(self) -> Self:
        """Prevent accidental double counting."""
        if len({item.case for item in self.cases}) != len(self.cases):
            raise ValueError("duplicate case")
        return self

    def report(self, directory: Path) -> tuple[str, bool]:
        """Save disputed inputs and calculate agreement across comparable cases."""
        counts = Counter(item.level for item in self.cases)
        for item in self.cases:
            if item.level == EvidenceLevel.DISPUTED:
                directory.mkdir(exist_ok=True, parents=True)
                payload = item.model_dump_json(indent=2) + "\n"
                digest = hashlib.sha256(payload.encode()).hexdigest()
                target = directory / f"{digest}.json"
                try:
                    with target.open("x") as stream:
                        stream.write(payload)
                except FileExistsError:
                    if target.is_symlink() or target.read_text() != payload:
                        raise ValueError("conflicting regression record") from None
        matches = counts[EvidenceLevel.VERIFIED]
        total = matches + counts[EvidenceLevel.DISPUTED]
        ratio = f"{matches / total:.2%}" if total else "unmeasured"
        rows = [f"| {level} | {counts[level]} |" for level in EvidenceLevel]
        report = "\n".join(
            [
                "## Recorded agreement",
                "",
                "| Level | Cases |",
                "| --- | ---: |",
                *rows,
                "",
                f"Agreement {matches}/{total} ({ratio})",
                "",
            ]
        )
        return report, total > 0 and matches * 100 >= 99 * total


def configure(parser: argparse.ArgumentParser) -> None:
    """Register offline comparison inputs."""
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--lab", action="store_true", help="read lab/comparisons.json")
    group.add_argument("--comparisons", type=Path)
    parser.add_argument("--disputed", type=Path, default=Path("tests/iam/disputed"))
    parser.add_argument("--report", type=Path, help="write standalone Markdown")


def run(args: argparse.Namespace) -> int:
    """Report recorded observations without inventing absent measurements."""
    path = Path("lab/comparisons.json") if args.lab else args.comparisons
    batch = Batch.model_validate_json(path.read_bytes())
    report, passed = batch.report(args.disputed)
    if args.report:
        args.report.write_text(report)
    print(report)
    return int(not passed)
