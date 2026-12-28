"""Aggregate normalized reports from a complete offline Bench run."""

import argparse
from dataclasses import asdict, dataclass
from itertools import pairwise, product
from pathlib import Path
from typing import Literal

from pydantic import Field, TypeAdapter

from bench.validate import Edge, Identifier, Name, Record, Steps, corpus


class Report(Record):
    """A successful run must explicitly supply both result lists."""

    case: Identifier
    tool: Identifier
    version: Name
    digest: str
    status: Literal["success"]
    findings: list[Edge]
    paths: list[Steps]


class Batch(Record):
    """Trusted version pins and normalized runs."""

    pins: dict[Identifier, Name] = Field(min_length=6, max_length=6)
    reports: list[Report]


@dataclass
class Counts:
    """Micro-aggregated counts for a tool, family and result type."""

    tool: str
    family: str
    metric: str
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def add[T](self, expected: set[T], actual: set[T]) -> None:
        """Count each distinct result once per case."""
        self.tp += len(expected & actual)
        self.fp += len(actual - expected)
        self.fn += len(expected - actual)


def keys(paths: list[list[Edge]]) -> set[tuple[str, ...]]:
    """Use ordered edge identity including evidence."""
    return {tuple(edge.model_dump_json() for edge in path) for path in paths}


def score(root: Path, batch: Batch) -> list[Counts]:
    """Reject incomplete or mismatched batches before returning any counts."""
    cases, hashes, lines = corpus(root, complete=True)
    todo = set(product(cases, batch.pins))
    totals: dict[tuple[str, str, str], Counts] = {}
    for run in batch.reports:
        pair = (run.case, run.tool)
        if pair not in todo:
            raise ValueError(f"duplicate or unknown run {pair}")
        todo.remove(pair)
        if run.version != batch.pins[run.tool] or run.digest != hashes[run.case]:
            raise ValueError(f"version or input mismatch {pair}")
        case = cases[run.case]
        expected = keys(case.answer_key or [])
        for path in run.paths:
            if any(a.target != b.source for a, b in pairwise(path)):
                raise ValueError(f"disconnected report {pair}")
        edges = run.findings + [edge for path in run.paths for edge in path]
        if any(edge.line > lines[run.case].get(edge.file, 0) for edge in edges):
            raise ValueError(f"invalid evidence {pair}")
        group = (run.tool, case.family, "paths")
        totals.setdefault(group, Counts(*group)).add(expected, keys(run.paths))
        group = (run.tool, case.family, "findings")
        totals.setdefault(group, Counts(*group)).add(
            {step for path in expected for step in path},
            {edge.model_dump_json() for edge in edges},
        )
    if todo:
        raise ValueError(f"missing {len(todo)} runs")
    return [totals[key] for key in sorted(totals)]


def main() -> None:
    """Write machine-readable counts and a Markdown table."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("batch", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rows = score(args.root, Batch.model_validate_json(args.batch.read_bytes()))
    table = ["| Tool | Family | Metric | TP | FP | FN |", "|---|---|---|---:|---:|---:|"]
    table.extend("| " + " | ".join(map(str, asdict(row).values())) + " |" for row in rows)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "counts.json").write_bytes(TypeAdapter(list[Counts]).dump_json(rows, indent=2))
    (args.output / "counts.md").write_text("\n".join(table) + "\n")


if __name__ == "__main__":
    main()
