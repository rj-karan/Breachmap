"""Aggregate normalized reports from a complete offline Bench run."""

import argparse
import json
from dataclasses import asdict, dataclass
from itertools import pairwise, product
from pathlib import Path
from typing import Literal

from pydantic import Field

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

    def metrics(self) -> dict[str, float | None]:
        """Calculate ratios after pooling cases, preserving undefined results."""
        predicted = self.tp + self.fp
        actual = self.tp + self.fn
        return {
            "precision": self.tp / predicted if predicted else None,
            "recall": self.tp / actual if actual else None,
            "f1": 2 * self.tp / (predicted + actual) if predicted + actual else None,
        }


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
    publish(args.output, score(args.root, Batch.model_validate_json(args.batch.read_bytes())))


def publish(output: Path, rows: list[Counts]) -> None:
    """Write both formats from the same totals."""
    table = [
        "| Tool | Family | Metric | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    records = []
    for row in rows:
        counts = asdict(row)
        metrics = row.metrics()
        records.append(counts | metrics)
        cells = list(map(str, counts.values()))
        cells.extend("N/A" if value is None else f"{value:.4f}" for value in metrics.values())
        table.append("| " + " | ".join(cells) + " |")
    output.mkdir(parents=True, exist_ok=True)
    (output / "counts.json").write_text(json.dumps(records, indent=2) + "\n")
    (output / "counts.md").write_text("\n".join(table) + "\n")


if __name__ == "__main__":
    main()
