"""Aggregate normalized reports from a complete offline Bench run."""

import argparse
import json
from dataclasses import asdict, dataclass
from hashlib import sha256
from itertools import pairwise, product
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field

from bench.validate import Edge, Identifier, Name, Record, Scenario, Steps, corpus, read_artifact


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
    path_line_tolerance: int = Field(default=0, ge=0, le=3)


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


def compatible(left: list[Edge], right: list[Edge], tolerance: int) -> bool:
    """Only line numbers can differ within an ordered path."""
    return len(left) == len(right) and all(
        (a.source, a.target, a.kind, a.file) == (b.source, b.target, b.kind, b.file)
        and abs(a.line - b.line) <= tolerance
        for a, b in zip(left, right, strict=True)
    )


def add_paths(
    counts: Counts, expected: list[list[Edge]], actual: list[list[Edge]], tolerance: int
) -> None:
    """Use maximum one-to-one matching after removing exact duplicates."""
    if not tolerance:
        counts.add(keys(expected), keys(actual))
        return
    labels = {tuple(e.model_dump_json() for e in path): path for path in expected}
    reports = {tuple(e.model_dump_json() for e in path): path for path in actual}
    choices = [
        [i for i, label in enumerate(labels.values()) if compatible(path, label, tolerance)]
        for path in reports.values()
    ]
    assigned: dict[int, int] = {}

    def match(report: int, seen: set[int]) -> bool:
        for label in choices[report]:
            if label in seen:
                continue
            seen.add(label)
            if label not in assigned or match(assigned[label], seen):
                assigned[label] = report
                return True
        return False

    for index in range(len(choices)):
        match(index, set())
    counts.tp += len(assigned)
    counts.fp += len(reports) - len(assigned)
    counts.fn += len(labels) - len(assigned)


def score(root: Path, batch: Batch) -> list[Counts]:
    """Reject incomplete or mismatched batches before returning any counts."""
    return aggregate(batch, *corpus(root, complete=True))


def aggregate(
    batch: Batch,
    cases: dict[str, Scenario],
    hashes: dict[str, str],
    lines: dict[str, dict[str, int]],
) -> list[Counts]:
    """Pool reports against one validated corpus snapshot."""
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
        add_paths(
            totals.setdefault(group, Counts(*group)),
            case.answer_key or [],
            run.paths,
            batch.path_line_tolerance,
        )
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
    parser.add_argument(
        "--verify", action="store_true", help="recompute and compare existing files"
    )
    args = parser.parse_args()
    try:
        batch = Batch.model_validate(
            json.loads(args.batch.read_bytes(), object_pairs_hook=unique_fields)
        )
        publish(args.output, args.root, batch, verify=args.verify)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate fields at every JSON nesting level."""
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def render(rows: list[Counts]) -> dict[str, bytes]:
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
    return {
        "counts.json": (json.dumps(records, indent=2) + "\n").encode(),
        "counts.md": ("\n".join(table) + "\n").encode(),
    }


def fingerprint(value: object) -> str:
    """Hash canonical JSON without depending on mapping order."""
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def publish(output: Path, root: Path, batch: Batch, *, verify: bool = False) -> None:
    """Publish a fresh result directory or check it without writing."""
    cases, hashes, lines = corpus(root, complete=True)
    files = render(aggregate(batch, cases, hashes, lines))
    provenance = {
        "format": 1,
        "pins": batch.pins,
        "runs": len(batch.reports),
        "path_line_tolerance": batch.path_line_tolerance,
        "inputs": hashes,
        "manifests": {name: fingerprint(case.model_dump()) for name, case in cases.items()},
        "batch": fingerprint(batch.model_dump()),
        "outputs": {name: sha256(data).hexdigest() for name, data in files.items()},
    }
    files["provenance.json"] = (json.dumps(provenance, sort_keys=True, indent=2) + "\n").encode()
    if verify:
        for name, data in files.items():
            if read_artifact(output, name) != data:
                raise ValueError(f"verification failed for {name}")
        return
    output.mkdir(parents=True)
    for name, data in files.items():
        with (output / name).open("xb") as stream:
            stream.write(data)


if __name__ == "__main__":
    main()
