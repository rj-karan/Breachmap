"""Exercise Bench locally with fictional transit routes and simulated reports."""

import argparse
import json
from pathlib import Path

from bench.score import Batch, Report, publish
from bench.stage import stage
from bench.validate import Edge, Scenario, validate

MODES = ("exact", "stops", "silent", "always", "first", "duplicate")


def route(start: str) -> list[Edge]:
    """Describe two segments of a fictional transit route."""
    return [
        Edge(source=start, target="hub", kind="ride", file="route.txt", line=1),
        Edge(source="hub", target="park", kind="ride", file="route.txt", line=2),
    ]


def make_cases(root: Path) -> None:
    """Write synthetic pairs whose second segment is open or closed."""
    for family in ("bus", "rail", "ferry", "tram"):
        for number in range(3):
            start = f"{family}-{number}"
            for state, twin in (("open", "closed"), ("closed", "open")):
                case = Scenario(
                    id=f"{start}-{state}",
                    twin=f"{start}-{twin}",
                    family=family,
                    artifacts=["route.txt"],
                    answer_key=[route(start)] if state == "open" else [],
                    expected_fix=["Close the second segment"] if state == "open" else [],
                )
                folder = root / case.id
                artifacts = folder / "artifacts"
                artifacts.mkdir(parents=True)
                (folder / "scenario.yaml").write_text(
                    case.model_dump_json(indent=2, exclude={"answer_key", "expected_fix"})
                )
                # Only the fictional transit demo simulates a completed review.
                labels = case.model_dump(include={"answer_key", "expected_fix"})
                (folder / "answer_key.yaml").write_text(
                    json.dumps({"status": "reviewed", **labels})
                )
                (artifacts / "route.txt").write_text(f"{start} hub open\nhub park {state}\n")


def simulate(directory: Path, mode: str) -> tuple[list[Edge], list[list[Edge]]]:
    """Generate a controlled response from staged transit data."""
    first, second = (directory / "route.txt").read_text().splitlines()
    steps = route(first.split()[0])
    if mode == "always":
        return [], [steps]
    if mode == "silent" or second.endswith("closed"):
        return [], []
    if mode == "first":
        return steps[:1], []
    if mode == "stops":
        return steps, []
    return [], [steps, steps] if mode == "duplicate" else [steps]


def demo(output: Path) -> None:
    """Generate a fresh synthetic corpus, normalized batch and scored outputs."""
    output.mkdir(parents=True)
    root = output / "cases"
    make_cases(root)
    hashes = validate(root, complete=True)
    pins = {f"demo-{mode}": "synthetic-1" for mode in MODES}
    reports = []
    for name, value in hashes.items():
        for mode in MODES:
            tool = f"demo-{mode}"
            with stage(root / name, value) as directory:
                findings, paths = simulate(directory, mode)
            reports.append(
                Report(
                    case=name,
                    tool=tool,
                    version=pins[tool],
                    digest=value,
                    status="success",
                    findings=findings,
                    paths=paths,
                )
            )
    reports.sort(key=lambda run: (run.case, run.tool))
    batch = Batch(pins=pins, reports=reports)
    (output / "pins.json").write_text(json.dumps(pins, indent=2))
    (output / "attempts.jsonl").write_text("".join(run.model_dump_json() + "\n" for run in reports))
    (output / "batch.json").write_text(batch.model_dump_json(indent=2))
    publish(output / "results", root, batch)


def main() -> None:
    """Run the demo in a new directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        demo(args.output)
    except FileExistsError:
        parser.error("choose a new demo directory")


if __name__ == "__main__":
    main()
