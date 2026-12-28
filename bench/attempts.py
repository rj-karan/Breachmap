"""Build a scoring batch from chronological offline attempts."""

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import Field, TypeAdapter

from bench.score import Batch, Report, aggregate, unique_fields
from bench.validate import Identifier, Name, Record, corpus


class Failure(Record):
    """A failed attempt cannot contain findings or paths."""

    case: Identifier
    tool: Identifier
    version: Name
    digest: str
    status: Literal["failed"]
    reason: Literal["timeout", "offline-unavailable", "invalid-output", "execution-error"]


Attempt = Annotated[Failure | Report, Field(discriminator="status")]
ATTEMPT = TypeAdapter(Attempt)


def assemble(root: Path, pins: Path, log: Path) -> tuple[Batch, Counter[str]]:
    """Require the latest attempt for every pinned pair to have succeeded."""
    batch = Batch.model_validate(
        {
            "pins": json.loads(pins.read_bytes(), object_pairs_hook=unique_fields),
            "reports": [],
        }
    )
    cases, hashes, lines = corpus(root, complete=True)
    latest: dict[tuple[str, str], Failure | Report] = {}
    failures: Counter[str] = Counter()
    with log.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            try:
                run = ATTEMPT.validate_python(json.loads(line, object_pairs_hook=unique_fields))
            except ValueError as exc:
                raise ValueError(f"invalid attempt on line {number}") from exc
            if batch.pins.get(run.tool) != run.version or hashes.get(run.case) != run.digest:
                raise ValueError(f"unknown or stale attempt on line {number}")
            latest[run.case, run.tool] = run
            if isinstance(run, Failure):
                failures[run.reason] += 1
    for key, attempt in sorted(latest.items()):
        if isinstance(attempt, Failure):
            raise ValueError(f"latest attempt failed for {key}: {attempt.reason}")
        batch.reports.append(attempt)
    aggregate(batch, cases, hashes, lines)
    return batch, failures


def main() -> None:
    """Read an immutable log and create a new normalized batch."""
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("root", "pins", "log", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    try:
        batch, failures = assemble(args.root, args.pins, args.log)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(batch.model_dump_json(indent=2) + "\n")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))
    print(
        json.dumps(
            {"successful_pairs": len(batch.reports), "prior_failures": failures}, sort_keys=True
        )
    )


if __name__ == "__main__":
    main()
