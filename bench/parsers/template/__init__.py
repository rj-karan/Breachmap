"""Copy this package to add a file-only report reader."""

from pathlib import Path

from pydantic import TypeAdapter

from bench.validate import Edge


def parse(path: Path) -> list[Edge]:
    """Translate the example format into evidence-bearing findings."""
    return TypeAdapter(list[Edge]).validate_json(path.read_bytes())
