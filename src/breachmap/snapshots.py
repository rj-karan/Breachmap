"""Validate, archive and export offline graph snapshots."""

import os
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from sqlalchemy import create_engine

from breachmap.coverage import CoverageEntry
from breachmap.graph import Snapshot
from breachmap.inventory import collect
from breachmap.inventory.fixtures import collect_fixtures
from breachmap.inventory.model import Inventory
from breachmap.lab import AnswerKey
from breachmap.store import load_snapshot, save_snapshot
from breachmap.types import EvidenceLevel


def checkout(root: Path) -> Snapshot:
    """Turn local declarations into a snapshot and merge repeated evidence."""
    return _freeze(collect(root))


def _freeze(inventory: Inventory) -> Snapshot:
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in inventory.edges:
        key = (item.source, item.type, item.target)
        if key in grouped:
            grouped[key]["evidence"].extend(e.model_dump() for e in item.evidence)
        else:
            grouped[key] = item.model_dump()
    return Snapshot.model_validate(
        {
            "observed_at": inventory.observed_at,
            "nodes": [node.model_dump() for node in inventory.nodes.values()],
            "edges": list(grouped.values()),
            "coverage": inventory.coverage,
        }
    )


def export(snapshot: Snapshot, path: Path) -> None:
    """Atomically replace the destination with a private file."""
    with NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temporary = Path(tmp.name)
        try:
            tmp.write(snapshot.model_dump_json(indent=2).encode())
            tmp.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def report(entries: list[CoverageEntry]) -> str:
    """Distinguish absent sources and incomplete reads from successes."""
    counts = Counter(item.status for item in entries)
    rows = [
        f"{item.source} {item.call} {item.target} {item.status} {item.detail}".rstrip()
        for item in entries
    ]
    rows.append(
        f"{counts['ok']} ok, {counts['denied']} denied, {counts['error']} errors, "
        f"{counts['not_scanned']} not scanned"
    )
    if not entries:
        rows.append("No coverage recorded")
    return "\n".join(rows)


def archive(
    root: Path | None,
    source: Path | None,
    version: int | None,
    output: Path | None,
    *,
    fixtures: Path | None = None,
) -> int:
    """Store a new version or retrieve one without inserting a copy."""
    url = os.environ.get("BREACHMAP_DATABASE_URL")
    if version is not None and not url:
        raise ValueError("set BREACHMAP_DATABASE_URL to load a snapshot")
    engine = create_engine(url) if url else None
    try:
        if version is not None and engine is not None:
            snapshot = load_snapshot(engine, version)
        else:
            if fixtures is not None:
                snapshot = _freeze(collect_fixtures(fixtures))
                print("offline fixture declarations only")
            elif root is not None:
                snapshot = checkout(root)
            elif source is not None:
                snapshot = Snapshot.model_validate_json(source.read_bytes())
            else:
                raise ValueError("missing input")
            if engine is not None:
                print(f"saved snapshot {save_snapshot(engine, snapshot)}")
        if output:
            export(snapshot, output)
        print(f"{len(snapshot.nodes)} nodes, {len(snapshot.edges)} edges")
        print(report(snapshot.coverage))
        return 0
    finally:
        if engine is not None:
            engine.dispose()


def verify(snapshot: Snapshot, key: AnswerKey) -> list[str]:
    """Compare a supplied offline export to the seeded lab's expected observations."""
    errors = []
    ids = {node.id for node in snapshot.nodes}
    edges = {edge.key: edge for edge in snapshot.edges}
    for route in key.routes:
        blocked = getattr(route, "blocked_at", None)
        if not set(route.nodes) <= ids:
            errors.append(f"{route.id}: missing nodes")
        for index, kind in enumerate(route.edges):
            item = edges.get((route.nodes[index], kind, route.nodes[index + 1]))
            if index == blocked:
                if item:
                    errors.append(f"{route.id}: unexpected blocked step {index}")
                break
            if not item or item.level not in {EvidenceLevel.VERIFIED, EvidenceLevel.DERIVED}:
                errors.append(f"{route.id}: missing or uncertain step {index}")
    for name in ("github", "aws", "kubernetes"):
        entries = [entry for entry in snapshot.coverage if entry.source == name]
        if not entries or any(entry.status != "ok" for entry in entries):
            errors.append(f"{name}: incomplete coverage")
    return errors
