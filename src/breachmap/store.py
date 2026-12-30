"""Persist snapshots as versioned JSON rows in Postgres (ADR-0001)."""

from __future__ import annotations

from sqlalchemy import JSON, Column, DateTime, Engine, Integer, MetaData, Table, insert, select

from breachmap.graph import Snapshot

_metadata = MetaData()
_snapshots = Table(
    "snapshots",
    _metadata,
    Column("id", Integer, primary_key=True),
    Column("schema_version", Integer, nullable=False),
    Column("observed_at", DateTime(timezone=True), nullable=False),
    Column("body", JSON, nullable=False),
)


def save_snapshot(engine: Engine, snapshot: Snapshot) -> int:
    """Insert one snapshot and return its version number; rows are never updated."""
    # Frozen models still contain mutable lists. Validate the exact payload before insertion.
    body = snapshot.model_dump(mode="json")
    Snapshot.model_validate(body)
    _metadata.create_all(engine)
    with engine.begin() as conn:
        result = conn.execute(
            insert(_snapshots).values(
                schema_version=snapshot.schema_version,
                observed_at=snapshot.observed_at,
                body=body,
            )
        )
        key = result.inserted_primary_key
    if key is None:  # pragma: no cover - every supported database returns it
        msg = "database returned no snapshot id"
        raise RuntimeError(msg)
    return int(key[0])


def load_snapshot(engine: Engine, snapshot_id: int) -> Snapshot:
    """Read a snapshot back, re-validating it; KeyError when it does not exist."""
    with engine.connect() as conn:
        body = conn.execute(
            select(_snapshots.c.body).where(_snapshots.c.id == snapshot_id)
        ).scalar_one_or_none()
    if body is None:
        raise KeyError(snapshot_id)
    return Snapshot.model_validate(body)
