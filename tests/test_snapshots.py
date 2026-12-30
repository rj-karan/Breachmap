import os
from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine

from breachmap.cli import main
from breachmap.graph import Snapshot
from breachmap.snapshots import checkout, report
from breachmap.store import load_snapshot, save_snapshot

ROOT = Path("tests/fixtures/inventory")


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_roundtrip(
    backend: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    url = f"sqlite:///{tmp_path}/snap.db"
    if backend == "postgres":
        url = os.environ.get("BREACHMAP_TEST_POSTGRES_URL", "")
        if not url:
            pytest.skip("set BREACHMAP_TEST_POSTGRES_URL")
        assert url.startswith("postgresql")
    monkeypatch.setenv("BREACHMAP_DATABASE_URL", url)
    output = tmp_path / "one.json"
    output.touch(mode=0o644)
    assert main(["scan", "--checkout", str(ROOT), "--out", str(output)]) == 0
    first = int(capsys.readouterr().out.splitlines()[0].split()[-1])
    assert output.stat().st_mode & 0o077 == 0
    assert main(["scan", "--snapshot", str(output)]) == 0
    second = int(capsys.readouterr().out.splitlines()[0].split()[-1])
    assert second > first
    restored = tmp_path / "two.json"
    assert main(["scan", "--version", str(first), "--out", str(restored)]) == 0
    assert Snapshot.model_validate_json(output.read_bytes()) == Snapshot.model_validate_json(
        restored.read_bytes()
    )
    assert "saved snapshot" not in capsys.readouterr().out


def test_consistency() -> None:
    snap = checkout(ROOT)
    data = snap.model_dump()
    with pytest.raises(ValidationError, match="duplicate node"):
        Snapshot.model_validate(data | {"nodes": data["nodes"] * 2})
    with pytest.raises(ValidationError, match="duplicate edges"):
        Snapshot.model_validate(data | {"edges": data["edges"] * 2})
    with pytest.raises(ValidationError, match="unknown node"):
        Snapshot.model_validate(data | {"nodes": []})
    edge = data["edges"][0]
    for invalid in [
        {"level": "possible", "unknowns": [" "]},
        {"confidence": 1.1},
        {"evidence": [{"source": " ", "detail": "line"}]},
    ]:
        with pytest.raises(ValidationError):
            Snapshot.model_validate(data | {"edges": [edge | invalid]})
    engine = create_engine("sqlite://")
    assert save_snapshot(engine, snap) == 1
    with pytest.raises(KeyError):
        load_snapshot(engine, 999)
    snap.edges[0].evidence.clear()
    with pytest.raises(ValidationError):
        save_snapshot(engine, snap)


def test_missing_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BREACHMAP_DATABASE_URL", raising=False)
    with pytest.raises(SystemExit):
        main(["scan", "--version", "1"])
    (tmp_path / "item.tf").touch()
    with patch.object(Path, "read_text", side_effect=PermissionError(13, "denied", "item.tf")):
        result = checkout(tmp_path)
    assert "1 denied" in report(result.coverage)
    assert "4 not scanned" in report(result.coverage)
    assert "No coverage recorded" in report([])


def test_verify_incomplete(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "local.json"
    path.write_text(checkout(ROOT).model_dump_json())
    assert (
        main(
            [
                "verify-snapshot",
                "--snapshot",
                str(path),
                "--answer-key",
                "lab/answer-keys/v1-oidc.json",
            ]
        )
        == 1
    )
    assert "aws: incomplete coverage" in capsys.readouterr().out
