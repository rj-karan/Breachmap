import shutil
from pathlib import Path

import pytest

from breachmap.cli import main
from breachmap.graph import Snapshot
from breachmap.inventory.fixtures import collect_fixtures

LAB = Path("lab/fixtures/v1-oidc")


def test_fixture_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BREACHMAP_DATABASE_URL", raising=False)
    output = str(tmp_path / "lab.json")
    assert main(["scan", "--fixtures", str(LAB.parent), "--out", output]) == 0
    snapshot = Snapshot.model_validate_json(Path(output).read_bytes())
    assert {item.source for item in snapshot.coverage} == {"github", "aws", "kubernetes"}
    assert all(item.call == "fixture" and item.status == "ok" for item in snapshot.coverage)
    assert len(snapshot.edges) == len(snapshot.nodes) - 1
    assert {edge.type for edge in snapshot.edges} == {"CONTAINS"}
    for edge in snapshot.edges:
        location = edge.evidence[0]
        assert location.line is not None
        lines = (LAB.parent / location.source).read_text().splitlines()
        assert lines[location.line - 1].strip()
        if location.detail == "/repos/0/workflows/0":
            assert location.line == 8
    assert any(edge.evidence[0].detail == "/repos/0/workflows/0" for edge in snapshot.edges)
    assert main(["scan", "--snapshot", output]) == 0
    assert (
        main(
            [
                "verify-snapshot",
                "--snapshot",
                output,
                "--answer-key",
                "lab/answer-keys/v1-oidc.json",
            ]
        )
        == 1
    )


def test_select_lab(tmp_path: Path) -> None:
    folder = shutil.copytree(LAB, tmp_path / "one")
    shutil.copytree(LAB, tmp_path / "two")
    with pytest.raises(ValueError, match="exactly one"):
        collect_fixtures(tmp_path)
    assert (
        collect_fixtures(folder).nodes["Repo:acme/app"].attributes["declaration"]["visibility"]
        == "public"
    )


def test_bad_inputs(tmp_path: Path) -> None:
    folder = shutil.copytree(LAB, tmp_path / "one")
    github = folder / "github.json"
    github.write_text('{"repos":[],"repos":[]}')
    with pytest.raises(ValueError, match="duplicate JSON"):
        collect_fixtures(folder)
    github.unlink()
    with pytest.raises(ValueError, match="regular file"):
        collect_fixtures(folder)
    github.symlink_to((LAB / "github.json").resolve())
    with pytest.raises(ValueError, match="regular file"):
        collect_fixtures(folder)
