import json
import sys
from pathlib import Path

import pytest
import yaml
from bench.score import Batch, Counts, Report, main, score
from bench.stage import stage
from bench.validate import Edge, Manifest, digest, read_artifact, validate
from bench.validate import main as validate_main


def write_case(root: Path, number: int, **updates: object) -> None:
    folder = root / str(number)
    artifacts = folder / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "sample.txt").write_text(f"{number}\n")
    manifest = {
        "id": str(number),
        "twin": str(number ^ 1),
        "family": str(number // 6),
        "artifacts": ["sample.txt"],
        "answer_key": [],
        "expected_fix": [],
        **updates,
    }
    labels = {
        "status": "reviewed",
        "answer_key": manifest.pop("answer_key"),
        "expected_fix": manifest.pop("expected_fix"),
    }
    (folder / "answer_key.yaml").write_text(yaml.safe_dump(labels))
    (folder / "scenario.yaml").write_text(yaml.safe_dump(manifest))


def test_schema() -> None:
    schema = Path("bench/schema/scenario.schema.json")
    assert json.loads(schema.read_text()) == Manifest.model_json_schema()


def test_complete(tmp_path: Path) -> None:
    for number in range(24):
        write_case(tmp_path, number)
    assert len(validate(tmp_path, complete=True)) == 24
    write_case(tmp_path, 0, answer_key=None)
    assert len(validate(tmp_path)) == 24
    with pytest.raises(ValueError, match="incomplete"):
        validate(tmp_path, complete=True)


def test_pair(tmp_path: Path) -> None:
    write_case(tmp_path, 0)
    with pytest.raises(ValueError, match="invalid twin"):
        validate(tmp_path)
    write_case(tmp_path, 1)
    with pytest.raises(ValueError, match="12 pairs"):
        validate(tmp_path, complete=True)
    write_case(tmp_path, 1, id="0")
    with pytest.raises(ValueError, match="duplicate id"):
        validate(tmp_path)


def test_location(tmp_path: Path) -> None:
    write_case(tmp_path, 1)
    edge = {"source": "a", "target": "b", "kind": "link", "file": "sample.txt", "line": 1}
    write_case(tmp_path, 0, answer_key=[[edge]])
    assert validate(tmp_path)["0"] == digest({"sample.txt": b"0\n"})
    write_case(tmp_path, 0, answer_key=[[edge, edge]])
    with pytest.raises(ValueError, match="disconnected"):
        validate(tmp_path)
    write_case(tmp_path, 0, answer_key=[[dict(edge, line=2)]])
    with pytest.raises(ValueError, match="invalid location"):
        validate(tmp_path)


@pytest.mark.parametrize("name", ["../file", "/file", "./file", r"a\b", "C:/file"])
def test_invalid_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="invalid artifact"):
        read_artifact(tmp_path, name)


def test_link(tmp_path: Path) -> None:
    (tmp_path / "alias").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="symlink"):
        read_artifact(tmp_path, "alias/file")


def test_score(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "cases"
    for i in range(24):
        write_case(root, i)
    edge = Edge(source="a", target="b", kind="link", file="sample.txt", line=1)
    write_case(root, 0, answer_key=[[edge.model_dump()]])
    hashes = validate(root)
    pins = {str(i): "1" for i in range(6)}
    batch = Batch(
        pins=pins,
        reports=[
            Report(
                tool=tool,
                version="1",
                case=case,
                digest=value,
                status="success",
                findings=[edge, edge] if case in {"0", "1"} else [],
                paths=[],
            )
            for tool in pins
            for case, value in hashes.items()
        ],
    )
    output = tmp_path / "results"
    monkeypatch.setattr(
        sys, "argv", ["score", str(root), str(tmp_path / "input.json"), str(output)]
    )
    (tmp_path / "input.json").write_text(batch.model_dump_json())
    main()
    rows = json.loads((output / "counts.json").read_text())
    assert len(rows) == 48
    assert rows[0]["tp"] == rows[0]["fp"] == 1
    assert rows[0]["precision"] == 0.5
    assert rows[0]["recall"] == 1
    assert rows[0]["f1"] == pytest.approx(2 / 3)
    assert rows[1]["precision"] is None
    assert "| 0.5000 | 1.0000 | 0.6667 |" in (output / "counts.md").read_text()
    assert "| 0 | 0 | paths | 0 | 0 | 1 |" in (output / "counts.md").read_text()
    first = batch.reports[0]
    first.paths = [[edge]]
    assert score(root, batch)[1] == Counts("0", "0", "paths", 1, 0, 0)
    first.paths = [[edge.model_copy(update={"line": 2})]]
    with pytest.raises(ValueError, match="invalid evidence"):
        score(root, batch)
    first.paths = []
    first.version = "2"
    with pytest.raises(ValueError, match="mismatch"):
        score(root, batch)
    batch.reports.pop(0)
    with pytest.raises(ValueError, match="missing"):
        score(root, batch)


def test_validate_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:

    monkeypatch.setattr(sys, "argv", ["validate"])
    validate_main()
    assert json.loads(capsys.readouterr().out) == Manifest.model_json_schema()
    for args in [["--complete"], [str(tmp_path)]]:
        monkeypatch.setattr(sys, "argv", ["validate", *args])
        with pytest.raises(SystemExit) as error:
            validate_main()
        assert error.value.code == 2
    write_case(tmp_path, 0)
    write_case(tmp_path, 1)
    validate_main()
    assert json.loads(capsys.readouterr().out) == validate(tmp_path)


def test_malformed_inputs(tmp_path: Path) -> None:
    write_case(tmp_path, 0, artifacts=["sample.txt", "sample.txt"])
    with pytest.raises(ValueError, match="duplicate artifact"):
        validate(tmp_path)
    write_case(tmp_path, 0)
    write_case(tmp_path, 1)
    sample = tmp_path / "1/artifacts/sample.txt"
    sample.write_text("0\n")
    with pytest.raises(ValueError, match="identical inputs"):
        validate(tmp_path)
    sample.unlink()
    with pytest.raises(ValueError, match="regular file"):
        validate(tmp_path)
    (tmp_path / "1/scenario.yaml").unlink()
    sample.write_text("1\n")
    with pytest.raises(ValueError, match="scenario directory"):
        validate(tmp_path)


def test_stage(tmp_path: Path) -> None:
    write_case(tmp_path, 0, artifacts=["nested/data.txt"])
    write_case(tmp_path, 1)
    folder = tmp_path / "0"
    source = folder / "artifacts/nested/data.txt"
    source.parent.mkdir()
    data = b"one\r\ntwo\n"
    source.write_bytes(data)
    expected = validate(tmp_path)["0"]
    with pytest.raises(RuntimeError, match="tool failed"), stage(folder, expected) as root:
        assert {p.relative_to(root).as_posix() for p in root.rglob("*")} == {
            "nested",
            "nested/data.txt",
        }
        assert all(p.stat().st_mode & 0o222 == 0 for p in [root, *root.rglob("*")])
        source.write_bytes(b"changed")
        assert (root / "nested/data.txt").read_bytes() == data
        raise RuntimeError("tool failed")
    assert not root.exists()
    with pytest.raises(ValueError, match="digest changed"), stage(folder, expected):
        pytest.fail("stale snapshot")


def test_duplicate_manifest_key(tmp_path: Path) -> None:
    write_case(tmp_path, 0)
    manifest = tmp_path / "0/scenario.yaml"
    with manifest.open("a") as stream:
        stream.write("id: duplicate\n")
    with pytest.raises(ValueError, match="duplicate manifest key"):
        validate(tmp_path)


@pytest.mark.parametrize(
    ("fp", "fn", "precision", "recall", "f1"),
    [
        (0, 0, None, None, None),
        (1, 0, 0, None, 0),
        (0, 1, None, 0, 0),
        (1, 1, 0, 0, 0),
    ],
)
def test_metrics_without_matches(
    fp: int, fn: int, precision: float | None, recall: float | None, f1: float | None
) -> None:
    assert Counts("tool", "family", "paths", 0, fp, fn).metrics() == {
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def test_review_gate(tmp_path: Path) -> None:
    for number in range(24):
        write_case(tmp_path, number)
    folder = tmp_path / "0"
    final = folder / "answer_key.yaml"
    draft = folder / "answer_key.draft.yaml"
    final.rename(draft)
    assert len(validate(tmp_path)) == 24
    with pytest.raises(ValueError, match="incomplete"):
        validate(tmp_path, complete=True)
    draft.write_text("status: unreviewed\nanswer_key: []\nexpected_fix: []\n")
    draft.rename(final)
    with pytest.raises(ValueError, match="incomplete"):
        validate(tmp_path, complete=True)
    final.write_text("status: reviewed\nanswer_key: []\nexpected_fix: []\n")
    draft.write_text("invalid yaml: [")
    assert len(validate(tmp_path, complete=True)) == 24
    final.unlink()
    final.symlink_to(draft)
    with pytest.raises(ValueError, match="linked review"):
        validate(tmp_path, complete=True)
