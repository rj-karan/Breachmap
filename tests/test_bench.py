import json
from pathlib import Path

import pytest
import yaml
from bench.validate import Scenario, digest, read_artifact, validate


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
    (folder / "scenario.yaml").write_text(yaml.safe_dump(manifest))


def test_schema() -> None:
    schema = Path("bench/schema/scenario.schema.json")
    assert json.loads(schema.read_text()) == Scenario.model_json_schema()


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
