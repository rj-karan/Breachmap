import json
import sys
from pathlib import Path

import pytest
import yaml
from bench.review import checklist, main
from bench.validate import load_case
from bench.validate_scenario import main as validate_main


@pytest.fixture
def pair(tmp_path: Path) -> Path:
    for name, twin in (("one", "two"), ("two", "one")):
        folder = tmp_path / name
        data = folder / "artifacts"
        data.mkdir(parents=True)
        (data / "sample.txt").write_text(f"{name}\nsecond\n")
        (folder / "scenario.yaml").write_text(
            yaml.safe_dump(
                {"id": name, "family": "demo", "twin": twin, "artifacts": ["sample.txt"]}
            )
        )
        (folder / "answer_key.draft.yaml").write_text(
            yaml.safe_dump({"status": "unreviewed", "answer_key": [], "expected_fix": []})
        )
    return tmp_path


def test_review_is_read_only(
    pair: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    draft = pair / "one/answer_key.draft.yaml"
    original = """status: unreviewed
answer_key:
  - - {source: a, target: b, kind: ride, file: sample.txt, line: 2}
expected_fix: [Close route]
"""
    draft.write_text(original)
    monkeypatch.setattr(sys, "argv", ["review", str(pair)])
    main()
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["evidence"] == [[{"file": "sample.txt", "line": 2}]]
    assert rows[1]["evidence"] == []
    assert all(row["status"] == "unreviewed" for row in rows)
    assert draft.read_text() == original
    assert load_case(pair / "one").answer_key is None
    draft.write_text(original.replace("line: 2", "line: 3"))
    with pytest.raises(SystemExit):
        main()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "invalid location sample.txt:3" in captured.err


def test_review_states(pair: Path) -> None:
    draft = pair / "one/answer_key.draft.yaml"
    original = draft.read_text()
    draft.write_text(original.replace("unreviewed", "reviewed"))
    with pytest.raises(ValueError, match="draft status"):
        checklist(pair)
    final = draft.with_name("answer_key.yaml")
    draft.rename(final)
    assert checklist(pair)[0]["status"] == "reviewed"
    draft.write_text(original)
    with pytest.raises(ValueError, match="conflicting"):
        checklist(pair)
    final.unlink()
    draft.write_text(original.replace("answer_key: []", "answer_key: null"))
    with pytest.raises(ValueError, match="incomplete"):
        checklist(pair)
    draft.unlink()
    with pytest.raises(ValueError, match="missing draft"):
        checklist(pair)


@pytest.mark.parametrize("state", ["unreviewed", "reviewed"])
def test_single_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], state: str
) -> None:
    folder = tmp_path / "single"
    artifacts = folder / "artifacts"
    artifacts.mkdir(parents=True)
    manifest = folder / "scenario.yaml"
    manifest.write_text("id: sample\ntwin: other\nfamily: demo\nartifacts: [file.txt]\n")
    key = folder / ("answer_key.draft.yaml" if state == "unreviewed" else "answer_key.yaml")
    key.write_text(
        f"status: {state}\nanswer_key:\n  - - {{source: a, target: b, kind: ride, file: file.txt, line: 2}}\nexpected_fix: []\n"
    )
    monkeypatch.setattr(sys, "argv", ["validate-scenario", str(folder)])
    with pytest.raises(SystemExit):
        validate_main()
    assert "file.txt" in capsys.readouterr().err
    data = artifacts / "file.txt"
    data.write_text("only one line\n")
    with pytest.raises(SystemExit):
        validate_main()
    assert "file.txt:2" in capsys.readouterr().err
    data.write_text("one\ntwo\n")
    validate_main()
    assert json.loads(capsys.readouterr().out)["status"] == state
    manifest.write_text("id: sample\n")
    with pytest.raises(SystemExit):
        validate_main()
    assert "artifacts" in capsys.readouterr().err
