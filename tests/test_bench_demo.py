import json
import sys
from pathlib import Path

import pytest
from bench.demo import demo, main
from bench.score import main as score_main


def test_demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "demo"
    monkeypatch.setattr(sys, "argv", ["demo", str(root)])
    main()
    reports = json.loads((root / "batch.json").read_text())["reports"]
    assert len(reports) == 144
    rows = json.loads((root / "results/counts.json").read_text())
    assert len(rows) == 48
    scores = {(r["tool"], r["metric"]): r["f1"] for r in rows if r["family"] == "rail"}
    assert scores["demo-exact", "paths"] == scores["demo-duplicate", "paths"] == 1
    assert scores["demo-stops", "findings"] == 1
    assert scores["demo-stops", "paths"] == scores["demo-silent", "paths"] == 0
    assert scores["demo-always", "paths"] == pytest.approx(2 / 3)
    assert scores["demo-first", "findings"] == pytest.approx(2 / 3)
    with pytest.raises(SystemExit):
        main()


def test_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "demo"
    demo(root)
    results = root / "results"
    batch = root / "batch.json"
    args = ["score", str(root / "cases"), str(batch), str(results)]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit):
        score_main()
    args.append("--verify")
    score_main()
    provenance = json.loads((results / "provenance.json").read_text())
    assert provenance["runs"] == 144
    for name in ["counts.md", "counts.json", "provenance.json"]:
        path = results / name
        original = path.read_bytes()
        path.write_bytes(b"changed")
        with pytest.raises(SystemExit):
            score_main()
        assert f"verification failed for {name}" in capsys.readouterr().err
        assert path.read_bytes() == b"changed"
        path.write_bytes(original)
    manifest = root / "cases/bus-0-open/answer_key.yaml"
    manifest.write_text(manifest.read_text().replace("Close the second segment", "Updated fix"))
    with pytest.raises(SystemExit):
        score_main()
    assert "verification failed for provenance.json" in capsys.readouterr().err
    batch.write_text('{"pins":{"x":"1","x":"2"}}')
    with pytest.raises(SystemExit):
        score_main()
    assert "duplicate JSON field" in capsys.readouterr().err
