import json
import sys
from pathlib import Path

import pytest
from bench.demo import main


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
