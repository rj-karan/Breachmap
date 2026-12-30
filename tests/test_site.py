import json
from hashlib import sha256
from pathlib import Path

import pytest
from bench.coverage import report
from bench.score import Counts, render
from bench.site import generate


def test_leaderboard(tmp_path: Path) -> None:
    root = tmp_path / "results"
    root.mkdir()
    dest = tmp_path / "site"
    generate(root, dest)
    assert "Awaiting" in (dest / "index.html").read_text()
    data = render(
        [
            Counts("tool", family, metric, tp, 0, 1)
            for family, tp in [("a", 1), ("b", 3)]
            for metric in ("paths", "findings")
        ]
    )["counts.json"]
    (root / "counts.json").write_bytes(data)
    (root / "provenance.json").write_text(
        json.dumps(
            {"pins": {"tool": "1.0<test>"}, "outputs": {"counts.json": sha256(data).hexdigest()}}
        )
    )
    (root / "run-date.txt").write_text("2026-01-01")
    generate(root, dest)
    page = (dest / "index.html").read_text()
    assert "66.67%" in page and "1.0&lt;test&gt;" in page and "2026-01-01" in page
    (root / "counts.json").write_bytes(data + b" ")
    with pytest.raises(ValueError, match="stale"):
        generate(root, dest)


def test_coverage(tmp_path: Path) -> None:
    assert "No cases" in report(tmp_path)
    for name, twin in [("a", "b"), ("b", "a")]:
        case = tmp_path / name
        (case / "artifacts").mkdir(parents=True)
        (case / "artifacts/f").write_text(name)
        (case / "scenario.yaml").write_text(
            json.dumps(
                {
                    "id": name,
                    "twin": twin,
                    "family": "unit",
                    "layers": ["one"],
                    "owasp_risks": ["CICD-SEC-2"],
                    "artifacts": ["f"],
                }
            )
        )
    assert "| unit | 2 | one | CICD-SEC-2 |" in report(tmp_path)
