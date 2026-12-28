import json
from pathlib import Path

import pytest
from bench.render import build
from bench.score import Counts, render


def test_outputs(tmp_path: Path) -> None:
    source = tmp_path / "counts.json"
    output = tmp_path / "site"
    report = render(
        [Counts("tool", "family", "paths", 2, 1, 0), Counts("tool", "family", "findings")]
    )
    source.write_bytes(report["counts.json"])
    build(source, output)
    assert (output / "results.md").read_bytes() == report["counts.md"]
    html = (output / "index.html").read_text()
    assert "0.6667" in html and "N/A" in html
    assert "<script" not in html
    rows = json.loads(source.read_bytes())
    rows[0]["tp"] = 9
    source.write_text(json.dumps(rows))
    with pytest.raises(ValueError, match="disagree"):
        build(source, output)
    rows[0]["tool"] = "<script>"
    source.write_text(json.dumps(rows))
    with pytest.raises(ValueError):
        build(source, output)
    assert html == (output / "index.html").read_text()
