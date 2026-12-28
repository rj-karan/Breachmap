import json
from pathlib import Path

import pytest
from bench.parse import parse
from bench.score import Counts, add_paths
from bench.validate import Edge


def step(line: int) -> Edge:
    return Edge(source="a", target="b", kind="ride", file="sample", line=line)


def test_tolerance() -> None:
    counts = Counts("demo", "example", "paths")
    add_paths(counts, [[step(2)], [step(4)]], [[step(3)], [step(1)], [step(1)]], 1)
    assert (counts.tp, counts.fp, counts.fn) == (2, 0, 0)
    counts = Counts("demo", "example", "paths")
    add_paths(counts, [[step(2)]], [[step(1)], [step(3)]], 1)
    assert (counts.tp, counts.fp, counts.fn) == (1, 1, 0)
    counts = Counts("demo", "example", "paths")
    add_paths(counts, [[step(2)]], [[step(1)]], 0)
    assert (counts.tp, counts.fp, counts.fn) == (0, 1, 1)
    counts = Counts("demo", "example", "paths")
    add_paths(counts, [[step(2)]], [[step(2).model_copy(update={"file": "other"})]], 1)
    assert counts.tp == 0


def test_no_evidence(tmp_path: Path) -> None:
    report = tmp_path / "report"
    report.touch()
    with pytest.raises(ValueError):
        parse(report, "sarif")
    run: dict[str, object] = {"tool": {"driver": {"name": "demo"}}, "results": []}

    def save() -> None:
        report.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))

    save()
    assert parse(report, "sarif") == []
    run["invocations"] = [{"executionSuccessful": False}]
    save()
    with pytest.raises(ValueError, match="producer failed"):
        parse(report, "sarif")
    run["invocations"] = []
    run["results"] = [
        {
            "ruleId": "r",
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x"}, "region": {}}}],
        }
    ]
    save()
    with pytest.raises(ValueError, match="startLine"):
        parse(report, "sarif")
