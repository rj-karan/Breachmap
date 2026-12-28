import json
from pathlib import Path

import pytest
from bench.parse import parse, relative
from bench.validate import Edge


@pytest.mark.parametrize(
    ("tool", "rule", "file"),
    [
        ("zizmor", "unpinned-uses", ".github/workflows/sample.yml"),
        ("Checkov", "CKV_SAMPLE", "main.tf"),
        ("Trivy", "AVD-SAMPLE", "manifest.yaml"),
        ("ActionScope", "AS-SAMPLE", "workflow.yml"),
    ],
)
def test_file(tmp_path: Path, tool: str, rule: str, file: str) -> None:
    report = tmp_path / "log.sarif"
    result = {
        "ruleId": rule,
        "message": {"text": "example"},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": 2}}}
        ],
    }
    run = {"tool": {"driver": {"name": tool}}, "results": [result]}
    report.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
    assert parse(report, tool.lower()) == [
        Edge(source=file, target=rule, kind="diagnostic", file=file, line=2)
    ]
    with pytest.raises(ValueError, match="driver"):
        parse(report, "trivy" if tool != "Trivy" else "checkov")


@pytest.mark.parametrize(
    "uri", ["../other", "%2e%2e/other", "file:///etc/sample", "https://example.org/x"]
)
def test_relative(uri: str) -> None:
    with pytest.raises(ValueError):
        relative(uri)


def test_generic(tmp_path: Path) -> None:
    file = tmp_path / "custom.sarif"
    driver = {"name": "Future", "rules": [{"id": "ABC"}]}
    result = {
        "ruleIndex": 0,
        "locations": [
            {"physicalLocation": {"artifactLocation": {"index": 0}, "region": {"startLine": 1}}}
        ],
    }
    run = {
        "tool": {"driver": driver},
        "results": [result, {"kind": "pass"}],
        "artifacts": [{"location": {"uri": "./my%20file"}}],
    }
    file.write_text(json.dumps({"version": "2.1.0", "runs": [run, run]}))
    assert [e.target for e in parse(file, "sarif")] == ["ABC", "ABC"]
    assert parse(file, "sarif")[0].file == "my file"
    result["ruleIndex"] = 2
    file.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
    with pytest.raises(ValueError, match="missing rule"):
        parse(file, "sarif")
