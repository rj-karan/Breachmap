from pathlib import Path
from typing import Any

import pytest
import yaml
from bench.release import check


def test_bench_release_boundary() -> None:
    flow: dict[Any, Any] = yaml.safe_load(Path(".github/workflows/bench-release.yml").read_bytes())
    # PyYAML's YAML 1.1 reader treats an unquoted on as True.
    assert flow.get("on", flow.get(True)) == {"push": {"tags": ["bench-v0.1", "bench-rc-*"]}}
    assert flow["permissions"] == {}
    jobs = flow["jobs"]
    assert jobs["verify"]["permissions"] == {"contents": "read"}
    assert jobs["publish"]["needs"] == "verify"
    assert "bench-v0.1" in jobs["publish"]["if"]
    assert jobs["dry-run"]["permissions"] == {"contents": "read"}
    assert "bench.release docs/bench/results" in jobs["verify"]["steps"][-1]["run"]
    steps = jobs["publish"]["steps"]
    sign = [step["with"] for step in steps if step.get("uses", "").startswith("actions/attest@")]
    assert len(sign) == 2
    assert sign[0]["subject-checksums"] == "SHA256SUMS"
    assert sign[1]["subject-path"] == "bench-v0.1.tar.gz"
    assert sign[1]["sbom-path"] == "bench-v0.1.cdx.json"
    assert "--verify-tag" in steps[-1]["run"]
    for job in jobs.values():
        assert job["timeout-minutes"] > 0
        for step in job["steps"]:
            if "uses" in step:
                assert len(step["uses"].split("@")[1]) == 40
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False


def test_release_guard(tmp_path: Path) -> None:
    root = tmp_path / "nested"
    root.mkdir()
    (tmp_path / "clean.md").write_text("OK")
    for marker in ["SYNTHETIC", "Sample data", "demo-abc", "samp&#108;e"]:
        (root / ".hidden").write_text(marker)
        for candidate in (True, False):
            with pytest.raises(ValueError, match="non-production"):
                check(tmp_path, require_scores=candidate)
    (root / ".hidden").write_text("OK")
    check(tmp_path, require_scores=False)
    with pytest.raises(FileNotFoundError):
        check(tmp_path)
