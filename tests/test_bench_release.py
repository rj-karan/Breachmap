from pathlib import Path
from typing import Any

import yaml


def test_bench_release_boundary() -> None:
    flow: dict[Any, Any] = yaml.safe_load(Path(".github/workflows/bench-release.yml").read_bytes())
    # PyYAML's YAML 1.1 reader treats an unquoted on as True.
    assert flow.get("on", flow.get(True)) == {"push": {"tags": ["bench-v0.1"]}}
    assert flow["permissions"] == {}
    jobs = flow["jobs"]
    assert jobs["verify"]["permissions"] == {"contents": "read"}
    assert jobs["publish"]["needs"] == "verify"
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
