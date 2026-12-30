from pathlib import Path
from unittest.mock import patch

import pytest

from breachmap.inventory import collect

ROOT = Path("tests/fixtures/inventory")


def test_declarations() -> None:
    with (
        patch("socket.socket.connect", side_effect=AssertionError("network")),
        patch("subprocess.Popen", side_effect=AssertionError("process")),
    ):
        graph = collect(ROOT)
    job = graph.nodes["Job:.github/workflows/build.yml#build"]
    assert job.attributes["id_token"] == "write"
    assert graph.nodes["Workflow:.github/workflows/build.yml"].attributes["triggers"] == ["push"]
    assert graph.nodes[next(e.target for e in graph.edges if e.type == "USES")].attributes["pinned"]
    assert (
        "Statement"
        in graph.nodes["Policy:IamRole:aws_iam_role.reader/assume_role_policy"].attributes[
            "document"
        ]
    )
    evidence = {(e.type, e.target): e.evidence[0].line for e in graph.edges}
    assert evidence["REFERENCES", "Policy:aws_iam_policy.report"] == 13
    assert evidence["REFERENCES", "IamRole:aws_iam_role.reader"] == 12
    assert evidence["DECLARES", "Policy:IamRole:aws_iam_role.reader/assume_role_policy"] == 3
    assert evidence["ANNOTATES", "IamRole:arn:aws:iam::000000000000:role/observer"] == 7
    assert evidence["BINDS", "ServiceAccount:reports/observer"] == 19
    assert evidence["REFERENCES", "Role:reports/viewer"] == 17
    assert evidence["REFERENCES", "ClusterRole:observer"] == 29
    assert evidence["BINDS", "Subject:Group/observers"] == 31
    for edge in graph.edges:
        assert edge.source in graph.nodes and edge.target in graph.nodes
        assert edge.fix_template and edge.collector_version and edge.observed_at.tzinfo
        loc = edge.evidence[0]
        assert 1 <= loc.line <= len((ROOT / loc.source).read_text().splitlines())


def test_local_only(tmp_path: Path) -> None:
    (tmp_path / "copy.tf").symlink_to((ROOT / "main.tf").resolve())
    (tmp_path / "extra").symlink_to(ROOT.resolve(), target_is_directory=True)
    assert not collect(tmp_path).edges
    folder = tmp_path / ".github/workflows"
    folder.mkdir(parents=True)
    (folder / "job.yaml").write_text(
        "on: [push, workflow_dispatch]\njobs:\n  call:\n    uses: ./local.yml\n"
    )
    graph = collect(tmp_path)
    assert "Trigger:workflow_dispatch" in graph.nodes
    assert not graph.nodes["Action:./local.yml"].attributes["pinned"]
    assert graph.nodes["Job:.github/workflows/job.yaml#call"].attributes["inherits_permissions"]
    (folder / "job.yaml").write_text("on: push\non: push")
    with pytest.raises(ValueError, match="duplicate YAML key"):
        collect(tmp_path)


def test_request_reference(tmp_path: Path) -> None:
    folder = tmp_path / ".github/workflows"
    folder.mkdir(parents=True)
    (folder / "job.yml").write_text(
        "on: push\npermissions: {}\njobs:\n  local:\n    steps:\n"
        "      - run: echo ACTIONS_ID_TOKEN_REQUEST_URL\n"
    )
    graph = collect(tmp_path)
    attrs = graph.nodes["Job:.github/workflows/job.yml#local"].attributes
    assert attrs["token_request_reference"] and attrs["id_token"] == "none"
