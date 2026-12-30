import json
from contextlib import nullcontext
from pathlib import Path

import pytest

from breachmap.cli import main
from breachmap.review import Proposal

ORIGINAL = "on: push\npermissions: {contents: write}\njobs: {test: {runs-on: ubuntu-latest}}"
REDUCED = ORIGINAL.replace("write", "read")


def proposal() -> Proposal:
    return Proposal.model_validate(
        {
            "template": "workflow",
            "approved_file": "ci.yml",
            "changes": {"ci.yml": REDUCED},
            "original": ORIGINAL,
            "cost": 1,
            "before": "write",
            "after": "read",
            "rollback": "Revert commit",
            "records": {
                name: {"status": "pass", "evidence": "record.json"}
                for name in ["rebuilt", "ci", "required-access", "lab-denied"]
            },
        }
    )


def test_review(tmp_path: Path) -> None:
    data = proposal()
    path = tmp_path / "input.json"
    path.write_text(data.model_dump_json())
    assert main(["fix", "--dry-run", "--proposal", str(path)]) == 0
    del data.records["rebuilt"]
    assert not data.render()[1]
    data.changes["extra"] = ""
    assert not data.inspect()


@pytest.mark.parametrize(
    "edit",
    [
        REDUCED.replace("read", "'*'"),
        REDUCED.replace("runs-on", "continue-on-error: true, runs-on"),
        REDUCED.replace("push", "none"),
        "",
        ORIGINAL,
    ],
)
def test_block(edit: str) -> None:
    data = proposal()
    data.changes["ci.yml"] = edit
    with pytest.raises(ValueError) if not edit else nullcontext():
        assert not data.inspect()


def test_claims() -> None:
    data = proposal()
    data.template = "trust"
    data.original = '{"Statement":[{"Effect":"Allow"}]}'
    claims = {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main",
    }
    data.changes["ci.yml"] = json.dumps(
        {"Statement": [{"Effect": "Allow", "Condition": {"StringEquals": claims}}]}
    )
    assert data.inspect()
    data.changes["ci.yml"] = data.changes["ci.yml"].replace("main", "*")
    assert not data.inspect()
