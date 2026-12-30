import json
from pathlib import Path

import pytest

from breachmap.cli import main
from breachmap.planning import Portfolio
from breachmap.types import EvidenceLevel

SAMPLE = Path("docs/examples/reviews.json")


def portfolio() -> Portfolio:
    return Portfolio.model_validate_json(SAMPLE.read_bytes())


def test_shared_fix(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["cut", "--reviews", str(SAMPLE)]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["cost"] == 3
    assert plan["selected"] == ["shared"]
    data = portfolio()
    data.fixes["shared"].removable = False
    assert data.plan()["cost"] == 5


def test_weakest() -> None:
    data = portfolio()
    for review in data.cases.values():
        review.levels.append(EvidenceLevel.POSSIBLE)
    data.cases["third"].levels.append(EvidenceLevel.DISPUTED)
    plan = data.plan()
    assert plan["needs_confirmation"] == {"first": ["a", "shared"], "second": ["b", "shared"]}
    assert plan["disputed"] == ["third"]
    assert plan["selected"] == []


def test_ties() -> None:
    data = portfolio()
    data.fixes["shared"].cost = 5
    assert data.plan()["selected"] == ["shared"]
    data.fixes["shared"].workloads = frozenset("abcd")
    assert data.plan()["selected"] == ["a", "b", "c"]
    data.fixes["shared"].workloads = frozenset("abc")
    assert data.plan()["selected"] == ["shared"]


def test_impossible() -> None:
    data = portfolio()
    for fix in data.fixes.values():
        fix.removable = False
    with pytest.raises(ValueError, match="no removable"):
        data.plan()
    del data.fixes["shared"]
    with pytest.raises(ValueError, match="unknown"):
        data.plan()
