import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from breachmap.accuracy import Batch, Comparison
from breachmap.cli import main


def case(**changes: object) -> Comparison:
    return Comparison.model_validate(
        {
            "case": "one",
            "evidence": "review.json#1",
            "evaluator": "deny",
            "expected": ["simulator"],
            "observed": {"simulator": "deny"},
        }
        | changes
    )


def test_levels() -> None:
    assert case().level == "verified"
    assert case(expected=[], observed={}, eks_only=True).level == "derived"
    assert case(observed={}).level == "possible"
    assert case(unknowns=["context"]).level == "possible"
    assert (
        case(expected=["simulator", "access-analyzer"], observed={"simulator": "allow"}).level
        == "disputed"
    )
    kwargs: Mapping[str, object]
    for kwargs in (
        {"eks_only": True},
        {"expected": []},
        {"expected": ["simulator", "simulator"]},
    ):
        with pytest.raises(ValueError):
            case(**kwargs)
    with pytest.raises(ValueError):
        Batch(cases=[case(), case()])


def test_threshold_and_capture(tmp_path: Path) -> None:
    disagreement = case(case="../two", observed={"simulator": "allow"})
    checks = [case(case=str(i)) for i in range(99)]
    assert Batch(cases=[*checks, disagreement]).report(tmp_path)[1]
    assert not Batch(cases=[*checks[1:], disagreement]).report(tmp_path)[1]
    (record,) = tmp_path.glob("*.json")
    assert Comparison.model_validate_json(record.read_bytes()) == disagreement
    record.write_text("changed")
    with pytest.raises(ValueError, match="conflicting"):
        Batch(cases=[disagreement]).report(tmp_path)


def test_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        main(["verify", "--lab"])
    Path("lab").mkdir()
    path = Path("lab/comparisons.json")
    path.write_text(json.dumps({"cases": [case(observed={}).model_dump()]}))
    assert main(["verify", "--lab", "--report", "result.md"]) == 1
    assert "unmeasured" in Path("result.md").read_text()
    path.write_text(Batch(cases=[case()]).model_dump_json())
    assert main(["verify", "--comparisons", str(path)]) == 0
