from pathlib import Path

import pytest

from breachmap.cli import main
from breachmap.detection import History

SAMPLE = Path("docs/examples/history.json")


def test_drift(tmp_path: Path) -> None:
    output = tmp_path / "review.csv"
    assert main(["detect", "--history", str(SAMPLE), "--csv", str(output)]) == 0
    assert output.read_text().splitlines() == [
        "case,kind,before,after",
        "review-1,reopened,closed,open",
        "review-1,correlated,event-1,event-2",
    ]
    with pytest.raises(SystemExit):
        main(["detect", "--history", str(SAMPLE), "--csv", str(output)])


def test_window() -> None:
    run = History.model_validate_json(SAMPLE.read_bytes())
    run.events.reverse()
    run.current = {}
    assert len(run.alerts()) == 1
    run.window_seconds = 59
    assert not run.alerts()
    run.window_seconds = 60
    run.events[0].session = "another"
    assert not run.alerts()
    run.events.append(run.events[0])
    with pytest.raises(ValueError, match="duplicate"):
        run.alerts()
