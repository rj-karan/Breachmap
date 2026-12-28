import json
import sys
from pathlib import Path

import pytest
from bench.attempts import assemble, main
from bench.demo import demo


def test_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "demo"
    demo(root)
    log = root / "attempts.jsonl"
    pins = root / "pins.json"
    cases = root / "cases"
    original = log.read_text()
    failed = json.loads(original.splitlines()[0])
    failed.pop("findings")
    failed.pop("paths")
    failed.update(status="failed", reason="timeout")
    failure = json.dumps(failed) + "\n"
    log.write_text(original + failure)
    with pytest.raises(ValueError, match="latest attempt failed"):
        assemble(cases, pins, log)
    log.write_text(failure + original)
    output = root / "assembled.json"
    monkeypatch.setattr(sys, "argv", ["attempts", str(cases), str(pins), str(log), str(output)])
    main()
    assert json.loads(capsys.readouterr().out) == {
        "successful_pairs": 144,
        "prior_failures": {"timeout": 1},
    }
    assert log.read_text() == failure + original
    assert len(json.loads(output.read_text())["reports"]) == 144
    assert json.loads(output.read_text()) == json.loads((root / "batch.json").read_text())
    with pytest.raises(SystemExit):
        main()
    log.write_text(original.replace("synthetic-1", "wrong", 1))
    with pytest.raises(ValueError, match="stale attempt on line 1"):
        assemble(cases, pins, log)
    log.write_text('{"status":"failed"}\n')
    with pytest.raises(ValueError, match="invalid attempt on line 1"):
        assemble(cases, pins, log)
    log.write_text("")
    with pytest.raises(ValueError, match="missing 144 runs"):
        assemble(cases, pins, log)
