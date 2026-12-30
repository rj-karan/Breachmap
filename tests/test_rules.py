import json
from pathlib import Path
from zipfile import ZipFile

import pytest
from sigma.matching import SigmaRuleMatcher

from breachmap.cli import main
from breachmap.rules import Watch


def test_export(tmp_path: Path) -> None:
    output = tmp_path / "rules.zip"
    assert main(["detect", "--lab", "--bundle", str(output)]) == 0
    with ZipFile(output) as bundle:
        assert len(bundle.namelist()) == 3
        pos = json.loads(bundle.read("watch-1/positive.json"))
        neg = json.loads(bundle.read("watch-1/negative-1.json"))
        assert pos != neg
        assert str(pos).lower() == str(neg).lower()


def test_failed_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SigmaRuleMatcher, "matches", lambda *_: None)
    output = tmp_path / "rules.zip"
    with pytest.raises(SystemExit):
        main(["detect", "--lab", "--bundle", str(output)])
    assert not output.exists()


def test_reject_patterns() -> None:
    with pytest.raises(ValueError):
        Watch(role="example", allowed=["*"])
    assert len(Watch(role="example", allowed=["123", "abc"]).bundle()) == 4
