import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from bench.runner import PINS, command, run


def test_isolation(tmp_path: Path) -> None:
    for tool in PINS:
        args = command(tool, tmp_path, "example")
        assert {"--network=none", "--pull=never", "--read-only", "--cap-drop=ALL"} <= set(args)
        assert args.count("--mount") == 1
        assert args[args.index("--mount") + 1].endswith(",dst=/input,readonly")


def test_independent(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "example").write_text("test")
    out = tmp_path / "out"
    with patch(
        "bench.runner.subprocess.run",
        side_effect=[
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
            FileNotFoundError(),
            subprocess.TimeoutExpired([], 1),
            subprocess.CompletedProcess([], 0),
        ],
    ):
        result = run(root, out, list(PINS))
    assert list(result.values()) == ["exit-1", "invalid-output", "execution-error", "timeout"]
    assert json.loads((out / "runs.json").read_bytes())["status"] == result
    assert len(list(out.glob("*.sarif"))) == 4
    (root / "answer_key.draft.yaml").touch()
    with pytest.raises(ValueError, match="artifacts"):
        run(root, out, list(PINS))
