"""Capture file-only SARIF reports from preloaded Docker images."""

import argparse
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from bench.parse import TOOLS, parse
from bench.validate import digest, read_artifact

PINS = {"zizmor": "1.33.1", "actionscope": "0.5.0", "checkov": "3.4.20", "trivy": "0.77.0"}
TRIVY = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
COMMANDS = {
    "zizmor": ["zizmor", "--offline", "--no-config", "--no-exit-codes", "--format", "sarif", "."],
    "actionscope": ["actionscope", "scan", ".", "--offline", "--output-format", "sarif"],
    "trivy": [
        "config",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--format",
        "sarif",
        ".",
    ],
    "checkov": [
        "sh",
        "-ec",
        "cd /tmp && checkov -d /input --skip-download --soft-fail "
        "-o sarif --output-file-path /tmp >/dev/null && cat results_sarif.sarif",
    ],
}


def command(tool: str, folder: Path, name: str) -> list[str]:
    """Mount only a private artifact copy under a fixed neutral path."""
    image = TRIVY if tool == "trivy" else f"bench-{tool}:{PINS[tool]}"
    return [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--name",
        name,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=2g",
        "--cpus=2",
        "--user",
        f"{os.getuid() or 65534}:{os.getgid() or 65534}",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=512m",  # noqa: S108
        "--env",
        "HOME=/tmp",
        "--mount",
        f"type=bind,src={folder},dst=/input,readonly",
        "--workdir",
        "/input",
        image,
        *COMMANDS[tool],
    ]


def capture(tool: str, folder: Path, output: Path) -> str:
    """Keep stdout and diagnostics even on malformed output or nonzero exit."""
    name = f"bench-{uuid4().hex}"
    report = output / f"{tool}.sarif"
    try:
        with report.open("xb") as stdout, (output / f"{tool}.stderr").open("xb") as stderr:
            result = subprocess.run(  # noqa: S603
                command(tool, folder, name), stdout=stdout, stderr=stderr, timeout=180, check=False
            )
        if result.returncode:
            return f"exit-{result.returncode}"
        parse(report, tool)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], check=False, timeout=15)  # noqa: S603,S607
        return "timeout"
    except ValueError:
        return "invalid-output"
    except OSError:
        return "execution-error"
    return "success"


def run(root: Path, output: Path, tools: list[str]) -> dict[str, str]:
    """Capture independent runs over the same frozen bytes."""
    if not root.is_dir() or root.is_symlink() or output.resolve().is_relative_to(root.resolve()):
        raise ValueError("use a regular input directory and separate output")
    files = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_dir():
            key = path.relative_to(root).as_posix()
            if ".git" in path.parts or path.name in {
                "scenario.yaml",
                "answer_key.yaml",
                "answer_key.draft.yaml",
                ".git",
            }:
                raise ValueError("supply the artifacts directory only")
            files[key] = read_artifact(root, key)
    if not files:
        raise ValueError("empty input")
    output.mkdir(parents=True)
    statuses = {}
    for tool in tools:
        with TemporaryDirectory(prefix="inputs-") as temp:
            folder = Path(temp)
            for key, data in files.items():
                target = folder / key
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            statuses[tool] = capture(tool, folder, output)
    summary = {"digest": digest(files), "versions": {k: PINS[k] for k in tools}, "status": statuses}
    (output / "runs.json").write_text(json.dumps(summary, indent=2) + "\n")
    return statuses


def main() -> None:
    """Return nonzero after attempting all requested tools if any failed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--tool", choices=TOOLS)
    args = parser.parse_args()
    statuses = run(args.root, args.output, [args.tool] if args.tool else list(TOOLS))
    print(json.dumps(statuses))
    if set(statuses.values()) != {"success"}:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
