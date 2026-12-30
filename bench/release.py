"""Reject demonstration data in any release result file."""

import argparse
import html
import json
import re
from hashlib import sha256
from pathlib import Path

MARKERS = re.compile(r"synthetic|sample|demo(?:[-_ ]|\b)|mock[-_]|placeholder|fictional", re.I)


def check(root: Path, *, require_scores: bool = True) -> None:
    """Inspect every file, including hidden files and nested directories."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid results directory")
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"linked result {path}")
        if path.is_dir():
            continue
        body = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            body = json.dumps(json.loads(body), ensure_ascii=False)
        if MARKERS.search(str(path.relative_to(root))) or MARKERS.search(html.unescape(body)):
            raise ValueError(f"non-production data in {path}")
    if require_scores:
        from_file(root)


def from_file(root: Path) -> None:
    """Bind scores to a recorded successful run."""
    from_hash = json.loads((root / "provenance.json").read_bytes())
    data = (root / "counts.json").read_bytes()
    if not json.loads(data) or sha256(data).hexdigest() != from_hash["outputs"]["counts.json"]:
        raise ValueError("missing or stale scores")


def main() -> None:
    """Fail before packaging invalid results."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--candidate", action="store_true")
    args = parser.parse_args()
    check(args.root, require_scores=not args.candidate)


if __name__ == "__main__":
    main()
