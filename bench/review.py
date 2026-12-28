"""Check draft evidence offline without approving labels or running the scorer."""

import argparse
import json
from pathlib import Path

import yaml

from bench.validate import Review, Scenario, inputs, load_case, load_yaml, validate


def inspect_case(folder: Path) -> dict[str, object]:
    """Return a checklist entry with locations for human inspection."""
    case = load_case(folder)
    draft = folder / "answer_key.draft.yaml"
    final = folder / "answer_key.yaml"
    if draft.exists() or draft.is_symlink():
        if final.exists():
            raise ValueError(f"{case.id}: conflicting draft and final keys")
        review = Review.model_validate(load_yaml(folder, draft.name))
        if review.status != "unreviewed":
            raise ValueError(f"{case.id}: draft status must be unreviewed")
        case = Scenario.model_validate(case.model_dump() | review.model_dump(exclude={"status"}))
        inputs(case, folder / "artifacts")
        status = "unreviewed"
    elif final.exists():
        status = "reviewed"
    else:
        raise ValueError(f"{case.id}: missing draft or final key")
    if case.answer_key is None or case.expected_fix is None:
        raise ValueError(f"{case.id}: incomplete or unapproved labels")
    return {
        "id": case.id,
        "family": case.family,
        "twin": case.twin,
        "status": status,
        "evidence": [
            [{"file": edge.file, "line": edge.line} for edge in steps] for steps in case.answer_key
        ],
        "fixes": len(case.expected_fix),
    }


def checklist(root: Path) -> list[dict[str, object]]:
    """Require valid twins while supporting incremental family reviews."""
    validate(root)
    return [inspect_case(folder) for folder in sorted(root.iterdir())]


def main() -> None:
    """Print JSON only after the entire checklist passes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    try:
        rows = checklist(args.root)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
