"""Summarize declared coverage without guessing from a family name."""

import argparse
from collections import defaultdict
from pathlib import Path

from bench.validate import Scenario, corpus


def report(root: Path) -> str:
    """Count cases and tags from validated manifests, independent of labels."""
    groups: dict[str, list[Scenario]] = defaultdict(list)
    if root.exists() and any(root.iterdir()):
        for case in corpus(root)[0].values():
            groups[case.family].append(case)
    lines = [
        "# Scenario coverage",
        "",
        "[OWASP CI/CD risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)"
        " are author-declared. Counts include drafts.",
        "",
        "| Family | Cases | Layers | OWASP CI/CD risks |",
        "|---|---:|---|---|",
    ]
    for name, cases in sorted(groups.items()):
        layers = sorted({v for case in cases for v in case.layers})
        risks = sorted(
            {v for case in cases for v in case.owasp_risks}, key=lambda v: int(v.split("-")[-1])
        )
        lines.append(
            f"| {name} | {len(cases)} | {', '.join(layers) or 'Undeclared'} | "
            f"{', '.join(risks) or 'Undeclared'} |"
        )
    if not groups:
        lines.append("| No cases | 0 | — | — |")
    return "\n".join(lines) + "\n"


def main() -> None:
    """Write the current corpus table."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path, nargs="?", default=Path("bench/cases"))
    parser.add_argument("--output", type=Path, default=Path("docs/bench/coverage.md"))
    args = parser.parse_args()
    args.output.write_text(report(args.root))


if __name__ == "__main__":
    main()
