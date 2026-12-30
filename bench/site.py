"""Generate a self-contained leaderboard using checked score files."""

import json
from datetime import date
from html import escape
from pathlib import Path

from pydantic import TypeAdapter

from bench.release import check
from bench.render import Row
from bench.score import Counts, unique_fields

REPO = "https://github.com/rj-karan/Breachmap"


def table(rows: list[Counts], versions: dict[str, str], *, detailed: bool) -> str:
    """Render a stable ranking without rounding intermediate counts."""
    head = "<th>Family</th>" if detailed else ""
    body = []

    def order(row: Counts) -> tuple[str, str, float, str]:
        value = row.metrics()["f1"]
        return row.family, row.metric, -value if value is not None else 1, row.tool

    for row in sorted(rows, key=order):
        family = f"<td>{row.family}</td>" if detailed else ""
        metrics = "".join(
            "<td>—</td>" if v is None else f"<td>{v:.2%}</td>" for v in row.metrics().values()
        )
        body.append(
            f"<tr>{family}<td>{row.tool} <small>{escape(versions[row.tool])}</small></td>"
            f"<td>{row.metric}</td>{metrics}</tr>"
        )
    empty = '<tr><td colspan="6">Awaiting the first reviewed run</td></tr>'
    return (
        f'<div class="scroll"><table><thead><tr>{head}<th>Tool / version</th>'
        "<th>Metric</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>"
        f"<tbody>{''.join(body) or empty}</tbody></table></div>"
    )


def generate(root: Path, output: Path) -> None:
    """Use a separate run record for the observation date, never build time."""
    scores = root / "counts.json"
    check(root, require_scores=scores.exists())
    versions: dict[str, str] = {}
    totals: dict[tuple[str, str], Counts] = {}
    details = []
    seen = set()
    stamp = "No published run"
    if scores.exists():
        metadata = json.loads(
            (root / "provenance.json").read_bytes(), object_pairs_hook=unique_fields
        )
        versions = TypeAdapter(dict[str, str]).validate_python(metadata["pins"])
        stamp = date.fromisoformat((root / "run-date.txt").read_text().strip()).isoformat()
        rows = TypeAdapter(list[Row]).validate_python(
            json.loads(scores.read_bytes(), object_pairs_hook=unique_fields)
        )
        for row in rows:
            key = (row.tool, row.family, row.metric)
            if key in seen or row.tool not in versions:
                raise ValueError("duplicate or unpinned result")
            seen.add(key)
            details.append(row.counts())
            total = totals.setdefault((row.tool, row.metric), Counts(row.tool, "", row.metric))
            total.tp += row.tp
            total.fp += row.fp
            total.fn += row.fn
        if len(seen) != len(versions) * len({row.family for row in rows}) * 2:
            raise ValueError("incomplete score matrix")
    page = Path(__file__).with_name("leaderboard.html").read_text()
    page = page.replace("@DATE@", stamp).replace("@REPO@", REPO)
    page = page.replace("@TOTAL@", table(list(totals.values()), versions, detailed=False))
    page = page.replace("@DETAIL@", table(details, versions, detailed=True))
    output.mkdir(exist_ok=True, parents=True)
    (output / "index.html").write_text(page)


if __name__ == "__main__":
    generate(Path("docs/bench/results"), Path("docs/bench/site"))
