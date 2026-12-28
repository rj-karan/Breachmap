"""Render published score JSON without scripts or external resources."""

import argparse
import json
from html import escape
from pathlib import Path
from typing import Literal

from pydantic import Field, TypeAdapter

from bench.score import Counts, render, unique_fields
from bench.validate import Identifier, Record


class Row(Record):
    """Validate externally supplied score rows before rendering."""

    tool: Identifier
    family: Identifier
    metric: Literal["findings", "paths"]
    tp: int = Field(ge=0)
    fp: int = Field(ge=0)
    fn: int = Field(ge=0)
    precision: float | None
    recall: float | None
    f1: float | None

    def counts(self) -> Counts:
        """Reject inconsistent totals and ratios."""
        counts = Counts(self.tool, self.family, self.metric, self.tp, self.fp, self.fn)
        if counts.metrics() != self.model_dump(include={"precision", "recall", "f1"}):
            raise ValueError("ratios disagree with counts")
        return counts


def build(source: Path, output: Path) -> None:
    """Generate matching Markdown and HTML tables from validated rows."""
    rows = TypeAdapter(list[Row]).validate_python(
        json.loads(source.read_bytes(), object_pairs_hook=unique_fields)
    )
    if not rows or len({(r.tool, r.family, r.metric) for r in rows}) != len(rows):
        raise ValueError("expected unique nonempty score rows")
    counts = [row.counts() for row in rows]
    markdown = render(counts)["counts.md"]
    lines = markdown.decode().splitlines()
    header = lines[0].strip("|").split("|")
    title = "Breachmap Bench results"
    if any(row.tool.startswith("demo-") for row in rows):
        title = "Synthetic transit demo · No benchmark measurements"
        markdown = ("# " + title + "\n\n").encode() + markdown
    html = [
        """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Breachmap Bench results</title>
<style>
body{font:1rem system-ui;color:#132e40;margin:4vw;background:#f4f8fa}
main{max-width:74rem;margin:auto;overflow:auto}
table{width:100%;border-collapse:collapse;background:white;font-variant-numeric:tabular-nums}
th,td{padding:.8rem;text-align:right;border-bottom:1px solid #cedee4}
th{background:#12405a;color:white}td:nth-child(-n+3),th:nth-child(-n+3){text-align:left}
tr:nth-child(even){background:#ebf3f5}tbody tr:hover{background:#d3f2ed}
</style><main><h1>Breachmap Bench results</h1>
<table aria-label="Scores by tool and family"><thead><tr>"""
    ]
    html[0] = html[0].replace("Breachmap Bench results", title)
    html.extend(f'<th scope="col">{escape(cell.strip())}</th>' for cell in header)
    html.append("</tr></thead><tbody>")
    for line in lines[2:]:
        html.append("<tr>")
        html.extend(f"<td>{escape(cell.strip())}</td>" for cell in line.strip("|").split("|"))
        html.append("</tr>")
    html.append("</tbody></table></main></html>")
    output.mkdir(parents=True, exist_ok=True)
    (output / "index.html").write_text("\n".join(html) + "\n")
    (output / "results.md").write_bytes(markdown)


def main() -> None:
    """Write to the documentation tree unless an output directory is given."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, default=Path("docs/bench/results"))
    args = parser.parse_args()
    build(args.source, args.output)


if __name__ == "__main__":
    main()
