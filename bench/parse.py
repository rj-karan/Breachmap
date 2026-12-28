"""Normalize file-based SARIF diagnostics without executing a scanner."""

import argparse
import json
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from pydantic.alias_generators import to_camel

from bench.score import unique_fields
from bench.validate import Edge, Name

TOOLS = ("zizmor", "checkov", "trivy", "actionscope")


class Fields(BaseModel):
    """Read the SARIF fields used for evidence and ignore extension fields."""

    model_config = ConfigDict(strict=True, alias_generator=to_camel)


class Artifact(Fields):
    """Artifact location in the scanned tree."""

    uri: Name | None = None
    index: int | None = Field(default=None, ge=0)


class Entry(Fields):
    """Indexed artifact entry."""

    location: Artifact


class Rule(Fields):
    """Indexed driver rule."""

    id: Name


class Region(Fields):
    """One-based source range."""

    start_line: int = Field(ge=1)


class Physical(Fields):
    """File and source region."""

    artifact_location: Artifact
    region: Region


class Location(Fields):
    """Physical diagnostic location."""

    physical_location: Physical


class Result(Fields):
    """Tool rule and evidence."""

    rule_id: Name | None = None
    rule_index: int | None = Field(default=None, ge=0)
    locations: list[Location] = []
    kind: str = "fail"


class Driver(Fields):
    """SARIF tool identity."""

    name: Name
    rules: list[Rule] = []


class Tool(Fields):
    """Reporting component."""

    driver: Driver


class Invocation(Fields):
    """Explicit producer failure invalidates the run."""

    execution_successful: bool


class Run(Fields):
    """Require an explicit results array even for a clean report."""

    tool: Tool
    artifacts: list[Entry] = []
    results: list[Result]
    invocations: list[Invocation] = []


class Log(Fields):
    """SARIF log envelope."""

    version: str
    runs: list[Run] = Field(min_length=1)


def relative(uri: str) -> str:
    """Accept relative paths and the harness mount only."""
    parts = urlsplit(uri)
    path = unquote(parts.path, errors="strict").removeprefix("/input/")
    name = PurePosixPath(path)
    if (
        parts.scheme not in ("", "file")
        or parts.netloc
        or parts.query
        or parts.fragment
        or name.is_absolute()
        or not name.parts
        or ".." in name.parts
        or "\\" in path
        or ":" in path
        or "\x00" in path
    ):
        raise ValueError(f"unsafe evidence URI {uri}")
    return str(name)


def resolve(run: Run, result: Result) -> list[Edge]:
    """Resolve run-local indices without consulting external files."""
    if result.kind in {"pass", "notApplicable"}:
        return []
    rule = result.rule_id
    rules = run.tool.driver.rules
    if rule is None and result.rule_index is not None and result.rule_index < len(rules):
        rule = rules[result.rule_index].id
    if not rule or not result.locations:
        raise ValueError("missing rule or evidence")
    findings = []
    for loc in result.locations:
        physical = loc.physical_location
        artifact = physical.artifact_location
        uri = artifact.uri
        if uri is None and artifact.index is not None and artifact.index < len(run.artifacts):
            uri = run.artifacts[artifact.index].location.uri
        if not uri:
            raise ValueError("missing artifact URI")
        file = relative(uri)
        findings.append(
            Edge(
                source=file,
                target=rule,
                kind="diagnostic",
                file=file,
                line=physical.region.start_line,
            )
        )
    return findings


def parse(path: Path, tool: str) -> list[Edge]:
    """Load one producer's report, preserving each diagnostic location."""
    log = Log.model_validate(json.loads(path.read_bytes(), object_pairs_hook=unique_fields))
    if log.version != "2.1.0" or tool not in (*TOOLS, "sarif"):
        raise ValueError("unsupported format or tool")
    findings = []
    for run in log.runs:
        if tool != "sarif" and run.tool.driver.name.casefold() != tool:
            raise ValueError("unexpected SARIF driver")
        if any(not item.execution_successful for item in run.invocations):
            raise ValueError("producer failed")
        for result in run.results:
            findings.extend(resolve(run, result))
    return findings


def main() -> None:
    """Print a normalized findings array for a saved report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=(*TOOLS, "sarif"))
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        findings = parse(args.file, args.tool)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(TypeAdapter(list[Edge]).dump_json(findings, indent=2).decode())


if __name__ == "__main__":
    main()
