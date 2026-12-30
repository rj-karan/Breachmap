"""Validate offline Bench inputs before scoring."""

import argparse
import itertools
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]*$")]


class Record(BaseModel):
    """Reject misspelled fields and implicit conversions."""

    model_config = ConfigDict(extra="forbid", strict=True)


class Edge(Record):
    """One directed step with a source location."""

    source: Name
    target: Name
    kind: Name
    file: Name
    line: int = Field(ge=1)


Steps = Annotated[list[Edge], Field(min_length=1)]


class Manifest(Record):
    """Maintainer manifest, never passed to a tool."""

    id: Identifier
    twin: Identifier
    family: Identifier
    artifacts: list[Name] = Field(min_length=1)
    layers: list[Identifier] = []
    owasp_risks: list[Annotated[str, StringConstraints(pattern=r"^CICD-SEC-([1-9]|10)$")]] = []


class Review(Record):
    """Separate label document, outside the tool input tree."""

    status: Literal["reviewed", "unreviewed"]
    answer_key: list[Steps] | None
    expected_fix: list[Name] | None


class Scenario(Manifest):
    """Join metadata with only explicitly approved labels."""

    answer_key: list[Steps] | None
    expected_fix: list[Name] | None

    @model_validator(mode="after")
    def check_paths(self) -> Self:
        """Require connected steps and distinct inputs."""
        if len(set(self.artifacts)) != len(self.artifacts):
            raise ValueError("duplicate artifact")
        for steps in self.answer_key or []:
            for previous, current in itertools.pairwise(steps):
                if previous.target != current.source:
                    raise ValueError("disconnected path")
        return self


def read_artifact(root: Path, name: str) -> bytes:
    """Read a regular file without following links."""
    relative = Path(name)
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or "\\" in name
        or ":" in name
        or relative.as_posix() != name
    ):
        raise ValueError(f"invalid artifact path {name}")
    current = root
    for part in (".", *relative.parts):
        current /= part
        if current.is_symlink():
            raise ValueError(f"symlink in {name}")
    if not current.is_file() or current.stat().st_nlink != 1:
        raise ValueError(f"expected unlinked regular file {name}")
    return current.read_bytes()


def inputs(case: Scenario, root: Path) -> dict[str, bytes]:
    """Verify evidence against the declared artifact snapshot."""
    files = {name: read_artifact(root, name) for name in case.artifacts}
    for steps in case.answer_key or []:
        for edge in steps:
            if edge.file not in files or edge.line > len(files[edge.file].splitlines()):
                raise ValueError(f"{case.id}: invalid location {edge.file}:{edge.line}")
    return files


def digest(files: dict[str, bytes]) -> str:
    """Hash names and exact contents independently of declaration order."""
    entries = [(name, sha256(data).hexdigest()) for name, data in sorted(files.items())]
    return sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


class ManifestLoader(yaml.SafeLoader):
    """Reject duplicate keys, including nested edge fields."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        """Prevent silent overwrites while loading YAML."""
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError("duplicate manifest key")
        return result


def load_case(folder: Path) -> Scenario:
    """Read one manifest without following links."""
    manifest = folder / "scenario.yaml"
    if folder.is_symlink() or manifest.is_symlink() or not manifest.is_file():
        raise ValueError(f"expected scenario directory {folder}")
    metadata = Manifest.model_validate(load_yaml(folder, "scenario.yaml"))
    final = folder / "answer_key.yaml"
    if final.is_symlink():
        raise ValueError("linked review")
    if final.exists():
        review = Review.model_validate(load_yaml(folder, final.name))
        if review.status == "reviewed":
            return Scenario(
                **metadata.model_dump(),
                answer_key=review.answer_key,
                expected_fix=review.expected_fix,
            )
    return Scenario(**metadata.model_dump(), answer_key=None, expected_fix=None)


def load_yaml(folder: Path, name: str) -> object:
    """Read one regular YAML file and reject duplicate fields."""
    loader = ManifestLoader(read_artifact(folder, name))
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def corpus(
    root: Path, *, complete: bool = False
) -> tuple[dict[str, Scenario], dict[str, str], dict[str, dict[str, int]]]:
    """Check the corpus and optionally enforce label and size requirements."""
    cases: dict[str, Scenario] = {}
    hashes = {}
    lines = {}
    if root.is_symlink():
        raise ValueError("linked corpus")
    for folder in sorted(root.iterdir()):
        case = load_case(folder)
        if case.id in cases:
            raise ValueError(f"duplicate id {case.id}")
        if complete and (case.answer_key is None or case.expected_fix is None):
            raise ValueError(f"incomplete labels for {case.id}")
        cases[case.id] = case
        files = inputs(case, folder / "artifacts")
        hashes[case.id] = digest(files)
        lines[case.id] = {name: len(data.splitlines()) for name, data in files.items()}
    if not cases:
        raise ValueError("empty corpus")
    for case in cases.values():
        twin = cases.get(case.twin)
        if twin is None or twin is case or twin.twin != case.id or twin.family != case.family:
            raise ValueError(f"invalid twin for {case.id}")
        if hashes[case.id] == hashes[twin.id]:
            raise ValueError(f"identical inputs for {case.id} and {twin.id}")
    families = Counter(case.family for case in cases.values())
    if complete and (len(cases) != 24 or len(families) != 4):
        raise ValueError("expected 12 pairs across four families")
    return cases, hashes, lines


def validate(root: Path, *, complete: bool = False) -> dict[str, str]:
    """Return input digests for validated cases."""
    return corpus(root, complete=complete)[1]


def main() -> None:
    """Print a schema or validate a corpus."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, nargs="?")
    parser.add_argument("--complete", action="store_true")
    args = parser.parse_args()
    if args.root is None and args.complete:
        parser.error("--complete requires a corpus directory")
    try:
        result = (
            Manifest.model_json_schema()
            if args.root is None
            else validate(args.root, complete=args.complete)
        )
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
