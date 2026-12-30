"""Conservative offline review of one proposed file replacement."""

import json
import re
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from breachmap.inventory.manifests import Loader

type Text = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, pattern=r"^[^\r\n]+$")
]
type Check = Literal["rebuilt", "ci", "required-access", "lab-denied"]


class Record(BaseModel):
    """An externally supplied result with a reference to its evidence."""

    model_config = ConfigDict(extra="forbid")
    status: Literal["pass", "fail"]
    evidence: Text


class Proposal(BaseModel):
    """Only one approved file can be replaced in this dry run."""

    model_config = ConfigDict(extra="forbid")
    template: Literal["workflow", "trust"]
    approved_file: Text
    changes: dict[str, str]
    original: str
    cost: int = Field(strict=True, ge=0)
    before: Text
    after: Text
    rollback: Text
    records: dict[Check, Record]

    def inspect(self) -> bool:
        """Allow only narrow, recognized changes."""
        if set(self.changes) != {self.approved_file}:
            return False
        replacement = self.changes[self.approved_file]
        if self.template == "workflow":
            return _workflow(self.original, replacement)
        return _trust(self.original, replacement)

    def render(self) -> tuple[str, bool]:
        """Summarize checks and flag missing evidence."""
        safe = self.inspect()
        rows = [
            "## Local patch review",
            "",
            f"File {self.approved_file}",
            f"Cost {self.cost}",
            f"Before — {self.before}",
            f"After — {self.after}",
            "",
            f"- Local scope check — {'pass' if safe else 'fail'}",
        ]
        passed = safe
        for key in ("rebuilt", "ci", "required-access", "lab-denied"):
            result = self.records.get(key)
            passed = passed and result is not None and result.status == "pass"
            status = f"{result.status} ({result.evidence})" if result else "missing"
            rows.append(f"- Recorded {key} — {status}")
        rows.extend(
            ["", f"Rollback — {self.rollback}", "", "External results supplied by reviewer."]
        )
        return "\n".join(rows), passed


def _document(text: str) -> object:
    if any(
        isinstance(token, (yaml.AnchorToken, yaml.AliasToken, yaml.TagToken))
        for token in yaml.scan(text, Loader=yaml.BaseLoader)
    ):
        raise ValueError("anchors, aliases and tags require manual review")
    (document,) = yaml.load_all(text, Loader=Loader)
    return document


def _outside_permissions(text: str) -> str:
    document = yaml.compose(text, Loader=yaml.BaseLoader)
    if isinstance(document, yaml.MappingNode):
        for key, value in document.value:
            if key.value == "permissions":
                return text[: value.start_mark.index] + text[value.end_mark.index :]
    return text


def _workflow(original: str, replacement: str) -> bool:
    try:
        old, new = [_document(text) for text in (original, replacement)]
    except yaml.YAMLError as exc:
        raise ValueError("invalid workflow") from exc
    if not all(
        isinstance(item, dict) and item.get("jobs") and item.get("on") for item in (old, new)
    ):
        return False
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False
    left = old.pop("permissions", None)
    right = new.pop("permissions", None)
    if old != new or not isinstance(left, dict) or not isinstance(right, dict) or left == right:
        return False
    if _outside_permissions(original) != _outside_permissions(replacement):
        return False
    ranks = {"none": 0, "read": 1, "write": 2}
    return all(
        isinstance(key, str)
        and re.fullmatch("[a-z-]+", key) is not None
        and isinstance(value, str)
        and value in ranks
        and key in left
        and isinstance(left[key], str)
        and ranks[value] <= ranks.get(left[key], -1)
        for key, value in right.items()
    )


def _trust(original: str, replacement: str) -> bool:
    # Only tighten literal GitHub claims on one Allow statement.
    for text in (original, replacement):
        try:
            _document(text)
        except yaml.YAMLError as exc:
            raise ValueError("invalid trust document") from exc
    old, new = map(json.loads, (original, replacement))
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False
    statements = old.get("Statement")
    updated = new.get("Statement")
    if (
        not isinstance(statements, list)
        or not isinstance(updated, list)
        or len(statements) != 1
        or len(updated) != 1
    ):
        return False
    left, right = statements[0], updated[0]
    if not isinstance(left, dict) or not isinstance(right, dict) or left.get("Effect") != "Allow":
        return False
    before = left.pop("Condition", {})
    after = right.pop("Condition", {})
    if (
        json.dumps(old, sort_keys=True) != json.dumps(new, sort_keys=True)
        or not isinstance(before, dict)
        or not isinstance(after, dict)
    ):
        return False
    previous = before.pop("StringEquals", {})
    current = after.pop("StringEquals", {})
    if before != after or not isinstance(previous, dict) or not isinstance(current, dict):
        return False
    prefix = "token.actions.githubusercontent.com:"
    added = current.keys() - previous.keys()
    return (
        bool(added)
        and added <= {prefix + "sub", prefix + "aud"}
        and all(k in current and current[k] == v for k, v in previous.items())
        and current.get(prefix + "aud") == "sts.amazonaws.com"
        and isinstance(current.get(prefix + "sub"), str)
        and re.fullmatch(r"repo:[\w.-]+/[\w.-]+:[\w./:-]+", current[prefix + "sub"]) is not None
    )


def run(source: Path) -> int:
    """Render a review locally without applying or publishing the proposal."""
    report, passed = Proposal.model_validate_json(source.read_bytes()).render()
    print(report)
    return int(not passed)
