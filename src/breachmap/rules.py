"""Export self-tested Sigma rules from explicitly reviewed subject lists."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from zipfile import ZipFile

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter
from sigma.matching import Event, EventLogSource, SigmaRuleMatcher
from sigma.matching.compiler import MatchCompiler
from sigma.rule import SigmaRule

_ROLE = "requestParameters.roleArn"
_SUBJECT = "responseElements.subjectFromWebIdentityToken"
_EVENT = "AssumeRoleWithWebIdentity"
type LiteralValue = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.@=,+%:/-]+$")]


class Watch(BaseModel):
    """A role and its allowed literal subject values."""

    model_config = ConfigDict(extra="forbid")
    role: LiteralValue
    allowed: list[LiteralValue] = Field(min_length=1)

    def bundle(self) -> dict[str, str]:
        """Round-trip the exact exported YAML and exercise both outcomes."""
        rule = SigmaRule.from_dict(
            {
                "title": "Unexpected web identity subject",
                "logsource": {"product": "aws", "service": "cloudtrail"},
                "detection": {
                    "selection": {
                        "eventName": _EVENT,
                        _ROLE + "|cased": self.role,
                        _SUBJECT + "|exists": True,
                    },
                    "known": {_SUBJECT + "|cased": self.allowed},
                    "condition": "selection and not known",
                },
            }
        )
        text = yaml.safe_dump(rule.to_dict(), sort_keys=False)
        matcher = SigmaRuleMatcher(SigmaRule.from_yaml(text), MatchCompiler())
        files = {"rule.yml": text}
        unexpected = self.allowed[0].swapcase()
        while unexpected in self.allowed:
            unexpected += "-unexpected"
        for index, subject in enumerate([unexpected, *self.allowed]):
            data = {"eventName": _EVENT, _ROLE: self.role, _SUBJECT: subject}
            event = Event(
                datetime(2026, 1, 1, tzinfo=UTC),
                EventLogSource(product="aws", service="cloudtrail"),
                data,
            )
            if (matcher.matches(event) is not None) != (index == 0):
                raise ValueError("Sigma sample mismatch")
            name = "positive" if not index else f"negative-{index}"
            files[f"{name}.json"] = json.dumps(data, indent=2)
        return files


def export(source: Path, output: Path) -> int:
    """Check every rule before opening the destination."""
    watches = TypeAdapter(list[Watch]).validate_json(source.read_bytes())
    if not watches or len({watch.role for watch in watches}) != len(watches):
        raise ValueError("provide one watch per distinct role")
    bundles = [watch.bundle() for watch in watches]
    with ZipFile(output, "x") as archive:
        for index, files in enumerate(bundles, start=1):
            for name, text in files.items():
                archive.writestr(f"watch-{index}/{name}", text)
    print(f"{len(bundles)} tested rules")
    return 0
