"""Offline change and event reports over reviewed case identifiers."""

import csv
from pathlib import Path
from typing import Annotated, Literal, NamedTuple

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

type Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.:/-]*$")]
type State = Literal["open", "closed", "unknown"]


class Event(BaseModel):
    """One normalized audit record from a known case."""

    model_config = ConfigDict(extra="forbid")
    case: Identifier
    step: Identifier
    session: Identifier
    evidence: Identifier
    at: AwareDatetime


class Alert(NamedTuple):
    """A change or correlation with both sides of its evidence."""

    case: str
    kind: str
    before: str
    after: str


class History(BaseModel):
    """Two state observations and an event window."""

    model_config = ConfigDict(extra="forbid")
    previous: dict[Identifier, State]
    current: dict[Identifier, State]
    events: list[Event]
    window_seconds: int = Field(ge=1, strict=True)

    def alerts(self) -> list[Alert]:
        """Report explicit reopenings and adjacent distinct steps per session."""
        results = [
            Alert(key, "reopened", "closed", "open")
            for key, value in sorted(self.current.items())
            if value == "open" and self.previous.get(key) == "closed"
        ]
        last: dict[tuple[str, str], Event] = {}
        seen: set[str] = set()
        for item in sorted(self.events, key=lambda e: (e.at, e.evidence)):
            if item.evidence in seen:
                raise ValueError("duplicate event evidence")
            seen.add(item.evidence)
            key_pair = item.case, item.session
            prior = last.get(key_pair)
            if (
                prior
                and prior.step != item.step
                and (item.at - prior.at).total_seconds() <= self.window_seconds
            ):
                results.append(Alert(item.case, "correlated", prior.evidence, item.evidence))
            last[key_pair] = item
        return results


def run(history: Path, output: Path | None) -> int:
    """Print alerts and optionally create a new evidence CSV."""
    alerts = History.model_validate_json(history.read_bytes()).alerts()
    if output:
        with output.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(Alert._fields)
            writer.writerows(alerts)
    for alert in alerts:
        print(*alert)
    print(f"{len(alerts)} alerts")
    return 0
