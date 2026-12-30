"""Local declaration inventory, independent of cloud clients."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field

from breachmap.coverage import CoverageEntry
from breachmap.types import NodeRef


class Evidence(BaseModel):
    """A one-based source location for a declaration."""

    source: str = Field(min_length=1)
    line: int = Field(ge=1)
    detail: str = Field(min_length=1)


class Node(BaseModel):
    """Inventory identity and declared attributes."""

    id: str
    attributes: dict[str, Any] = Field(default_factory=dict)


class Edge(BaseModel):
    """An observed declaration, never an authorization decision."""

    source: str
    target: str
    type: Literal["CONTAINS", "DECLARES", "REFERENCES", "USES", "BINDS", "ANNOTATES"]
    evidence: list[Evidence] = Field(min_length=1)
    level: Literal["derived"] = "derived"
    observed_at: AwareDatetime
    collector_version: str = "local-0.1"
    confidence: float = 1.0
    fix_template: str = Field(min_length=1)
    fix_cost: int = 1


class Inventory(BaseModel):
    """Graph snapshot for a single local tree."""

    observed_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    nodes: dict[str, Node] = Field(default_factory=dict)
    edges: list[Edge] = Field(default_factory=list)
    coverage: list[CoverageEntry] = Field(default_factory=list)

    def node(self, identity: str, **attrs: object) -> str:
        """Merge references with their local declarations."""
        NodeRef.parse(identity)
        self.nodes.setdefault(identity, Node(id=identity)).attributes.update(attrs)
        return identity

    def link(self, source: str, target: str, kind: str, location: Evidence) -> None:
        """Attach mandatory evidence and a review template."""
        for key in (source, target):
            self.node(key)
        self.edges.append(
            Edge.model_validate(
                {
                    "source": source,
                    "target": target,
                    "type": kind,
                    "evidence": [location],
                    "observed_at": self.observed_at,
                    "fix_template": f"review-{kind.lower()}",
                }
            )
        )
