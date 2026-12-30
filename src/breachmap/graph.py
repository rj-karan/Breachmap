"""The graph a scan produces: nodes, edges with mandatory evidence, and coverage."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from breachmap import __version__
from breachmap.coverage import CoverageEntry
from breachmap.types import EdgeType, EvidenceLevel, NodeRef, NodeType

FixTemplate = Literal[
    "restrict-workflow-trigger",
    "remove-id-token-permission",
    "restrict-role-trust",
    "restrict-role-permissions",
    "remove-cluster-access",
    "change-service-account",
    "none",
    "review-contains",
    "review-declares",
    "review-references",
    "review-uses",
    "review-binds",
    "review-annotates",
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Evidence(_Strict):
    """One fact that proves an edge."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source: str = Field(min_length=1, description="File, ARN or API object the fact came from")
    detail: str = Field(min_length=1)
    line: int | None = Field(default=None, ge=1)
    statement: dict[str, Any] | None = Field(
        default=None, description="The exact policy statement, when there is one"
    )


class Node(_Strict):
    """A node; ``id`` is the ``NodeType:identifier`` form used by answer keys."""

    id: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    crown_jewel: bool = False

    @field_validator("id")
    @classmethod
    def _parses(cls, value: str) -> str:
        NodeRef.parse(value)
        return value

    @property
    def node_type(self) -> NodeType:
        """The node's type, from its id."""
        return NodeRef.parse(self.id).node_type


class Edge(_Strict):
    """One observed relation. It cannot be built without evidence."""

    source: str
    target: str
    type: EdgeType | Literal["DECLARES", "REFERENCES", "USES", "BINDS", "ANNOTATES"]
    evidence: list[Evidence] = Field(min_length=1)
    level: EvidenceLevel
    confidence: float = Field(ge=0, le=1)
    unknowns: list[str] = Field(
        default_factory=list, description="Inputs that were missing; required for Possible"
    )
    observed_at: AwareDatetime
    collector_version: str = Field(min_length=1)
    fix_cost: int = Field(default=1, ge=0)
    fix_template: FixTemplate

    @model_validator(mode="after")
    def _possible_names_the_gap(self) -> Edge:
        if self.level is EvidenceLevel.POSSIBLE and not any(v.strip() for v in self.unknowns):
            msg = "a possible edge must name the missing input"
            raise ValueError(msg)
        return self

    @property
    def key(self) -> tuple[str, str, str]:
        """Identity of the edge inside one snapshot."""
        return (self.source, self.type, self.target)


class Snapshot(_Strict):
    """Everything one scan found, ready to persist."""

    schema_version: Literal[1] = 1
    collector_version: str = Field(default=__version__, min_length=1)
    observed_at: AwareDatetime
    nodes: list[Node]
    edges: list[Edge]
    coverage: list[CoverageEntry]

    @model_validator(mode="after")
    def _consistent(self) -> Snapshot:
        ids = {n.id for n in self.nodes}
        if len(ids) != len(self.nodes):
            msg = "duplicate node ids"
            raise ValueError(msg)
        if len({e.key for e in self.edges}) != len(self.edges):
            msg = "duplicate edges"
            raise ValueError(msg)
        for edge in self.edges:
            if not {edge.source, edge.target} <= ids:
                msg = f"edge {edge.key} references an unknown node"
                raise ValueError(msg)
        return self
