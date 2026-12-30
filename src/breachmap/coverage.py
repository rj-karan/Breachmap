"""What a scan could and could not read."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class CoverageEntry(BaseModel):
    """One API call (or source) and how it went."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    source: Literal["github", "aws", "kubernetes", "terraform", "local"]
    call: str = Field(min_length=1)
    target: str = Field(min_length=1)
    """What was read: a role ARN, ``owner/repo``, a region or a cluster."""
    status: Literal["ok", "denied", "error", "not_scanned"]
    detail: str = ""
