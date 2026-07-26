"""Unified Octagon finding / job schema."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return str(uuid4())


class FindingSource(str, Enum):
    OCR = "ocr"
    AIG = "aig"
    GUARDRAILS = "guardrails"
    AGENT = "agent"
    MANUAL = "manual"
    SYSTEM = "system"


class FindingKind(str, Enum):
    SAST = "sast"
    AI_INFRA = "ai_infra"
    MCP = "mcp"
    AGENT = "agent"
    JAILBREAK = "jailbreak"
    RUNTIME_BLOCK = "runtime_block"
    SKILL = "skill"
    OTHER = "other"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Location(BaseModel):
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    commit: str | None = None
    repo_url: str | None = None


class Evidence(BaseModel):
    snippet: str | None = None
    trace: list[dict[str, Any]] = Field(default_factory=list)
    rule_id: str | None = None
    raw: dict[str, Any] | None = None


class Finding(BaseModel):
    id: str = Field(default_factory=_new_id)
    source: FindingSource
    kind: FindingKind = FindingKind.OTHER
    severity: Severity = Severity.UNKNOWN
    title: str
    description: str = ""
    location: Location | None = None
    evidence: Evidence = Field(default_factory=Evidence)
    remediation: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    tags: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_utcnow)

    def to_vulngym_submission(
        self,
        *,
        repo_url: str,
        commit: str,
        entry_point: dict[str, Any] | None = None,
        critical_operation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Map a finding into a VulnGym-compatible submission object."""
        loc = self.location
        ep = entry_point or {
            "file": (loc.path if loc and loc.path else ""),
            "line": (loc.start_line if loc and loc.start_line else 0),
        }
        crit = critical_operation or {
            "file": (loc.path if loc and loc.path else ""),
            "line": (loc.start_line if loc and loc.start_line else 0),
            "code": (self.evidence.snippet or ""),
            "desc": self.title,
        }
        return {
            "repo_url": repo_url,
            "commit": commit,
            "entry_point": ep,
            "critical_operation": crit,
            "finding_id": self.id,
            "note": self.description,
            "confidence": self.confidence,
        }


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Job(BaseModel):
    id: str = Field(default_factory=_new_id)
    kind: str
    status: JobStatus = JobStatus.PENDING
    params: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def touch(self, status: JobStatus | None = None) -> None:
        if status is not None:
            self.status = status
        self.updated_at = _utcnow()


class Workout(BaseModel):
    id: str
    name: str
    description: str
    layer: str
    requires: list[str] = Field(default_factory=list)
    enabled: bool = True
