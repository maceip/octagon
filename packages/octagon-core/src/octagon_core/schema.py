"""Canonical Octagon finding, job, and workout schemas (Pydantic v2)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field
from uuid6 import uuid7


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string with ``Z`` suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def new_id() -> str:
    """Allocate a new UUIDv7 primary key as a string."""
    return str(uuid7())


class FindingSource(str, Enum):
    """Origin engine that produced a finding."""

    OCR = "ocr"
    AIG = "aig"
    GUARDRAILS = "guardrails"
    AGENT = "agent"
    MANUAL = "manual"
    SYSTEM = "system"
    FIXTURE = "fixture"


class FindingKind(str, Enum):
    """Coarse classification of a finding."""

    SAST = "sast"
    AI_INFRA = "ai_infra"
    MCP = "mcp"
    AGENT = "agent"
    JAILBREAK = "jailbreak"
    RUNTIME_BLOCK = "runtime_block"
    SKILL = "skill"
    OTHER = "other"


class Severity(str, Enum):
    """Normalized severity ladder."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Location(BaseModel):
    """Source location for a finding."""

    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    commit: str | None = None
    repo_url: str | None = None


class Evidence(BaseModel):
    """Supporting evidence for a finding (blob payloads live in ArtifactStore)."""

    snippet: str | None = None
    trace: list[dict[str, Any]] = Field(default_factory=list)
    rule_id: str | None = None
    raw_artifact_uri: str | None = None


class Finding(BaseModel):
    """Unified security finding shared across OCR, AIG, Guardrails, and gym."""

    id: str = Field(default_factory=new_id)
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
    fingerprint: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)


class JobStatus(str, Enum):
    """Lifecycle state for a control-plane job."""

    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Job(BaseModel):
    """Control-plane job metadata (artifact bytes live in ArtifactStore)."""

    id: str = Field(default_factory=new_id)
    kind: str
    status: JobStatus = JobStatus.QUEUED
    workout_id: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    artifact_uris: list[str] = Field(default_factory=list)
    error: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class Workout(BaseModel):
    """Named gym workout definition."""

    id: str = Field(default_factory=new_id)
    name: str
    description: str = ""
    detectors: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
