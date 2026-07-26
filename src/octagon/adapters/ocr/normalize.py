"""Normalize Open Code Review comment JSON into Octagon findings."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from octagon.core.schema import (
    Evidence,
    Finding,
    FindingKind,
    FindingSource,
    Location,
    Severity,
)

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "blocker": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "note": Severity.INFO,
}


def _severity(value: Any) -> Severity:
    if not value:
        return Severity.UNKNOWN
    return _SEVERITY_MAP.get(str(value).strip().lower(), Severity.UNKNOWN)


def normalize_ocr_comment(comment: dict[str, Any], *, repo_url: str | None = None, commit: str | None = None) -> Finding:
    path = comment.get("path") or comment.get("file") or comment.get("relevant_file")
    start = comment.get("start_line") or comment.get("line") or comment.get("startLine")
    end = comment.get("end_line") or comment.get("endLine") or start
    title = (comment.get("content") or comment.get("message") or "OCR finding").strip().splitlines()[0][:120]
    description = str(comment.get("content") or comment.get("message") or "")
    snippet = comment.get("existing_code") or comment.get("suggestion_code") or comment.get("code")
    remediation = comment.get("suggestion_content") or comment.get("suggestion_code")
    category = comment.get("category")
    tags = ["ocr"]
    if category:
        tags.append(str(category))

    return Finding(
        source=FindingSource.OCR,
        kind=FindingKind.SAST,
        severity=_severity(comment.get("severity")),
        title=title or "OCR finding",
        description=description,
        location=Location(
            path=str(path) if path else None,
            start_line=int(start) if start else None,
            end_line=int(end) if end else None,
            repo_url=repo_url,
            commit=commit,
        ),
        evidence=Evidence(
            snippet=str(snippet) if snippet else None,
            rule_id=str(category) if category else "ocr/comment",
            raw=comment,
        ),
        remediation=str(remediation) if remediation else None,
        tags=tags,
    )


def normalize_ocr_comments(
    comments: Iterable[dict[str, Any]],
    *,
    repo_url: str | None = None,
    commit: str | None = None,
) -> list[Finding]:
    return [normalize_ocr_comment(c, repo_url=repo_url, commit=commit) for c in comments]


def extract_comments_payload(payload: Any) -> list[dict[str, Any]]:
    """Best-effort extraction of comment objects from OCR JSON output shapes."""
    if payload is None:
        return []
    if isinstance(payload, list):
        if all(isinstance(x, dict) for x in payload):
            # list of comments or list of session events
            if payload and ("path" in payload[0] or "content" in payload[0] or "start_line" in payload[0]):
                return payload  # type: ignore[return-value]
            comments: list[dict[str, Any]] = []
            for item in payload:
                comments.extend(extract_comments_payload(item))
            return comments
        return []
    if isinstance(payload, dict):
        for key in ("comments", "results", "findings", "items"):
            if key in payload:
                return extract_comments_payload(payload[key])
        if "path" in payload or "content" in payload:
            return [payload]
    return []
