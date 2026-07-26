"""Normalize OCR JSON into Octagon findings with deterministic de-duplication."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import PurePosixPath
from typing import Any

from octagon_core.schema import (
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

_CWE_RE = re.compile(r"cwe[-_]?(\d+)", re.IGNORECASE)


def _severity(value: Any) -> Severity:
    """Map an OCR severity string to the Octagon severity enum."""
    if not value:
        return Severity.UNKNOWN
    return _SEVERITY_MAP.get(str(value).strip().lower(), Severity.UNKNOWN)


def normalize_file_path(path: str | None) -> str:
    """Normalize a repository-relative path for fingerprint stability."""
    if not path:
        return ""
    cleaned = path.replace("\\", "/").lstrip("./")
    return str(PurePosixPath(cleaned))


def line_range_cluster(start_line: int | None, end_line: int | None, *, bucket: int = 10) -> str:
    """Cluster line ranges into coarse buckets for fingerprint stability."""
    if start_line is None:
        return "0-0"
    start = max(0, (int(start_line) // bucket) * bucket)
    end_src = int(end_line) if end_line is not None else int(start_line)
    end = max(0, (end_src // bucket) * bucket)
    return f"{start}-{end}"


def vulnerability_class(comment: dict[str, Any]) -> str:
    """Extract a stable vulnerability class / CWE identifier from OCR output."""
    for key in ("cwe", "cwe_id", "vulnerability_class", "category", "rule_id", "rule"):
        raw = comment.get(key)
        if not raw:
            continue
        text = str(raw)
        match = _CWE_RE.search(text)
        if match:
            return f"CWE-{match.group(1)}"
        return text.strip().lower()
    return "unknown"


def compute_fingerprint(
    *,
    repo_url: str,
    commit: str,
    file_path: str | None,
    vuln_class: str,
    start_line: int | None,
    end_line: int | None,
) -> str:
    """Compute a SHA-256 fingerprint over the canonical collision key."""
    repo = repo_url.strip().rstrip("/").lower()
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    material = "|".join(
        [
            repo,
            commit.strip().lower(),
            normalize_file_path(file_path),
            vuln_class.strip().lower(),
            line_range_cluster(start_line, end_line),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _extract_comments(raw_json: dict[str, Any] | list[Any]) -> list[dict[str, Any]]:
    """Pull comment objects from common OCR JSON envelopes."""
    if isinstance(raw_json, list):
        return [c for c in raw_json if isinstance(c, dict)]
    for key in ("comments", "findings", "results", "items"):
        value = raw_json.get(key)
        if isinstance(value, list):
            return [c for c in value if isinstance(c, dict)]
    if "path" in raw_json or "file" in raw_json:
        return [raw_json]
    return []


def normalize_ocr_output(
    raw_json: dict[str, Any] | list[Any],
    repo_url: str,
    commit: str,
    *,
    raw_artifact_uri: str | None = None,
) -> list[Finding]:
    """Map raw OCR JSON into canonical ``Finding`` objects with fingerprints.

    Args:
        raw_json: Parsed OCR JSON document or comment list.
        repo_url: Repository URL associated with the scan.
        commit: Commit SHA that was scanned.
        raw_artifact_uri: ArtifactStore URI for the streamed raw OCR output.

    Returns:
        Deduplicated list of ``Finding`` instances.
    """
    findings: list[Finding] = []
    for comment in _extract_comments(raw_json):
        path = comment.get("path") or comment.get("file") or comment.get("relevant_file")
        start = comment.get("start_line") or comment.get("line") or comment.get("startLine")
        end = comment.get("end_line") or comment.get("endLine") or start
        start_i = int(start) if start is not None else None
        end_i = int(end) if end is not None else None
        title_src = (comment.get("content") or comment.get("message") or "OCR finding").strip()
        title = title_src.splitlines()[0][:120] if title_src else "OCR finding"
        description = str(comment.get("content") or comment.get("message") or "")
        snippet = comment.get("existing_code") or comment.get("suggestion_code") or comment.get("code")
        remediation = comment.get("suggestion_content") or comment.get("suggestion_code")
        vuln = vulnerability_class(comment)
        fingerprint = compute_fingerprint(
            repo_url=repo_url,
            commit=commit,
            file_path=str(path) if path else None,
            vuln_class=vuln,
            start_line=start_i,
            end_line=end_i,
        )
        findings.append(
            Finding(
                source=FindingSource.OCR,
                kind=FindingKind.SAST,
                severity=_severity(comment.get("severity")),
                title=title,
                description=description,
                location=Location(
                    path=normalize_file_path(str(path)) if path else None,
                    start_line=start_i,
                    end_line=end_i,
                    repo_url=repo_url,
                    commit=commit,
                ),
                evidence=Evidence(
                    snippet=str(snippet) if snippet else None,
                    rule_id=vuln,
                    raw_artifact_uri=raw_artifact_uri,
                    trace=[{"type": "ocr_comment_keys", "keys": sorted(comment.keys())}],
                ),
                remediation=str(remediation) if remediation else None,
                confidence=0.7,
                tags=["ocr", vuln],
                fingerprint=fingerprint,
            )
        )
    return deduplicate_findings(findings)


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge findings that share a fingerprint; elevate confidence on collision.

    When fingerprints collide, artifact URI references are merged into
    ``evidence.trace`` and ``evidence.raw_artifact_uri`` keeps the primary URI.
    """
    merged: dict[str, Finding] = {}
    for finding in findings:
        key = finding.fingerprint or finding.id
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding.model_copy(deep=True)
            continue
        uris: list[str] = []
        for item in (existing, finding):
            uri = item.evidence.raw_artifact_uri if item.evidence else None
            if uri and uri not in uris:
                uris.append(uri)
        primary = uris[0] if uris else None
        trace = list(existing.evidence.trace if existing.evidence else [])
        for uri in uris[1:]:
            trace.append({"type": "merged_artifact_uri", "uri": uri})
        # Preserve richer description / remediation when present.
        description = existing.description if len(existing.description) >= len(finding.description) else finding.description
        remediation = existing.remediation or finding.remediation
        confidences = [c for c in (existing.confidence, finding.confidence) if c is not None]
        elevated = min(1.0, (max(confidences) if confidences else 0.7) + 0.1)
        tags = sorted(set(existing.tags) | set(finding.tags) | {"deduplicated"})
        merged[key] = existing.model_copy(
            update={
                "description": description,
                "remediation": remediation,
                "confidence": elevated,
                "tags": tags,
                "evidence": Evidence(
                    snippet=existing.evidence.snippet or (finding.evidence.snippet if finding.evidence else None),
                    rule_id=existing.evidence.rule_id or (finding.evidence.rule_id if finding.evidence else None),
                    raw_artifact_uri=primary,
                    trace=trace,
                ),
            }
        )
    return list(merged.values())


def parse_ocr_json_bytes(payload: bytes) -> dict[str, Any] | list[Any]:
    """Parse OCR JSON bytes into a dict or list."""
    data: Any = json.loads(payload.decode("utf-8"))
    if isinstance(data, (dict, list)):
        return data
    raise ValueError("OCR output must be a JSON object or array")


def iter_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Materialize an iterable of findings (helper for callers/tests)."""
    return list(findings)
