"""VulnGym submission serialization for Octagon findings."""

from __future__ import annotations

import json
from typing import Any

from octagon_core.schema import Finding


def finding_to_vulngym_submission(finding: Finding) -> dict[str, Any]:
    """Map one finding into a VulnGym-compatible submission object.

    Args:
        finding: Canonical Octagon finding.

    Returns:
        A dict matching the VulnGym submission shape (repo_url, commit,
        entry_point, critical_operation).

    Note:
        VulnGym data is CC-BY-4.0 — attribute Tencent when reporting scores.
    """
    loc = finding.location
    repo_url = (loc.repo_url if loc and loc.repo_url else "") or ""
    commit = (loc.commit if loc and loc.commit else "") or ""
    path = (loc.path if loc and loc.path else "") or ""
    line = loc.start_line if loc and loc.start_line is not None else 0
    snippet = finding.evidence.snippet if finding.evidence else None
    return {
        "repo_url": repo_url,
        "commit": commit,
        "entry_point": {"file": path, "line": line},
        "critical_operation": {
            "file": path,
            "line": line,
            "code": snippet or "",
            "desc": finding.title,
        },
        "meta": {
            "octagon_finding_id": finding.id,
            "fingerprint": finding.fingerprint,
            "source": finding.source.value,
            "attribution": "VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym",
        },
    }


def to_vulngym_jsonl(findings: list[Finding]) -> str:
    """Serialize findings as VulnGym submission JSONL.

    Args:
        findings: Canonical Octagon findings.

    Returns:
        Newline-delimited JSON string (trailing newline when non-empty).
    """
    if not findings:
        return ""
    lines = [json.dumps(finding_to_vulngym_submission(f), separators=(",", ":")) for f in findings]
    return "\n".join(lines) + "\n"
