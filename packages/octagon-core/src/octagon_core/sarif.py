"""SARIF 2.1.0 serialization for Octagon findings."""

from __future__ import annotations

from typing import Any

from octagon_core.schema import Finding, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
    Severity.UNKNOWN: "none",
}


def to_sarif_2_1_0(findings: list[Finding]) -> dict[str, Any]:
    """Convert findings into a SARIF v2.1.0 log document.

    Args:
        findings: Canonical Octagon findings.

    Returns:
        A dict conforming to the SARIF 2.1.0 schema shape.
    """
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        rule_id = (
            finding.evidence.rule_id
            if finding.evidence and finding.evidence.rule_id
            else f"{finding.source.value}/{finding.kind.value}"
        )
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description or finding.title},
                "defaultConfiguration": {"level": _LEVEL.get(finding.severity, "none")},
                "properties": {
                    "tags": list(finding.tags),
                    "precision": "high" if (finding.confidence or 0) >= 0.8 else "medium",
                },
            }

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _LEVEL.get(finding.severity, "none"),
            "message": {"text": finding.description or finding.title},
            "properties": {
                "octagonFindingId": finding.id,
                "source": finding.source.value,
                "kind": finding.kind.value,
                "fingerprint": finding.fingerprint,
                "confidence": finding.confidence,
                "createdAt": finding.created_at,
            },
        }
        if finding.location and finding.location.path:
            loc: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.location.path},
                }
            }
            region: dict[str, Any] = {}
            if finding.location.start_line is not None:
                region["startLine"] = finding.location.start_line
            if finding.location.end_line is not None:
                region["endLine"] = finding.location.end_line
            if finding.evidence and finding.evidence.snippet:
                region["snippet"] = {"text": finding.evidence.snippet}
            if region:
                loc["physicalLocation"]["region"] = region
            result["locations"] = [loc]
        if finding.remediation:
            result["fixes"] = [
                {
                    "description": {"text": finding.remediation},
                }
            ]
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "octagon",
                        "informationUri": "https://github.com/maceip/octagon",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


# Back-compat alias used by some call sites / tests.
findings_to_sarif = to_sarif_2_1_0
