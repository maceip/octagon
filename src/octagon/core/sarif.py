"""SARIF 2.1.0 export for Octagon findings."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from octagon.core.schema import Finding, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
    Severity.UNKNOWN: "warning",
}


def findings_to_sarif(findings: Iterable[Finding], *, tool_name: str = "octagon") -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}

    for finding in findings:
        rule_id = finding.evidence.rule_id or f"{finding.source.value}/{finding.kind.value}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description or finding.title},
                "properties": {
                    "tags": finding.tags,
                    "security-severity": finding.severity.value,
                },
            }

        loc_phys: dict[str, Any] = {}
        if finding.location and finding.location.path:
            region: dict[str, Any] = {}
            if finding.location.start_line:
                region["startLine"] = finding.location.start_line
            if finding.location.end_line:
                region["endLine"] = finding.location.end_line
            loc_phys = {
                "artifactLocation": {"uri": finding.location.path},
            }
            if region:
                loc_phys["region"] = region

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _LEVEL.get(finding.severity, "warning"),
            "message": {"text": finding.description or finding.title},
            "properties": {
                "octagonFindingId": finding.id,
                "source": finding.source.value,
                "kind": finding.kind.value,
            },
        }
        if loc_phys:
            result["locations"] = [{"physicalLocation": loc_phys}]
        results.append(result)

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": "https://github.com/maceip/octagon",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
