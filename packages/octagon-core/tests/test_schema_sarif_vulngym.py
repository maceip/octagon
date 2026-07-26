"""Tests for schema models and SARIF / VulnGym mappers."""

from __future__ import annotations

import json
from datetime import datetime

from octagon_core.sarif import to_sarif_2_1_0
from octagon_core.schema import (
    Evidence,
    Finding,
    FindingKind,
    FindingSource,
    Job,
    Location,
    Severity,
    Workout,
)
from octagon_core.vulngym import to_vulngym_jsonl


def test_finding_uuidv7_and_iso_timestamp() -> None:
    finding = Finding(
        source=FindingSource.OCR,
        kind=FindingKind.SAST,
        severity=Severity.HIGH,
        title="SQLi",
        description="unsanitized query",
        location=Location(path="app.py", start_line=10, end_line=12, commit="abc", repo_url="https://example.com/r.git"),
        evidence=Evidence(snippet="cur.execute(q)", rule_id="sql-injection"),
        fingerprint="deadbeef",
    )
    assert len(finding.id) == 36
    # UUIDv7 version nibble is '7'
    assert finding.id[14] == "7"
    # ISO-8601 UTC
    assert finding.created_at.endswith("Z")
    datetime.fromisoformat(finding.created_at.replace("Z", "+00:00"))


def test_job_and_workout_models() -> None:
    job = Job(kind="detect.code")
    workout = Workout(name="code-review-gate", detectors=["ocr"])
    assert job.id[14] == "7"
    assert workout.created_at.endswith("Z")


def test_to_sarif_2_1_0() -> None:
    findings = [
        Finding(
            source=FindingSource.OCR,
            kind=FindingKind.SAST,
            severity=Severity.MEDIUM,
            title="XSS",
            description="reflected xss",
            location=Location(path="web.py", start_line=3, end_line=3),
            evidence=Evidence(snippet="print(req)", rule_id="xss"),
            remediation="escape output",
            confidence=0.9,
            tags=["web"],
            fingerprint="fp1",
        )
    ]
    doc = to_sarif_2_1_0(findings)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"][0]["ruleId"] == "xss"
    assert doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 3


def test_to_vulngym_jsonl() -> None:
    findings = [
        Finding(
            source=FindingSource.OCR,
            kind=FindingKind.SAST,
            severity=Severity.HIGH,
            title="RCE",
            location=Location(
                path="main.py",
                start_line=7,
                commit="cafebabe",
                repo_url="https://github.com/example/demo",
            ),
            evidence=Evidence(snippet="os.system(x)"),
            fingerprint="fp2",
        )
    ]
    text = to_vulngym_jsonl(findings)
    row = json.loads(text.strip())
    assert row["repo_url"].endswith("/demo")
    assert row["commit"] == "cafebabe"
    assert row["entry_point"]["line"] == 7
    assert "CC-BY-4.0" in row["meta"]["attribution"]
