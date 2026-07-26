"""Tests for OCR normalize + deduplication."""

from __future__ import annotations

from octagon_core.schema import Evidence, FindingSource

from octagon_adapters.ocr.normalize import (
    compute_fingerprint,
    deduplicate_findings,
    normalize_ocr_output,
)


def test_fingerprint_stable() -> None:
    a = compute_fingerprint(
        repo_url="https://Example.com/Repo.git",
        commit="ABC",
        file_path="./app.py",
        vuln_class="security/xss",
        start_line=21,
        end_line=21,
    )
    b = compute_fingerprint(
        repo_url="https://example.com/Repo",
        commit="abc",
        file_path="app.py",
        vuln_class="security/xss",
        start_line=25,
        end_line=25,
    )
    assert a == b


def test_normalize_and_dedup_merges_uris() -> None:
    raw = {
        "comments": [
            {
                "path": "app.py",
                "start_line": 21,
                "end_line": 21,
                "content": "Reflected XSS",
                "severity": "medium",
                "category": "security/xss",
                "existing_code": "return f\"Hello {name}\"",
            },
            {
                "path": "app.py",
                "start_line": 22,
                "end_line": 22,
                "content": "Reflected XSS duplicate",
                "severity": "high",
                "category": "security/xss",
                "existing_code": "return f\"Hello {name}\"",
            },
        ]
    }
    first = normalize_ocr_output(raw, "https://github.com/ex/demo", "deadbeef", raw_artifact_uri="jobs/j1/a.json")
    # Force a second finding with same fingerprint but different artifact URI.
    twin = first[0].model_copy(
        deep=True,
        update={
            "confidence": 0.8,
            "evidence": Evidence(
                snippet="x",
                rule_id="security/xss",
                raw_artifact_uri="jobs/j1/b.json",
            ),
        },
    )
    merged = deduplicate_findings([*first, twin])
    xss = [f for f in merged if f.fingerprint == first[0].fingerprint]
    assert len(xss) == 1
    assert xss[0].confidence is not None and xss[0].confidence >= 0.8
    assert any(t.get("type") == "merged_artifact_uri" for t in xss[0].evidence.trace)


def test_normalize_from_fixture_shape() -> None:
    raw = [
        {
            "path": "app.py",
            "start_line": 14,
            "content": "SQL injection",
            "severity": "high",
            "category": "security/sql-injection",
            "existing_code": "cur.execute(f\"...{q}\")",
        }
    ]
    findings = normalize_ocr_output(raw, "https://github.com/ex/demo", "c0ffee")
    assert len(findings) == 1
    assert findings[0].source == FindingSource.OCR
    assert findings[0].location is not None
    assert findings[0].location.path == "app.py"
    assert findings[0].fingerprint
