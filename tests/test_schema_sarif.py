from octagon.core.sarif import findings_to_sarif
from octagon.core.schema import Evidence, Finding, FindingKind, FindingSource, Location, Severity


def test_finding_roundtrip_and_sarif():
    finding = Finding(
        source=FindingSource.OCR,
        kind=FindingKind.SAST,
        severity=Severity.HIGH,
        title="SQL injection",
        description="interpolated query",
        location=Location(path="app.py", start_line=14, end_line=14),
        evidence=Evidence(rule_id="security/sql-injection", snippet="execute(f...)"),
        tags=["ocr", "security"],
    )
    sarif = findings_to_sarif([finding])
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "security/sql-injection"
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 14


def test_vulngym_submission_shape():
    finding = Finding(
        source=FindingSource.OCR,
        kind=FindingKind.SAST,
        title="x",
        location=Location(path="a.py", start_line=3),
    )
    sub = finding.to_vulngym_submission(repo_url="https://github.com/org/repo", commit="abc")
    assert sub["repo_url"].endswith("repo")
    assert sub["entry_point"]["file"] == "a.py"
    assert sub["critical_operation"]["line"] == 3
