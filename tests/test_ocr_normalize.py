import json
from pathlib import Path

from octagon.adapters.ocr.normalize import extract_comments_payload, normalize_ocr_comments


def test_normalize_fixture_comments():
    payload = json.loads(Path("tests/fixtures/ocr/sample_comments.json").read_text(encoding="utf-8"))
    findings = normalize_ocr_comments(payload, repo_url="https://example.com/app", commit="deadbeef")
    assert len(findings) == 2
    assert findings[0].source.value == "ocr"
    assert findings[0].location is not None
    assert findings[0].location.path == "app.py"
    assert findings[0].location.start_line == 14
    assert findings[0].severity.value == "high"
    assert "sql" in (findings[0].evidence.rule_id or "").lower() or "sql" in findings[0].title.lower()


def test_extract_nested_comments():
    payload = {"results": {"comments": [{"path": "x.py", "start_line": 1, "content": "bug", "severity": "low"}]}}
    comments = extract_comments_payload(payload)
    assert len(comments) == 1
    findings = normalize_ocr_comments(comments)
    assert findings[0].location.path == "x.py"
