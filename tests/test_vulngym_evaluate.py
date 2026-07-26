from octagon.adapters.vulngym.evaluate import evaluate_findings, normalize_path
from octagon.core.schema import Finding, FindingKind, FindingSource, Location


def test_normalize_path():
    assert normalize_path("./src//main.py") == "src/main.py"
    assert normalize_path("src\\main.py") == "src/main.py"


def test_evaluate_with_temp_entries(tmp_path):
    entries = tmp_path / "entries.jsonl"
    entries.write_text(
        (
            '{"entry_id":"e1","report_id":"r1","repo_url":"https://github.com/acme/demo",'
            '"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
            '"entry_point":{"file":"app.py","line":10,"code":"x"},'
            '"critical_operation":{"file":"app.py","line":12,"code":"y"}}\n'
        ),
        encoding="utf-8",
    )
    report = evaluate_findings(
        [
            Finding(
                source=FindingSource.OCR,
                kind=FindingKind.SAST,
                title="hit",
                location=Location(
                    path="app.py",
                    start_line=10,
                    repo_url="https://github.com/acme/demo",
                    commit="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            Finding(
                source=FindingSource.OCR,
                kind=FindingKind.SAST,
                title="hit2",
                location=Location(
                    path="app.py",
                    start_line=12,
                    repo_url="https://github.com/acme/demo",
                    commit="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ],
        entries_path=entries,
        repo_url="https://github.com/acme/demo",
        commit="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    # Mapper uses the same line for entry_point and critical_operation per finding,
    # so dual-locus GT matches need paired findings or future role-aware mapping.
    assert "advisory_recall" in report
    assert report["attribution"].startswith("VulnGym")
    assert report["usable_entries"] == 1
