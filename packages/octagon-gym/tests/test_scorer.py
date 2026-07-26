"""Scoring accuracy tests against a VulnGym fixture subset."""

from __future__ import annotations

import json
from pathlib import Path

from octagon_core.schema import Evidence, Finding, FindingKind, FindingSource, Location, Severity

from octagon_gym.dataset import ATTRIBUTION, VulnGymDataset
from octagon_gym.scorer import GymScorer


def _fixture_entries(tmp_path: Path) -> list[dict]:
    entries = [
        {
            "entry_id": "entry-00001",
            "report_id": "GHSA-AAAA-BBBB-CCCC",
            "repo_url": "https://github.com/example/demo",
            "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "entry_point": {"file": "app.py", "line": 10, "code": "x"},
            "critical_operation": {"file": "app.py", "line": 20, "code": "y"},
        },
        {
            "entry_id": "entry-00002",
            "report_id": "GHSA-AAAA-BBBB-CCCC",
            "repo_url": "https://github.com/example/demo",
            "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "entry_point": {"file": "other.py", "line": 5, "code": "x"},
            "critical_operation": {"file": "other.py", "line": 9, "code": "y"},
        },
        {
            "entry_id": "entry-00003",
            "report_id": "GHSA-ZZZZ-YYYY-XXXX",
            "repo_url": "https://github.com/example/other",
            "commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "entry_point": {"file": "main.py", "line": 1, "code": "x"},
            "critical_operation": {"file": "main.py", "line": 2, "code": "y"},
        },
    ]
    data_dir = tmp_path / "vulngym" / "data"
    data_dir.mkdir(parents=True)
    (data_dir / "entries.jsonl").write_text(
        "\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8"
    )
    (data_dir / "reports.jsonl").write_text("", encoding="utf-8")
    return entries


def test_scorer_recall_math(tmp_path: Path) -> None:
    entries = _fixture_entries(tmp_path)
    ds = VulnGymDataset(data_dir=tmp_path / "vulngym")
    scorer = GymScorer(dataset=ds, tolerance=5)

    # Match only the first entry fully (entry_point + critical_operation).
    findings = [
        Finding(
            source=FindingSource.FIXTURE,
            kind=FindingKind.SAST,
            severity=Severity.HIGH,
            title="hit",
            location=Location(
                path="app.py",
                start_line=10,
                repo_url="https://github.com/example/demo",
                commit="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            evidence=Evidence(
                snippet="y",
                trace=[
                    {
                        "type": "vulngym_critical_operation",
                        "file": "app.py",
                        "line": 20,
                    }
                ],
            ),
        )
    ]
    metrics = scorer.score(findings, entries=entries)
    assert metrics["matched_entries"] == 1
    assert metrics["usable_entries"] == 3
    assert metrics["covered_advisories"] == 1
    assert metrics["usable_advisories"] == 2
    assert abs(metrics["entry_recall"] - (1 / 3)) < 1e-9
    assert abs(metrics["advisory_recall"] - 0.5) < 1e-9
    assert ATTRIBUTION in metrics["attribution"]


def test_leaderboard_contains_attribution_and_attestation(tmp_path: Path) -> None:
    entries = _fixture_entries(tmp_path)
    ds = VulnGymDataset(data_dir=tmp_path / "vulngym")
    scorer = GymScorer(dataset=ds)
    report = scorer.build_leaderboard(
        findings=[],
        entries=entries,
        detector="fixture",
        detector_version="fixture-1",
        telemetry={"episodes": []},
        artifact_uris=["jobs/j1/sbom.json"],
    )
    assert report["attribution_header"] == ATTRIBUTION
    assert "signature_b64" in report["attestation"]
    path = scorer.save_leaderboard(report, results_dir=tmp_path / "results")
    assert path.is_file()
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["recall"]["entry_level"] == 0.0
