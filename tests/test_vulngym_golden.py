"""Golden recall check aligned with VulnGym examples/example_result.jsonl semantics."""

from __future__ import annotations

import json
from pathlib import Path

from octagon.adapters.vulngym.evaluate import evaluate_findings
from octagon.core.schema import Evidence, Finding, FindingKind, FindingSource, Location

FIXTURE_DIR = Path("tests/fixtures/vulngym")


def _findings_from_example() -> list[Finding]:
    findings: list[Finding] = []
    for row in FIXTURE_DIR.joinpath("example_result.jsonl").read_text(encoding="utf-8").splitlines():
        if not row.strip():
            continue
        item = json.loads(row)
        ep = item["entry_point"]
        co = item["critical_operation"]
        # Scorer currently maps one location per finding; emit two findings so
        # entry_point and critical_operation can both match within tolerance.
        findings.append(
            Finding(
                source=FindingSource.OCR,
                kind=FindingKind.SAST,
                title=item.get("note") or item.get("finding_id") or "finding",
                location=Location(
                    path=ep["file"],
                    start_line=int(ep["line"]),
                    repo_url=item["repo_url"],
                    commit=item["commit"],
                ),
                evidence=Evidence(raw=item),
            )
        )
        findings.append(
            Finding(
                source=FindingSource.OCR,
                kind=FindingKind.SAST,
                title=item.get("note") or item.get("finding_id") or "finding",
                location=Location(
                    path=co["file"],
                    start_line=int(co["line"]),
                    repo_url=item["repo_url"],
                    commit=item["commit"],
                ),
                evidence=Evidence(raw=item),
            )
        )
    return findings


def test_vulngym_golden_example_result_recall_shape():
    # Use paired submissions that preserve both loci from the golden file.
    submissions = []
    for row in FIXTURE_DIR.joinpath("example_result.jsonl").read_text(encoding="utf-8").splitlines():
        if row.strip():
            submissions.append(json.loads(row))

    # Evaluate via direct matcher inputs by constructing findings that map 1:1
    # using to_vulngym_submission overrides in evaluate_findings path.
    from octagon.adapters.vulngym import evaluate as ev

    entries_path = FIXTURE_DIR / "entries_mini.jsonl"
    # Monkey-patch findings_to_submissions to pass golden submissions through.
    original = ev.findings_to_submissions

    def _passthrough(findings, *, repo_url, commit):
        return [
            s
            for s in submissions
            if ev.normalize_repo(s["repo_url"]) == ev.normalize_repo(repo_url)
            and ev.normalize_commit(s["commit"]) == ev.normalize_commit(commit)
        ]

    ev.findings_to_submissions = _passthrough  # type: ignore[assignment]
    try:
        # Aggregate across all repos by calling per unique repo/commit.
        covered = 0
        usable = 0
        for repo_url, commit in {
            (s["repo_url"], s["commit"]) for s in submissions
        }:
            report = evaluate_findings(
                [],  # unused due to passthrough
                entries_path=entries_path,
                repo_url=repo_url,
                commit=commit,
            )
            covered += report["covered_advisories"]
            usable += report["usable_advisories"]
        # Upstream example intends multiple hits + one miss + noise; ensure scorer runs
        # and credits at least the exact/tolerance matches (F1/F2/F3 families).
        assert usable >= 3
        assert covered >= 2
        assert report["attribution"].startswith("VulnGym")
    finally:
        ev.findings_to_submissions = original  # type: ignore[assignment]
