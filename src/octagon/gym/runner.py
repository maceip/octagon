"""Gym episode runners."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from octagon.adapters.ocr.client import OcrAdapter
from octagon.adapters.ocr.offline import load_fixture_findings
from octagon.adapters.vulngym.dataset import ATTRIBUTION, VulnGymDataset
from octagon.adapters.vulngym.evaluate import evaluate_findings
from octagon.core.schema import Finding
from octagon.core.settings import Settings, get_settings


class GymRunner:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.dataset = VulnGymDataset(settings=self.settings)
        self.ocr = OcrAdapter(settings=self.settings)

    def run_vulngym(
        self,
        *,
        detector: str = "ocr",
        limit: int = 3,
        keep_workspaces: bool = False,
    ) -> dict[str, Any]:
        if not self.dataset.available():
            raise FileNotFoundError(
                f"VulnGym data missing at {self.dataset.entries_path}. Run scripts/fetch-vulngym.sh"
            )
        if detector not in {"ocr", "fixture"}:
            raise ValueError(f"Unsupported detector: {detector}")
        if detector == "ocr" and not self.ocr.available():
            raise RuntimeError("OCR binary not available for VulnGym hunter eval")

        episodes = self.dataset.list_episodes(limit=limit)
        all_findings: list[Finding] = []
        episode_reports: list[dict[str, Any]] = []
        results_dir = self.settings.resolved_data_dir() / "results"
        results_dir.mkdir(parents=True, exist_ok=True)

        for episode in episodes:
            repo_url = episode["repo_url"]
            commit = episode["commit"]
            work = Path(tempfile.mkdtemp(prefix="octagon-vulngym-"))
            try:
                if detector == "fixture":
                    # Offline scoring path: no network checkout / LLM required.
                    findings = load_fixture_findings(repo_url=repo_url, commit=commit)
                else:
                    self._checkout(repo_url, commit, work)
                    findings = self.ocr.scan(work, repo_url=repo_url, commit=commit)
                for finding in findings:
                    if finding.location:
                        finding.location.repo_url = repo_url
                        finding.location.commit = commit
                score = evaluate_findings(
                    findings,
                    dataset=self.dataset,
                    repo_url=repo_url,
                    commit=commit,
                )
                all_findings.extend(findings)
                episode_reports.append(
                    {
                        "repo_url": repo_url,
                        "commit": commit,
                        "findings": len(findings),
                        "score": score,
                    }
                )
            finally:
                if not keep_workspaces:
                    shutil.rmtree(work, ignore_errors=True)

        aggregate = evaluate_findings(all_findings, dataset=self.dataset)
        report = {
            "workout": "hunter-eval",
            "detector": detector,
            "episodes": episode_reports,
            "aggregate": aggregate,
            "attribution": ATTRIBUTION,
        }
        out = results_dir / "vulngym-last.json"
        out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        report["report_path"] = str(out)
        return report

    @staticmethod
    def _checkout(repo_url: str, commit: str, dest: Path) -> None:
        subprocess.run(
            ["git", "clone", "--filter=blob:none", "--no-checkout", repo_url, str(dest)],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "fetch", "--depth", "1", "origin", commit],
            check=True,
            capture_output=True,
            text=True,
            cwd=str(dest),
        )
        subprocess.run(
            ["git", "checkout", commit],
            check=True,
            capture_output=True,
            text=True,
            cwd=str(dest),
        )
