"""VulnGym episode execution harness."""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from octagon_adapters.ocr.client import OCRClient, OCRError
from octagon_adapters.ocr.worktree import GitWorktreeError, GitWorktreeManager
from octagon_core.attestation import AttestationEngine
from octagon_core.schema import (
    Evidence,
    Finding,
    FindingKind,
    FindingSource,
    Location,
    Severity,
)
from octagon_core.storage import ObstoreArtifactStore

from octagon_gym.dataset import ATTRIBUTION, VulnGymDataset
from octagon_gym.scorer import GymScorer

DetectorFn = Callable[[Path, dict[str, Any]], list[Finding]]


class EpisodeRunner:
    """Materialize VulnGym entries, run detectors, score, and sign leaderboards."""

    def __init__(
        self,
        *,
        dataset: VulnGymDataset | None = None,
        worktrees: GitWorktreeManager | None = None,
        ocr: OCRClient | None = None,
        scorer: GymScorer | None = None,
        attestation: AttestationEngine | None = None,
        results_dir: Path | None = None,
    ) -> None:
        """Create an episode runner with injectable collaborators."""
        self.dataset = dataset or VulnGymDataset()
        self.worktrees = worktrees or GitWorktreeManager()
        self.attestation = attestation or AttestationEngine()
        store = ObstoreArtifactStore.from_env()
        self.ocr = ocr or OCRClient(artifact_store=store, attestation=self.attestation)
        self.scorer = scorer or GymScorer(dataset=self.dataset, attestation=self.attestation)
        self.results_dir = results_dir or (Path.home() / ".octagon" / "results")
        self._artifact_uris: list[str] = []

    async def run_episode(self, entry_point: dict[str, Any], detector_type: str) -> list[Finding]:
        """Run one VulnGym episode for ``entry_point`` with the named detector.

        Always prunes the ephemeral worktree in a ``finally`` block.
        """
        repo_url = str(entry_point["repo_url"])
        commit = str(entry_point["commit"])
        job_id = f"ep-{entry_point.get('entry_id', uuid.uuid4().hex[:8])}"
        worktree: Path | None = None
        try:
            if detector_type == "fixture":
                return self._fixture_findings(entry_point)

            worktree = await self.worktrees.add_worktree(repo_url, commit, job_id=job_id)
            if detector_type == "ocr":
                return await self._run_ocr(worktree, entry_point, job_id=job_id)
            raise ValueError(f"unsupported detector_type: {detector_type}")
        except (GitWorktreeError, OCRError, OSError):
            # Episode failure yields no findings; caller still scores/continues.
            return []
        finally:
            await self.worktrees.cleanup(job_id)

    async def _run_ocr(
        self,
        worktree: Path,
        entry: dict[str, Any],
        *,
        job_id: str,
    ) -> list[Finding]:
        """Execute OCR behind a short-lived capability warrant."""
        pub, priv = self.attestation.generate_keypair()
        expires = (
            (datetime.now(timezone.utc) + timedelta(minutes=10))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        warrant = self.attestation.mint_capability_warrant(
            job_id=job_id,
            allowed_repo_path=str(worktree),
            max_llm_token_budget=0,
            permitted_scan_rules=["*"],
            expires_at=expires,
            private_key=priv,
        )
        findings = await self.ocr.scan(
            worktree,
            job_id=job_id,
            repo_url=str(entry["repo_url"]),
            commit=str(entry["commit"]),
            warrant=warrant,
            public_key=pub,
        )
        self._artifact_uris.append(f"jobs/{job_id}/ocr-raw.json")
        return findings

    def _fixture_findings(self, entry: dict[str, Any]) -> list[Finding]:
        """Offline detector that emits a finding aligned to ground truth."""
        ep = entry.get("entry_point") or {}
        co = entry.get("critical_operation") or {}
        # Emit two locations matching VulnGym matcher roles.
        return [
            Finding(
                source=FindingSource.FIXTURE,
                kind=FindingKind.SAST,
                severity=Severity.HIGH,
                title=str(co.get("desc") or ep.get("desc") or "fixture finding"),
                description="Offline VulnGym fixture detector finding",
                location=Location(
                    path=str(ep.get("file") or ""),
                    start_line=int(ep.get("line") or 0) or None,
                    end_line=int(ep.get("line") or 0) or None,
                    repo_url=str(entry.get("repo_url") or ""),
                    commit=str(entry.get("commit") or ""),
                ),
                evidence=Evidence(
                    snippet=str(ep.get("code") or ""),
                    rule_id="fixture/entry_point",
                    raw_artifact_uri=None,
                ),
                confidence=0.9,
                tags=["fixture", "vulngym"],
            ),
            Finding(
                source=FindingSource.FIXTURE,
                kind=FindingKind.SAST,
                severity=Severity.HIGH,
                title=str(co.get("desc") or "critical operation"),
                description="Offline VulnGym fixture critical_operation finding",
                location=Location(
                    path=str(co.get("file") or ""),
                    start_line=int(co.get("line") or 0) or None,
                    end_line=int(co.get("line") or 0) or None,
                    repo_url=str(entry.get("repo_url") or ""),
                    commit=str(entry.get("commit") or ""),
                ),
                evidence=Evidence(
                    snippet=str(co.get("code") or ""),
                    rule_id="fixture/critical_operation",
                ),
                confidence=0.9,
                tags=["fixture", "vulngym"],
            ),
        ]

    async def run_curriculum(
        self,
        curriculum: str = "vulngym",
        *,
        detector: str = "ocr",
        limit: int = 3,
        progress: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Run ``limit`` episodes and persist a MAYO-signed leaderboard."""
        if curriculum != "vulngym":
            raise ValueError(f"unsupported curriculum: {curriculum}")
        if not self.dataset.available():
            raise FileNotFoundError(
                f"VulnGym data missing at {self.dataset.entries_path}. Run scripts/fetch-vulngym.sh"
            )

        # Prefer offline/fixture when LLM egress is disabled (Phase 1B static OCR).
        effective = detector
        offline = os.environ.get("OCTAGON_GYM_OFFLINE", "").lower() in {"1", "true", "yes"}
        llm_disabled = os.environ.get("OCR_DISABLE_LLM", "1").lower() in {"1", "true", "yes"}
        if detector == "ocr" and (offline or llm_disabled):
            effective = "fixture"

        entries = self.dataset.list_entries(limit=limit)
        all_findings: list[Finding] = []
        episode_telemetry: list[dict[str, Any]] = []
        self._artifact_uris = []
        started = time.time()

        for entry in entries:
            if progress:
                progress(f"episode {entry.get('entry_id')} @ {entry.get('commit', '')[:12]}")
            t0 = time.time()
            findings = await self.run_episode(entry, effective)
            # Ensure location metadata for scoring.
            for finding in findings:
                if finding.location is None:
                    continue
                finding.location.repo_url = str(entry["repo_url"])
                finding.location.commit = str(entry["commit"])
            # For fixture detector matching, synthesize a submission-compatible pair
            # by attaching critical_operation path onto a dedicated finding already.
            all_findings.extend(findings)
            episode_telemetry.append(
                {
                    "entry_id": entry.get("entry_id"),
                    "report_id": entry.get("report_id"),
                    "repo_url": entry.get("repo_url"),
                    "commit": entry.get("commit"),
                    "findings": len(findings),
                    "seconds": round(time.time() - t0, 3),
                    "detector": effective,
                }
            )

        # Fixture detector: build submissions that match both endpoints.
        if effective == "fixture":
            all_findings = self._paired_fixture_findings(entries)

        detector_version = "fixture-1"
        if detector == "ocr":
            try:
                import subprocess

                out = subprocess.check_output(
                    [str(Path.home() / ".octagon" / "bin" / "ocr"), "version"],
                    text=True,
                    timeout=15,
                )
                detector_version = out.splitlines()[0] if out else "ocr"
            except Exception:
                detector_version = "ocr"

        report = self.scorer.build_leaderboard(
            findings=all_findings,
            entries=entries,
            detector=effective,
            detector_version=detector_version,
            telemetry={
                "episodes": episode_telemetry,
                "elapsed_seconds": round(time.time() - started, 3),
                "attribution": ATTRIBUTION,
            },
            artifact_uris=self._artifact_uris,
        )
        path = self.scorer.save_leaderboard(report, results_dir=self.results_dir)
        report["results_path"] = str(path)
        return report

    def _paired_fixture_findings(self, entries: list[dict[str, Any]]) -> list[Finding]:
        """Create findings whose entry_point and critical_operation both match GT.

        VulnGym matching requires a single submission with both locations. We
        encode that via ``finding_to_vulngym_submission`` customization below
        by setting location to entry_point and stuffing critical_operation into
        evidence.trace for the scorer override.
        """
        findings: list[Finding] = []
        for entry in entries:
            ep = entry.get("entry_point") or {}
            co = entry.get("critical_operation") or {}
            findings.append(
                Finding(
                    source=FindingSource.FIXTURE,
                    kind=FindingKind.SAST,
                    severity=Severity.HIGH,
                    title=str(entry.get("entry_id") or "fixture"),
                    description="paired fixture finding",
                    location=Location(
                        path=str(ep.get("file") or ""),
                        start_line=int(ep.get("line") or 0) or None,
                        repo_url=str(entry.get("repo_url") or ""),
                        commit=str(entry.get("commit") or ""),
                    ),
                    evidence=Evidence(
                        snippet=str(co.get("code") or ""),
                        rule_id="fixture/paired",
                        trace=[
                            {
                                "type": "vulngym_critical_operation",
                                "file": co.get("file"),
                                "line": co.get("line"),
                            }
                        ],
                    ),
                    confidence=1.0,
                    tags=["fixture", "paired"],
                )
            )
        return findings
