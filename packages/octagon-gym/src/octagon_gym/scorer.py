"""VulnGym recall scorer (semantics aligned with upstream examples/evaluate.py)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from octagon_core.attestation import AttestationEngine
from octagon_core.schema import Finding
from octagon_core.vulngym import finding_to_vulngym_submission

from octagon_gym.dataset import ATTRIBUTION, VulnGymDataset

_LEADING_DOT_SLASH = re.compile(r"^(?:\./)+")
_MULTI_SLASH = re.compile(r"/+")
DEFAULT_TOLERANCE = 5


def normalize_path(path: str) -> str:
    """Canonicalize a path for equality comparison."""
    if not isinstance(path, str):
        return ""
    path = path.replace("\\", "/")
    path = _LEADING_DOT_SLASH.sub("", path)
    path = _MULTI_SLASH.sub("/", path)
    return path


def normalize_commit(commit: str) -> str:
    """Normalize a commit SHA."""
    return commit.strip().lower() if isinstance(commit, str) else ""


def normalize_repo(repo: str) -> str:
    """Normalize a repository URL key."""
    if not isinstance(repo, str):
        return ""
    repo = repo.strip().rstrip("/")
    if repo.endswith(".git"):
        repo = repo[:-4]
    return repo


def _line_value(node: dict[str, Any]) -> int | None:
    """Extract an integer line from a VulnGym location object."""
    line = node.get("line")
    if isinstance(line, int):
        return line
    if isinstance(line, str) and "-" in line:
        try:
            return int(line.split("-", 1)[0])
        except ValueError:
            return None
    if isinstance(line, str) and line.isdigit():
        return int(line)
    return None


def _match_loc(finding_loc: dict[str, Any], truth_loc: dict[str, Any], tolerance: int) -> bool:
    """Return True when path matches and lines are within tolerance."""
    if normalize_path(str(finding_loc.get("file", ""))) != normalize_path(str(truth_loc.get("file", ""))):
        return False
    fl = _line_value(finding_loc)
    tl = _line_value(truth_loc)
    if fl is None or tl is None or tl == 0:
        return False
    return abs(fl - tl) <= tolerance


class GymScorer:
    """Compute advisory-level and entry-level recall against VulnGym ground truth."""

    def __init__(
        self,
        dataset: VulnGymDataset | None = None,
        *,
        tolerance: int = DEFAULT_TOLERANCE,
        attestation: AttestationEngine | None = None,
    ) -> None:
        """Create a scorer bound to a dataset and attestation engine."""
        self.dataset = dataset or VulnGymDataset()
        self.tolerance = tolerance
        self.attestation = attestation or AttestationEngine()

    def findings_to_submissions(self, findings: list[Finding]) -> list[dict[str, Any]]:
        """Map findings into VulnGym submission objects."""
        out: list[dict[str, Any]] = []
        for finding in findings:
            sub = finding_to_vulngym_submission(finding)
            # Optional paired critical_operation carried in evidence.trace.
            if finding.evidence and finding.evidence.trace:
                for item in finding.evidence.trace:
                    if isinstance(item, dict) and item.get("type") == "vulngym_critical_operation":
                        sub["critical_operation"] = {
                            "file": item.get("file") or "",
                            "line": item.get("line") or 0,
                            "code": finding.evidence.snippet or "",
                            "desc": finding.title,
                        }
                        break
            out.append(sub)
        return out

    def score(
        self,
        findings: list[Finding],
        *,
        entries: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Calculate advisory-level and entry-level recall metrics.

        Args:
            findings: Detector findings for the evaluated episodes.
            entries: Optional entry subset; defaults to full dataset.

        Returns:
            Metrics dict including recall scores and attribution.
        """
        if entries is None:
            entries = self.dataset.list_entries()
        submissions = self.findings_to_submissions(findings)

        usable_entries: list[dict[str, Any]] = []
        for entry in entries:
            ep_line = _line_value(entry.get("entry_point") or {})
            co_line = _line_value(entry.get("critical_operation") or {})
            if ep_line == 0 or co_line == 0 or ep_line is None or co_line is None:
                continue
            usable_entries.append(entry)

        matched_entry_ids: set[str] = set()
        covered_report_ids: set[str] = set()
        for entry in usable_entries:
            for sub in submissions:
                if normalize_repo(sub.get("repo_url", "")) != normalize_repo(entry.get("repo_url", "")):
                    continue
                if normalize_commit(sub.get("commit", "")) != normalize_commit(entry.get("commit", "")):
                    continue
                if _match_loc(
                    sub.get("entry_point") or {}, entry.get("entry_point") or {}, self.tolerance
                ) and _match_loc(
                    sub.get("critical_operation") or {},
                    entry.get("critical_operation") or {},
                    self.tolerance,
                ):
                    matched_entry_ids.add(str(entry.get("entry_id")))
                    covered_report_ids.add(str(entry.get("report_id")))
                    break

        usable_report_ids = {str(e.get("report_id")) for e in usable_entries}
        advisory_recall = (len(covered_report_ids) / len(usable_report_ids)) if usable_report_ids else 0.0
        entry_recall = (len(matched_entry_ids) / len(usable_entries)) if usable_entries else 0.0

        return {
            "usable_entries": len(usable_entries),
            "matched_entries": len(matched_entry_ids),
            "usable_advisories": len(usable_report_ids),
            "covered_advisories": len(covered_report_ids),
            "advisory_recall": advisory_recall,
            "entry_recall": entry_recall,
            "tolerance": self.tolerance,
            "attribution": ATTRIBUTION,
        }

    def build_leaderboard(
        self,
        *,
        findings: list[Finding],
        entries: list[dict[str, Any]],
        detector: str,
        detector_version: str,
        telemetry: dict[str, Any],
        artifact_uris: list[str],
        private_key: bytes | None = None,
        public_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Build a signed leaderboard report with mandatory CC-BY-4.0 attribution."""
        metrics = self.score(findings, entries=entries)
        ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        report: dict[str, Any] = {
            "timestamp": ts,
            "curriculum": "vulngym",
            "detector": detector,
            "detector_version": detector_version,
            "attribution": ATTRIBUTION,
            "attribution_header": ATTRIBUTION,
            "recall": {
                "advisory_level": metrics["advisory_recall"],
                "entry_level": metrics["entry_recall"],
            },
            "metrics": metrics,
            "telemetry": telemetry,
            "artifact_uris": list(artifact_uris),
        }

        # Sign a hash bundle over leaderboard + artifact URI list.
        payload = json.dumps(
            {
                "timestamp": ts,
                "detector": detector,
                "advisory_recall": metrics["advisory_recall"],
                "entry_recall": metrics["entry_recall"],
                "artifact_uris": sorted(artifact_uris),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        import hashlib

        digest = hashlib.sha256(payload).hexdigest()
        if private_key is None or public_key is None:
            public_key, private_key = self.attestation.generate_keypair()
        bundle = self.attestation.sign_bundle(
            sarif_hash=digest,
            sbom_hash=digest,
            trace_hash=digest,
            private_key=private_key,
        )
        import base64

        report["attestation"] = bundle
        report["attestation_public_key_b64"] = base64.b64encode(public_key).decode("ascii")
        return report

    def save_leaderboard(self, report: dict[str, Any], results_dir: Path | None = None) -> Path:
        """Persist leaderboard JSON under ``~/.octagon/results/``."""
        if results_dir is None:
            results_dir = Path.home() / ".octagon" / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        stamp = str(report.get("timestamp", "run")).replace(":", "").replace("+", "")
        path = results_dir / f"vulngym-{stamp}.json"
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return path
