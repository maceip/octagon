"""VulnGym-compatible recall evaluation (semantics aligned with upstream evaluate.py)."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from octagon.adapters.vulngym.dataset import ATTRIBUTION, VulnGymDataset
from octagon.core.schema import Finding

_LEADING_DOT_SLASH = re.compile(r"^(?:\./)+")
_MULTI_SLASH = re.compile(r"/+")
DEFAULT_TOLERANCE = 5


def normalize_path(path: str) -> str:
    if not isinstance(path, str):
        return ""
    path = path.replace("\\", "/")
    path = _LEADING_DOT_SLASH.sub("", path)
    path = _MULTI_SLASH.sub("/", path)
    return path


def normalize_commit(commit: str) -> str:
    return commit.strip().lower() if isinstance(commit, str) else ""


def normalize_repo(repo: str) -> str:
    if not isinstance(repo, str):
        return ""
    repo = repo.strip().rstrip("/")
    if repo.endswith(".git"):
        repo = repo[:-4]
    return repo


def _line_value(node: dict[str, Any]) -> int | None:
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
    if normalize_path(str(finding_loc.get("file", ""))) != normalize_path(str(truth_loc.get("file", ""))):
        return False
    fl = _line_value(finding_loc)
    tl = _line_value(truth_loc)
    if fl is None or tl is None or tl == 0:
        return False
    return abs(fl - tl) <= tolerance


def findings_to_submissions(findings: list[Finding], *, repo_url: str, commit: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for finding in findings:
        loc = finding.location
        file_path = loc.path if loc and loc.path else ""
        line = loc.start_line if loc and loc.start_line else 0
        out.append(
            finding.to_vulngym_submission(
                repo_url=repo_url,
                commit=commit,
                entry_point={"file": file_path, "line": line},
                critical_operation={
                    "file": file_path,
                    "line": line,
                    "code": finding.evidence.snippet or "",
                    "desc": finding.title,
                },
            )
        )
    return out


def evaluate_findings(
    findings: list[Finding],
    *,
    dataset: VulnGymDataset | None = None,
    entries_path: Path | None = None,
    tolerance: int = DEFAULT_TOLERANCE,
    repo_url: str | None = None,
    commit: str | None = None,
) -> dict[str, Any]:
    ds = dataset or VulnGymDataset()
    path = entries_path or ds.entries_path
    entries = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            if repo_url and normalize_repo(entry.get("repo_url", "")) != normalize_repo(repo_url):
                continue
            if commit and normalize_commit(entry.get("commit", "")) != normalize_commit(commit):
                continue
            entries.append(entry)

    submissions = []
    if repo_url and commit:
        submissions = findings_to_submissions(findings, repo_url=repo_url, commit=commit)
    else:
        # Group by finding location metadata when present.
        by_key: dict[tuple[str, str], list[Finding]] = defaultdict(list)
        for finding in findings:
            loc = finding.location
            key = (
                normalize_repo(loc.repo_url if loc and loc.repo_url else ""),
                normalize_commit(loc.commit if loc and loc.commit else ""),
            )
            by_key[key].append(finding)
        for (r, c), group in by_key.items():
            if not r or not c:
                continue
            submissions.extend(findings_to_submissions(group, repo_url=r, commit=c))

    usable_entries = []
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
            if _match_loc(sub.get("entry_point") or {}, entry.get("entry_point") or {}, tolerance) and _match_loc(
                sub.get("critical_operation") or {}, entry.get("critical_operation") or {}, tolerance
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
        "attribution": ATTRIBUTION,
        "tolerance": tolerance,
    }
