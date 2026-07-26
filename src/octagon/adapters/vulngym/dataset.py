"""VulnGym dataset loader (CC-BY-4.0 — attribute Tencent)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from octagon.core.settings import Settings, get_settings

ATTRIBUTION = "VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym"


class VulnGymDataset:
    def __init__(self, data_dir: str | Path | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.data_dir = Path(data_dir) if data_dir else self.settings.resolved_vulngym_dir()

    @property
    def entries_path(self) -> Path:
        return self.data_dir / "data" / "entries.jsonl"

    @property
    def reports_path(self) -> Path:
        return self.data_dir / "data" / "reports.jsonl"

    def available(self) -> bool:
        return self.entries_path.is_file()

    def iter_entries(self, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
        if not self.available():
            raise FileNotFoundError(
                f"VulnGym data not found at {self.entries_path}. Run scripts/fetch-vulngym.sh first."
            )
        count = 0
        with self.entries_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                yield json.loads(line)
                count += 1
                if limit is not None and count >= limit:
                    break

    def list_episodes(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        """Collapse entries into unique (repo_url, commit) episodes."""
        seen: dict[tuple[str, str], dict[str, Any]] = {}
        for entry in self.iter_entries(limit=None):
            key = (entry.get("repo_url", ""), entry.get("commit", ""))
            if key not in seen:
                seen[key] = {
                    "repo_url": key[0],
                    "commit": key[1],
                    "project": entry.get("project"),
                    "report_id": entry.get("report_id"),
                    "vuln_title": entry.get("vuln_title"),
                    "entry_ids": [entry.get("entry_id")],
                }
            else:
                seen[key]["entry_ids"].append(entry.get("entry_id"))
            if limit is not None and len(seen) >= limit:
                break
        return list(seen.values())
