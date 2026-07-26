"""VulnGym dataset loader (CC-BY-4.0 attribution preserved)."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ATTRIBUTION = "VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym"


def default_data_dir() -> Path:
    """Return the VulnGym data directory under ``~/.octagon/data/vulngym``."""
    override = os.environ.get("VULNGYM_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".octagon" / "data" / "vulngym").resolve()


class VulnGymDataset:
    """Load VulnGym ``entries.jsonl`` / ``reports.jsonl`` rows."""

    def __init__(self, data_dir: Path | None = None) -> None:
        """Create a dataset bound to a local data directory."""
        self.data_dir = data_dir or default_data_dir()
        self.entries_path = self.data_dir / "data" / "entries.jsonl"
        if not self.entries_path.exists():
            # Allow flat layout: ~/.octagon/data/vulngym/entries.jsonl
            alt = self.data_dir / "entries.jsonl"
            if alt.exists():
                self.entries_path = alt
                self.reports_path = self.data_dir / "reports.jsonl"
            else:
                self.reports_path = self.data_dir / "data" / "reports.jsonl"
        else:
            self.reports_path = self.data_dir / "data" / "reports.jsonl"

    def available(self) -> bool:
        """Return True when entries.jsonl is present."""
        return self.entries_path.is_file()

    def iter_entries(self, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
        """Yield entry dicts from ``entries.jsonl``."""
        if not self.available():
            raise FileNotFoundError(
                f"VulnGym entries missing at {self.entries_path}. Run scripts/fetch-vulngym.sh"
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

    def list_entries(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        """Materialize entry rows."""
        return list(self.iter_entries(limit=limit))

    def load_reports(self) -> list[dict[str, Any]]:
        """Load advisory-level ``reports.jsonl`` rows when present."""
        if not self.reports_path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        with self.reports_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rows.append(json.loads(line))
        return rows
