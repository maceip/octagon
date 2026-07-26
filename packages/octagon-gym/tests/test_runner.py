"""EpisodeRunner offline curriculum tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from octagon_gym.dataset import ATTRIBUTION, VulnGymDataset
from octagon_gym.runner import EpisodeRunner


def _mini_dataset(tmp_path: Path) -> VulnGymDataset:
    entries = [
        {
            "entry_id": "entry-00001",
            "report_id": "GHSA-TEST-0001",
            "repo_url": "https://github.com/example/demo",
            "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "entry_point": {"file": "app.py", "line": 10, "code": "x"},
            "critical_operation": {"file": "app.py", "line": 20, "code": "y"},
        }
    ]
    data = tmp_path / "vulngym" / "data"
    data.mkdir(parents=True)
    (data / "entries.jsonl").write_text(json.dumps(entries[0]) + "\n", encoding="utf-8")
    (data / "reports.jsonl").write_text("", encoding="utf-8")
    return VulnGymDataset(data_dir=tmp_path / "vulngym")


@pytest.mark.asyncio
async def test_run_curriculum_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OCTAGON_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OCTAGON_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setenv("OCR_DISABLE_LLM", "1")
    ds = _mini_dataset(tmp_path)
    runner = EpisodeRunner(dataset=ds, results_dir=tmp_path / "results")
    report = await runner.run_curriculum("vulngym", detector="fixture", limit=1)
    assert report["attribution_header"] == ATTRIBUTION
    assert report["recall"]["entry_level"] == 1.0
    assert Path(report["results_path"]).is_file()
