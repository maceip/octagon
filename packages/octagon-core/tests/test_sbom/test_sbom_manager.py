"""Tests for SBOMManager Syft integration and AI-BOM enrichment."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from octagon_core.sbom import SBOMError, SBOMManager
from octagon_core.storage import ObstoreArtifactStore


@pytest.fixture()
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ObstoreArtifactStore:
    monkeypatch.setenv("OCTAGON_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OCTAGON_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    return ObstoreArtifactStore.from_env()


@pytest.fixture()
def target_dir(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
    return root


def test_generate_target_sbom_enriches_and_stores(
    store: ObstoreArtifactStore,
    target_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OCTAGON_LLM_EGRESS_URL", "http://127.0.0.1:8080/v1")
    monkeypatch.setenv("OCTAGON_POLICY_PACK", "default")
    monkeypatch.setenv("OCTAGON_MODEL_ID", "gpt-4o-mini")
    mgr = SBOMManager(artifact_store=store, timeout_seconds=120)
    uri = mgr.generate_target_sbom(str(target_dir), job_id="job-ai-1")
    assert uri == "jobs/job-ai-1/sbom.json"
    raw = b"".join(store.stream_read(uri))
    doc = json.loads(raw.decode("utf-8"))
    assert doc["specVersion"] == "1.6"
    assert doc["bomFormat"] == "CycloneDX"
    props = {p["name"]: p["value"] for p in doc["metadata"].get("properties", [])}
    assert props["octagon:ai:policy_pack"] == "default"
    assert props["octagon:ai:model_id"] == "gpt-4o-mini"
    assert props["octagon:ai:llm_endpoint"] == "http://127.0.0.1:8080/v1"
    assert "injection_yara" in props["octagon:ai:guardrails_rails"]


def test_generate_target_sbom_missing_target(store: ObstoreArtifactStore) -> None:
    mgr = SBOMManager(artifact_store=store)
    with pytest.raises(SBOMError):
        mgr.generate_target_sbom("/nonexistent/path", job_id="j")


def test_syft_timeout_kills_process_group(
    store: ObstoreArtifactStore,
    target_dir: Path,
    tmp_path: Path,
) -> None:
    slow = tmp_path / "slow-syft"
    slow.write_text("#!/usr/bin/env bash\nsleep 30\n", encoding="utf-8")
    slow.chmod(0o755)
    mgr = SBOMManager(syft_bin=slow, artifact_store=store, timeout_seconds=0.5)
    with pytest.raises(SBOMError, match="exceeded"):
        mgr.generate_target_sbom(str(target_dir), job_id="slow")
