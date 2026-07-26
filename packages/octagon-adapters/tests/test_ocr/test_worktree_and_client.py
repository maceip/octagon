"""Integration tests for git worktrees and OCRClient with a mock ocr binary."""

from __future__ import annotations

import json
import stat
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from octagon_core.attestation import AttestationEngine
from octagon_core.storage import ObstoreArtifactStore

from octagon_adapters.ocr.client import ExecutionTimeoutError, OCRClient, WarrantValidationError
from octagon_adapters.ocr.worktree import GitWorktreeManager


@pytest.fixture()
def sample_repo(tmp_path: Path) -> tuple[Path, str]:
    """Create a local git repo with an intentional XSS sink."""
    repo = tmp_path / "sample_app"
    repo.mkdir()
    (repo / "app.py").write_text(
        'name = input()\nprint(f"<html>{name}</html>")\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.email=octagon@test",
            "-c",
            "user.name=octagon",
            "commit",
            "-m",
            "fixture",
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    return repo, commit


@pytest.fixture()
def fake_ocr(tmp_path: Path) -> Path:
    """Install a fake ``ocr`` that emits XSS JSON without calling an LLM."""
    bin_path = tmp_path / "fake-bin" / "ocr"
    bin_path.parent.mkdir(parents=True)
    script = r"""#!/usr/bin/env bash
set -euo pipefail
# Consume args; always emit fixture JSON on stdout.
cat <<'EOF'
{"comments":[{"path":"app.py","start_line":2,"end_line":2,"content":"Reflected XSS: unsanitized name rendered into HTML","severity":"medium","category":"security/xss","existing_code":"print(f\"<html>{name}</html>\")"}]}
EOF
"""
    bin_path.write_text(script, encoding="utf-8")
    bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR)
    return bin_path


@pytest.fixture()
def attestation_engine(tmp_path: Path) -> AttestationEngine:
    binary = tmp_path / "octagon-mayo"
    eng = AttestationEngine(binary=binary)
    eng.ensure_binary()
    return eng


@pytest.mark.asyncio
async def test_worktree_add_and_cleanup(sample_repo: tuple[Path, str], tmp_path: Path) -> None:
    repo, commit = sample_repo
    mgr = GitWorktreeManager(mirrors_dir=tmp_path / "mirrors")
    wt = await mgr.add_worktree(str(repo), commit, job_id="job-1", scratch_root=tmp_path / "scratch")
    assert (wt / "app.py").is_file()
    await mgr.cleanup("job-1")
    assert not wt.exists()


@pytest.mark.asyncio
async def test_ocr_client_scan_with_warrant(
    sample_repo: tuple[Path, str],
    fake_ocr: Path,
    attestation_engine: AttestationEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, commit = sample_repo
    monkeypatch.setenv("OCTAGON_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OCTAGON_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    store = ObstoreArtifactStore.from_env()

    mgr = GitWorktreeManager(mirrors_dir=tmp_path / "mirrors")
    wt = await mgr.add_worktree(str(repo), commit, job_id="job-xss", scratch_root=tmp_path / "scratch")

    pub, priv = attestation_engine.generate_keypair()
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    warrant = attestation_engine.mint_capability_warrant(
        job_id="job-xss",
        allowed_repo_path=str(wt),
        max_llm_token_budget=0,
        permitted_scan_rules=["security/xss"],
        expires_at=expires,
        private_key=priv,
    )

    client = OCRClient(
        ocr_bin=fake_ocr,
        artifact_store=store,
        attestation=attestation_engine,
        timeout_seconds=30,
    )
    findings = await client.scan(
        wt,
        job_id="job-xss",
        repo_url="https://github.com/example/xss-demo",
        commit=commit,
        warrant=warrant,
        public_key=pub,
    )
    assert len(findings) >= 1
    assert any("xss" in (f.evidence.rule_id or "") for f in findings)
    raw = b"".join(store.stream_read("jobs/job-xss/ocr-raw.json"))
    assert json.loads(raw.decode("utf-8"))["comments"]
    await mgr.cleanup("job-xss")


@pytest.mark.asyncio
async def test_ocr_client_rejects_bad_warrant(
    sample_repo: tuple[Path, str],
    fake_ocr: Path,
    attestation_engine: AttestationEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, commit = sample_repo
    monkeypatch.setenv("OCTAGON_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OCTAGON_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    mgr = GitWorktreeManager(mirrors_dir=tmp_path / "mirrors")
    wt = await mgr.add_worktree(str(repo), commit, job_id="job-bad", scratch_root=tmp_path / "scratch")
    pub, priv = attestation_engine.generate_keypair()
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    warrant = attestation_engine.mint_capability_warrant(
        job_id="job-bad",
        allowed_repo_path=str(wt),
        max_llm_token_budget=0,
        permitted_scan_rules=["security/xss"],
        expires_at=expires,
        private_key=priv,
    )
    warrant["signature_b64"] = "AAAA"
    client = OCRClient(ocr_bin=fake_ocr, attestation=attestation_engine)
    with pytest.raises(WarrantValidationError):
        await client.scan(
            wt,
            job_id="job-bad",
            repo_url="https://github.com/example/xss-demo",
            commit=commit,
            warrant=warrant,
            public_key=pub,
        )
    await mgr.cleanup("job-bad")


@pytest.mark.asyncio
async def test_ocr_timeout(
    sample_repo: tuple[Path, str],
    attestation_engine: AttestationEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, commit = sample_repo
    monkeypatch.setenv("OCTAGON_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OCTAGON_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    slow = tmp_path / "slow-ocr"
    slow.write_text("#!/usr/bin/env bash\nsleep 30\n", encoding="utf-8")
    slow.chmod(slow.stat().st_mode | stat.S_IXUSR)

    mgr = GitWorktreeManager(mirrors_dir=tmp_path / "mirrors")
    wt = await mgr.add_worktree(str(repo), commit, job_id="job-slow", scratch_root=tmp_path / "scratch")
    pub, priv = attestation_engine.generate_keypair()
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    warrant = attestation_engine.mint_capability_warrant(
        job_id="job-slow",
        allowed_repo_path=str(wt),
        max_llm_token_budget=0,
        permitted_scan_rules=["*"],
        expires_at=expires,
        private_key=priv,
    )
    client = OCRClient(
        ocr_bin=slow,
        artifact_store=ObstoreArtifactStore.from_env(),
        attestation=attestation_engine,
        timeout_seconds=0.5,
    )
    with pytest.raises(ExecutionTimeoutError):
        await client.scan(
            wt,
            job_id="job-slow",
            repo_url="https://github.com/example/xss-demo",
            commit=commit,
            warrant=warrant,
            public_key=pub,
        )
    await mgr.cleanup("job-slow")
