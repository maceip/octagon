"""Syft-backed CycloneDX SBOM generation with AI-BOM enrichment."""

from __future__ import annotations

import json
import os
import signal
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.output.json import JsonV1Dot6

from octagon_core.storage import ArtifactStore, ObstoreArtifactStore


class SBOMError(RuntimeError):
    """Raised when Syft scanning or AI-BOM enrichment fails."""


def _default_syft_bin() -> Path:
    """Resolve the Syft binary installed by bootstrap."""
    override = os.environ.get("SYFT_BIN") or os.environ.get("OCTAGON_SYFT_BIN")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".octagon" / "bin" / "syft").resolve()


class SBOMManager:
    """Generate enriched CycloneDX 1.6 AI-BOMs via Syft + cyclonedx-python-lib."""

    def __init__(
        self,
        *,
        syft_bin: Path | None = None,
        artifact_store: ArtifactStore | None = None,
        timeout_seconds: float = 120.0,
    ) -> None:
        """Create a manager.

        Args:
            syft_bin: Path to the ``syft`` binary.
            artifact_store: Destination for enriched SBOM JSON.
            timeout_seconds: Hard ceiling for Syft process group execution.
        """
        self.syft_bin = syft_bin or _default_syft_bin()
        self.artifact_store = artifact_store or ObstoreArtifactStore.from_env()
        self.timeout_seconds = timeout_seconds

    def generate_target_sbom(self, target_path: str, job_id: str) -> str:
        """Scan ``target_path`` with Syft, enrich AI metadata, and store the BOM.

        Args:
            target_path: Filesystem path (repo/worktree) to inventimize.
            job_id: Control-plane job identifier for the artifact key.

        Returns:
            ArtifactStore URI for ``jobs/{job_id}/sbom.json``.
        """
        target = Path(target_path).expanduser().resolve()
        if not target.exists():
            raise SBOMError(f"SBOM target does not exist: {target}")
        if not self.syft_bin.is_file():
            raise SBOMError(f"syft binary not found: {self.syft_bin}")

        raw = self._run_syft(target)
        try:
            document = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise SBOMError(f"syft returned invalid JSON: {exc}") from exc

        from_json = getattr(Bom, "from_json", None)
        if from_json is None:
            raise SBOMError("cyclonedx-python-lib Bom.from_json is unavailable")
        bom = from_json(data=document)
        self._inject_ai_bom_extensions(bom)
        enriched = JsonV1Dot6(bom).output_as_string(indent=2).encode("utf-8")

        uri = f"jobs/{job_id}/sbom.json"

        def _chunks() -> Iterator[bytes]:
            view = memoryview(enriched)
            step = 65536
            for offset in range(0, len(view), step):
                yield bytes(view[offset : offset + step])

        self.artifact_store.stream_write(uri, _chunks())
        return uri

    def _run_syft(self, target: Path) -> bytes:
        """Execute Syft in an isolated process group with a hard timeout."""
        cmd = [
            str(self.syft_bin),
            str(target),
            "-o",
            "cyclonedx-json",
            "-q",
        ]
        preexec = os.setsid if os.name == "posix" else None
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=preexec,
            )
        except OSError as exc:
            raise SBOMError(f"failed to start syft: {exc}") from exc

        try:
            stdout, stderr = proc.communicate(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            self._kill_process_group(proc)
            raise SBOMError(
                f"syft scan exceeded {self.timeout_seconds:.0f}s hard ceiling"
            ) from exc

        if proc.returncode != 0:
            err = (stderr or b"").decode("utf-8", errors="replace").strip()
            raise SBOMError(err or f"syft exited {proc.returncode}")
        return stdout or b""

    @staticmethod
    def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
        """Terminate the Syft process group after timeout."""
        if proc.poll() is not None:
            return
        try:
            if os.name == "posix" and proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def _inject_ai_bom_extensions(self, bom: Bom) -> None:
        """Attach Octagon AI-BOM metadata properties to the CycloneDX document."""
        policy_pack = os.environ.get("OCTAGON_POLICY_PACK", "default")
        model_id = os.environ.get("OCTAGON_MODEL_ID") or os.environ.get("OPENAI_MODEL") or "gpt-4o-mini"
        egress = os.environ.get("OCTAGON_LLM_EGRESS_URL", "")
        props = [
            Property(name="octagon:ai:policy_pack", value=policy_pack),
            Property(name="octagon:ai:guardrails_rails", value="jailbreak,injection_yara,sensitive_output"),
            Property(name="octagon:ai:model_id", value=model_id),
            Property(name="octagon:ai:llm_endpoint", value=egress or "unset"),
            Property(name="octagon:ai:bom_schema", value="octagon.ai-bom.v1"),
        ]
        for prop in props:
            bom.metadata.properties.add(prop)

    def ai_metadata_snapshot(self) -> dict[str, Any]:
        """Return the AI metadata that would be injected (for tests/telemetry)."""
        return {
            "policy_pack": os.environ.get("OCTAGON_POLICY_PACK", "default"),
            "model_id": os.environ.get("OCTAGON_MODEL_ID")
            or os.environ.get("OPENAI_MODEL")
            or "gpt-4o-mini",
            "llm_endpoint": os.environ.get("OCTAGON_LLM_EGRESS_URL", ""),
        }
