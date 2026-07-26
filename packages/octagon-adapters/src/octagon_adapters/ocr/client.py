"""Asynchronous Open Code Review subprocess client."""

from __future__ import annotations

import asyncio
import os
import signal
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from octagon_core.attestation import AttestationEngine
from octagon_core.schema import Finding
from octagon_core.storage import ArtifactStore, ObstoreArtifactStore

from octagon_adapters.ocr.normalize import normalize_ocr_output, parse_ocr_json_bytes


class OCRError(RuntimeError):
    """Raised when the OCR binary fails or returns invalid output."""


class ExecutionTimeoutError(OCRError):
    """Raised when an OCR scan exceeds the hard execution ceiling."""


class WarrantValidationError(OCRError):
    """Raised when a capability warrant is missing or invalid."""


def _default_ocr_bin() -> Path:
    """Resolve the OCR binary path."""
    override = os.environ.get("OCR_BIN") or os.environ.get("OCTAGON_OCR_BIN")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".octagon" / "bin" / "ocr").resolve()


class OCRClient:
    """Invoke deterministic OCR static scans via isolated subprocesses."""

    def __init__(
        self,
        *,
        ocr_bin: Path | None = None,
        artifact_store: ArtifactStore | None = None,
        attestation: AttestationEngine | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        """Create a client.

        Args:
            ocr_bin: Path to the ``ocr`` binary.
            artifact_store: Destination for streamed raw OCR output.
            attestation: Engine used to validate capability warrants.
            timeout_seconds: Hard scan ceiling (default 60s).
        """
        self.ocr_bin = ocr_bin or _default_ocr_bin()
        self.artifact_store = artifact_store or ObstoreArtifactStore.from_env()
        self.attestation = attestation or AttestationEngine()
        self.timeout_seconds = timeout_seconds

    def _validate_warrant(
        self,
        warrant: dict[str, Any],
        public_key: bytes,
        worktree_dir: Path,
    ) -> None:
        """Validate an ephemeral tamayo capability warrant before FS reads."""
        ok = self.attestation.validate_capability_warrant(
            warrant,
            public_key,
            required_path=str(worktree_dir),
        )
        if not ok:
            raise WarrantValidationError("invalid or expired tamayo capability warrant")
        if int(warrant.get("max_llm_token_budget", 0)) != 0:
            raise WarrantValidationError("Phase 1B static scans require max_llm_token_budget=0")

    async def scan(
        self,
        worktree_dir: Path,
        *,
        job_id: str,
        repo_url: str,
        commit: str,
        warrant: dict[str, Any],
        public_key: bytes,
        path: str | None = None,
    ) -> list[Finding]:
        """Run ``ocr scan`` against a worktree and return normalized findings.

        Streams raw scanner stdout to ArtifactStore. OCR's CLI flag for JSON is
        ``--format json`` (mapped from the Phase 1B ``--output json`` intent).
        """
        worktree = worktree_dir.resolve()
        self._validate_warrant(warrant, public_key, worktree)
        if not self.ocr_bin.is_file():
            raise OCRError(f"ocr binary not found: {self.ocr_bin}")

        cmd = [
            str(self.ocr_bin),
            "scan",
            "--repo",
            str(worktree),
            "--format",
            "json",
            "--audience",
            "agent",
            "--no-plan",
            "--no-summary",
            "--no-dedup",
        ]
        if path:
            cmd.extend(["--path", path])

        artifact_key = f"jobs/{job_id}/ocr-raw.json"
        await self._run_scan_stream_to_store(cmd, cwd=worktree, artifact_key=artifact_key)

        raw_bytes = b"".join(self.artifact_store.stream_read(artifact_key))
        try:
            raw_json = parse_ocr_json_bytes(raw_bytes)
        except (ValueError, UnicodeError) as exc:
            raise OCRError(f"invalid OCR JSON output: {exc}") from exc

        return normalize_ocr_output(
            raw_json,
            repo_url=repo_url,
            commit=commit,
            raw_artifact_uri=artifact_key,
        )

    async def _run_scan_stream_to_store(
        self,
        cmd: list[str],
        *,
        cwd: Path,
        artifact_key: str,
    ) -> None:
        """Execute OCR in an isolated process group and stream stdout to storage."""
        preexec = os.setsid if os.name == "posix" else None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(cwd),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={
                    **os.environ,
                    "OCR_DISABLE_LLM": os.environ.get("OCR_DISABLE_LLM", "1"),
                },
                preexec_fn=preexec,
            )
        except OSError as exc:
            raise OCRError(f"failed to start ocr: {exc}") from exc

        assert proc.stdout is not None

        async def _pump() -> tuple[bytes, int]:
            stdout = proc.stdout
            if stdout is None:
                raise OCRError("ocr stdout pipe was not created")
            # Stream stdout directly into ArtifactStore without retaining the full log.
            if isinstance(self.artifact_store, ObstoreArtifactStore):
                import obstore as obs

                writer = obs.open_writer(self.artifact_store.raw_store, artifact_key)
                try:
                    while True:
                        chunk = await stdout.read(65536)
                        if not chunk:
                            break
                        writer.write(chunk)
                finally:
                    writer.close()
            else:
                buf: list[bytes] = []
                while True:
                    chunk = await stdout.read(65536)
                    if not chunk:
                        break
                    buf.append(chunk)

                def _iter() -> Iterator[bytes]:
                    yield from buf

                self.artifact_store.stream_write(artifact_key, _iter())

            stderr = b""
            if proc.stderr is not None:
                stderr = await proc.stderr.read()
            code = await proc.wait()
            return stderr, int(code)

        try:
            stderr, returncode = await asyncio.wait_for(_pump(), timeout=self.timeout_seconds)
        except TimeoutError as exc:
            await self._kill_process_group(proc)
            raise ExecutionTimeoutError(
                f"ocr scan exceeded {self.timeout_seconds:.0f}s hard ceiling"
            ) from exc

        if returncode != 0:
            err = stderr.decode("utf-8", errors="replace").strip()
            raise OCRError(err or f"ocr exited {returncode}")

    async def _kill_process_group(self, proc: asyncio.subprocess.Process) -> None:
        """Terminate the OCR process group after a timeout."""
        if proc.returncode is not None:
            return
        try:
            if os.name == "posix" and proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except TimeoutError:
            pass
