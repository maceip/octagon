"""Open Code Review subprocess adapter."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from octagon.adapters.ocr.normalize import extract_comments_payload, normalize_ocr_comments
from octagon.core.schema import Finding
from octagon.core.settings import Settings, get_settings


class OcrNotFoundError(RuntimeError):
    pass


class OcrAdapter:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def binary_path(self) -> str | None:
        configured = self.settings.ocr_bin
        if os.path.isabs(configured) and os.path.isfile(configured) and os.access(configured, os.X_OK):
            return configured
        return shutil.which(configured)

    def available(self) -> bool:
        return self.binary_path() is not None

    def version(self) -> str | None:
        binary = self.binary_path()
        if not binary:
            return None
        try:
            proc = subprocess.run(
                [binary, "version"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            out = (proc.stdout or proc.stderr or "").strip()
            return out.splitlines()[0] if out else "unknown"
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    @staticmethod
    def ensure_git_repo(repo: Path) -> None:
        """OCR requires a git repository; initialize a local one if missing."""
        if (repo / ".git").exists():
            return
        subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True, text=True)
        subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True, capture_output=True, text=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.email=octagon@local",
                "-c",
                "user.name=octagon",
                "commit",
                "-m",
                "octagon: bootstrap workspace for ocr",
                "--allow-empty",
            ],
            cwd=str(repo),
            check=False,
            capture_output=True,
            text=True,
        )

    def scan(
        self,
        path: str | Path,
        *,
        extra_args: list[str] | None = None,
        repo_url: str | None = None,
        commit: str | None = None,
        timeout: int = 1800,
    ) -> list[Finding]:
        binary = self.binary_path()
        if not binary:
            raise OcrNotFoundError(
                "Open Code Review binary not found. Install via "
                "`curl -fsSL https://raw.githubusercontent.com/alibaba/open-code-review/main/install.sh | sh` "
                "or set OCR_BIN."
            )

        target = Path(path).expanduser().resolve()
        # OCR expects repo-relative --path values when --repo is set.
        if target.is_file():
            repo = target.parent
            rel = target.name
        else:
            repo = target
            rel = "."
        self.ensure_git_repo(repo)
        cmd = [
            binary,
            "scan",
            "--repo",
            str(repo),
            "--path",
            rel,
            "--format",
            "json",
            "--audience",
            "agent",
        ]
        if extra_args:
            cmd.extend(extra_args)

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=str(repo),
        )
        payload = self._parse_json_output(proc.stdout, proc.stderr)
        comments = extract_comments_payload(payload)
        findings = normalize_ocr_comments(comments, repo_url=repo_url, commit=commit)
        if not findings and proc.returncode != 0:
            raise RuntimeError(
                f"ocr scan failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[:2000]}"
            )
        return findings

    def review(
        self,
        repo_dir: str | Path,
        *,
        from_ref: str | None = None,
        to_ref: str | None = None,
        commit: str | None = None,
        extra_args: list[str] | None = None,
        timeout: int = 1800,
    ) -> list[Finding]:
        binary = self.binary_path()
        if not binary:
            raise OcrNotFoundError("Open Code Review binary not found.")

        repo = Path(repo_dir).expanduser().resolve()
        cmd = [binary, "review", "--format", "json", "--audience", "agent"]
        if from_ref:
            cmd.extend(["--from", from_ref])
        if to_ref:
            cmd.extend(["--to", to_ref])
        if commit:
            cmd.extend(["--commit", commit])
        if extra_args:
            cmd.extend(extra_args)

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=str(repo),
        )
        payload = self._parse_json_output(proc.stdout, proc.stderr)
        comments = extract_comments_payload(payload)
        return normalize_ocr_comments(comments, commit=commit)

    @staticmethod
    def _parse_json_output(stdout: str, stderr: str) -> Any:
        for blob in (stdout, stderr):
            text = (blob or "").strip()
            if not text:
                continue
            # Prefer last JSON object/array in output.
            for candidate in (text, text[text.find("[") :], text[text.find("{") :]):
                if not candidate or candidate[0] not in "[{":
                    continue
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    continue
            # JSONL fallback
            items: list[Any] = []
            for line in text.splitlines():
                line = line.strip()
                if not line or line[0] not in "{[":
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if items:
                return items
        return []
