"""Bare-mirror git worktree management for OCR job isolation."""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from pathlib import Path


class GitWorktreeError(RuntimeError):
    """Raised when mirror or worktree operations fail."""


class GitWorktreeManager:
    """Maintain read-only bare mirrors and ephemeral ``git worktree`` checkouts."""

    def __init__(self, mirrors_dir: Path | None = None) -> None:
        """Create a manager.

        Args:
            mirrors_dir: Bare mirror cache root (default ``~/.octagon/data/mirrors``).
        """
        if mirrors_dir is None:
            mirrors_dir = Path.home() / ".octagon" / "data" / "mirrors"
        self.mirrors_dir = mirrors_dir.expanduser().resolve()
        self.mirrors_dir.mkdir(parents=True, exist_ok=True)
        self._active: dict[str, tuple[Path, Path]] = {}

    @staticmethod
    def _mirror_name(repo_url: str) -> str:
        """Derive a stable filesystem-safe mirror directory name."""
        cleaned = repo_url.strip().rstrip("/")
        for prefix in ("https://", "http://", "git@", "ssh://"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
        return cleaned.replace(":", "/").replace("/", "_").replace(".git", "")

    def mirror_path(self, repo_url: str) -> Path:
        """Return the bare mirror path for ``repo_url``."""
        return self.mirrors_dir / f"{self._mirror_name(repo_url)}.git"

    async def _run_git(self, *args: str, cwd: Path | None = None) -> str:
        """Run a git subprocess and return stdout text."""
        proc = await asyncio.create_subprocess_exec(
            "git",
            *args,
            cwd=str(cwd) if cwd else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            err = stderr.decode("utf-8", errors="replace").strip()
            raise GitWorktreeError(err or f"git {' '.join(args)} failed")
        return stdout.decode("utf-8", errors="replace")

    async def ensure_mirror(self, repo_url: str, *, commit: str | None = None) -> Path:
        """Ensure a bare mirror exists and optionally contains ``commit``.

        For remote URLs, bootstraps a bare repo and fetches only the requested
        commit (depth=1) when provided. Per-job isolation always uses
        ``git worktree add`` — never a full working-tree clone.

        Args:
            repo_url: Remote repository URL or local path.
            commit: Optional commit to ensure is present in the mirror.

        Returns:
            Path to the bare mirror repository.
        """
        mirror = self.mirror_path(repo_url)
        local = Path(repo_url)
        if local.exists():
            src = str(local.resolve())
            if mirror.exists():
                await self._run_git("fetch", "--all", "--prune", cwd=mirror)
            else:
                mirror.parent.mkdir(parents=True, exist_ok=True)
                await self._run_git("clone", "--mirror", src, str(mirror))
            return mirror

        mirror.parent.mkdir(parents=True, exist_ok=True)
        if not mirror.exists():
            await self._run_git("init", "--bare", str(mirror))
            await self._run_git("remote", "add", "origin", repo_url, cwd=mirror)
        if commit:
            # Fetch only the needed commit object for the worktree.
            try:
                await self._run_git("fetch", "--depth", "1", "origin", commit, cwd=mirror)
            except GitWorktreeError:
                # Some hosts reject raw SHA fetches; fall back to a shallow tip fetch.
                await self._run_git("fetch", "--depth", "1", "origin", "HEAD", cwd=mirror)
                await self._run_git("fetch", "origin", commit, cwd=mirror)
        else:
            await self._run_git("fetch", "--all", "--prune", cwd=mirror)
        return mirror

    async def add_worktree(
        self,
        repo_url: str,
        commit: str,
        *,
        job_id: str,
        scratch_root: Path | None = None,
    ) -> Path:
        """Create an ephemeral worktree checkout at ``commit``.

        Args:
            repo_url: Remote URL or local path for the mirror source.
            commit: Commit SHA or ref to check out.
            job_id: Job identifier used for bookkeeping/cleanup.
            scratch_root: Optional scratch parent (prefers tmpfs when available).

        Returns:
            Absolute path to the worktree directory.
        """
        mirror = await self.ensure_mirror(repo_url, commit=commit)
        if scratch_root is None:
            for candidate in (Path("/dev/shm"), Path(tempfile.gettempdir())):
                if candidate.exists() and os.access(candidate, os.W_OK):
                    scratch_root = candidate / "octagon-worktrees"
                    break
            assert scratch_root is not None
        scratch_root.mkdir(parents=True, exist_ok=True)
        worktree = Path(tempfile.mkdtemp(prefix=f"wt-{job_id}-", dir=str(scratch_root)))
        # Remove empty dir so git worktree add can create it.
        worktree.rmdir()
        await self._run_git("worktree", "add", "--force", "--detach", str(worktree), commit, cwd=mirror)
        self._active[job_id] = (mirror, worktree)
        return worktree.resolve()

    async def cleanup(self, job_id: str) -> None:
        """Force-remove the worktree registered for ``job_id``."""
        entry = self._active.pop(job_id, None)
        if entry is None:
            return
        mirror, worktree = entry
        try:
            await self._run_git("worktree", "remove", "--force", str(worktree), cwd=mirror)
        except GitWorktreeError:
            if worktree.exists():
                shutil.rmtree(worktree, ignore_errors=True)
            try:
                await self._run_git("worktree", "prune", cwd=mirror)
            except GitWorktreeError:
                pass
