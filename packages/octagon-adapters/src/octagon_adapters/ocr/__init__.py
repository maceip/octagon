"""Open Code Review adapter package."""

from __future__ import annotations

from octagon_adapters.ocr.client import ExecutionTimeoutError, OCRClient, OCRError
from octagon_adapters.ocr.normalize import deduplicate_findings, normalize_ocr_output
from octagon_adapters.ocr.worktree import GitWorktreeManager

__all__ = [
    "ExecutionTimeoutError",
    "GitWorktreeManager",
    "OCRClient",
    "OCRError",
    "deduplicate_findings",
    "normalize_ocr_output",
]
