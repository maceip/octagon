"""Offline OCR fixture detector for CI / demos without LLM credentials."""

from __future__ import annotations

import json
from pathlib import Path

from octagon.adapters.ocr.normalize import normalize_ocr_comments
from octagon.core.schema import Finding

_PKG_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample_comments.json"
_REPO_FIXTURE = Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "ocr" / "sample_comments.json"
DEFAULT_FIXTURE = _PKG_FIXTURE if _PKG_FIXTURE.is_file() else _REPO_FIXTURE


def load_fixture_findings(
    fixture_path: str | Path | None = None,
    *,
    repo_url: str | None = None,
    commit: str | None = None,
) -> list[Finding]:
    path = Path(fixture_path) if fixture_path else DEFAULT_FIXTURE
    if not path.is_file():
        # Fallback when installed as a wheel without tests/.
        alt = Path.cwd() / "tests" / "fixtures" / "ocr" / "sample_comments.json"
        path = alt if alt.is_file() else path
    payload = json.loads(path.read_text(encoding="utf-8"))
    findings = normalize_ocr_comments(payload, repo_url=repo_url, commit=commit)
    if not findings:
        raise RuntimeError(f"No findings loaded from fixture: {path}")
    return findings
