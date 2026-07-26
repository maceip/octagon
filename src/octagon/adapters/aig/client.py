"""AI-Infra-Guard HTTP adapter (optional; gated by OCTAGON_ENABLE_AIG)."""

from __future__ import annotations

import time
from typing import Any

import httpx

from octagon.core.schema import Evidence, Finding, FindingKind, FindingSource, Location, Severity
from octagon.core.settings import Settings, get_settings


class AigDisabledError(RuntimeError):
    pass


_KIND_MAP = {
    "mcp_scan": FindingKind.MCP,
    "ai_infra_scan": FindingKind.AI_INFRA,
    "agent_scan": FindingKind.AGENT,
    "model_redteam_report": FindingKind.JAILBREAK,
}


class AigAdapter:
    def __init__(self, settings: Settings | None = None, client: httpx.Client | None = None) -> None:
        self.settings = settings or get_settings()
        self._client = client

    def enabled(self) -> bool:
        return bool(self.settings.enable_aig)

    def available(self) -> bool:
        if not self.enabled():
            return False
        try:
            return self.health()
        except Exception:
            return False

    def _http(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(base_url=self.settings.aig_base_url.rstrip("/"), timeout=60.0)

    def health(self) -> bool:
        if not self.enabled():
            return False
        owns = self._client is None
        client = self._http()
        try:
            resp = client.get("/")
            return resp.status_code < 500
        finally:
            if owns:
                client.close()

    def create_task(self, task_type: str, content: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled():
            raise AigDisabledError(
                "AI-Infra-Guard is disabled. Set OCTAGON_ENABLE_AIG=1 and run the AIG compose profile."
            )
        owns = self._client is None
        client = self._http()
        try:
            resp = client.post("/api/v1/app/taskapi/tasks", json={"type": task_type, "content": content})
            resp.raise_for_status()
            return resp.json()
        finally:
            if owns:
                client.close()

    def wait_task(self, session_id: str, *, timeout: int = 1800, interval: float = 2.0) -> dict[str, Any]:
        if not self.enabled():
            raise AigDisabledError("AI-Infra-Guard is disabled.")
        owns = self._client is None
        client = self._http()
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                resp = client.get(f"/api/v1/app/taskapi/tasks/{session_id}")
                if resp.status_code == 404:
                    # Some AIG builds use alternate detail endpoints; return last create payload shape.
                    time.sleep(interval)
                    continue
                resp.raise_for_status()
                data = resp.json()
                status = str(data.get("data", {}).get("status") or data.get("status") or "").lower()
                if status in {"done", "finished", "success", "completed", "failed", "error"}:
                    return data
                time.sleep(interval)
            raise TimeoutError(f"AIG task {session_id} timed out after {timeout}s")
        finally:
            if owns:
                client.close()

    def normalize_results(self, task_type: str, payload: dict[str, Any]) -> list[Finding]:
        kind = _KIND_MAP.get(task_type, FindingKind.OTHER)
        findings: list[Finding] = []
        data = payload.get("data", payload)
        items = (
            data.get("results")
            or data.get("vulns")
            or data.get("issues")
            or data.get("items")
            or data.get("report")
            or []
        )
        if isinstance(items, dict):
            items = items.get("items") or items.get("vulnerabilities") or [items]
        if not isinstance(items, list):
            items = [data] if data else []

        for item in items:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or item.get("name") or item.get("vuln_id") or f"AIG {task_type} finding")
            description = str(item.get("description") or item.get("detail") or item.get("message") or "")
            severity = str(item.get("severity") or item.get("level") or "unknown").lower()
            sev = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
                "info": Severity.INFO,
            }.get(severity, Severity.UNKNOWN)
            path = item.get("file") or item.get("path")
            line = item.get("line") or item.get("start_line")
            findings.append(
                Finding(
                    source=FindingSource.AIG,
                    kind=kind,
                    severity=sev,
                    title=title,
                    description=description,
                    location=Location(
                        path=str(path) if path else None,
                        start_line=int(line) if line else None,
                    ),
                    evidence=Evidence(
                        rule_id=str(item.get("rule_id") or item.get("vuln_id") or task_type),
                        raw=item,
                    ),
                    tags=["aig", task_type],
                )
            )
        if not findings and payload:
            findings.append(
                Finding(
                    source=FindingSource.AIG,
                    kind=kind,
                    severity=Severity.INFO,
                    title=f"AIG {task_type} completed",
                    description="Task finished; see evidence.raw for provider payload.",
                    evidence=Evidence(rule_id=task_type, raw=payload),
                    tags=["aig", task_type, "raw-payload"],
                )
            )
        return findings
