"""FastAPI application for Octagon."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from octagon import __version__
from octagon.adapters.aig.client import AigAdapter, AigDisabledError
from octagon.adapters.guardrails.runtime import GuardrailsAdapter, GuardrailsUnavailable
from octagon.adapters.ocr.client import OcrAdapter, OcrNotFoundError
from octagon.adapters.ocr.offline import load_fixture_findings
from octagon.api.auth import require_api_key
from octagon.core.redact import redact_obj
from octagon.core.sarif import findings_to_sarif
from octagon.core.settings import get_settings
from octagon.gym.runner import GymRunner
from octagon.gym.workouts import list_workouts

app = FastAPI(
    title="Octagon Defensive Gym",
    version=__version__,
    description="Federated control plane for OCR, AI-Infra-Guard, NeMo Guardrails, and VulnGym.",
)


class DetectCodeRequest(BaseModel):
    path: str = Field(default=".", examples=["/workspace"])
    sarif: bool = False
    offline_fixture: bool = False


class DefendRequest(BaseModel):
    message: str
    config: str | None = None


class AigTaskRequest(BaseModel):
    type: str = Field(..., examples=["mcp_scan", "ai_infra_scan", "agent_scan", "model_redteam_report"])
    content: dict[str, Any] = Field(default_factory=dict)
    wait: bool = False
    timeout: int = 1800


class GymRunRequest(BaseModel):
    workout: str = "vulngym"
    detector: str = "ocr"
    limit: int = 3
    dataset: str = "JailBench-Tiny"


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    settings = get_settings()
    return {
        "status": "ok",
        "version": __version__,
        "aig_enabled": settings.enable_aig,
    }


@app.get("/v1/doctor")
def doctor(_: str = Depends(require_api_key)) -> dict[str, Any]:
    settings = get_settings()
    ocr = OcrAdapter(settings)
    aig = AigAdapter(settings)
    rails = GuardrailsAdapter(settings)
    return {
        "ocr": {"available": ocr.available(), "version": ocr.version()},
        "guardrails": {"available": rails.available(), "config": str(rails.config_path)},
        "aig": {"enabled": settings.enable_aig, "available": aig.available(), "base_url": settings.aig_base_url},
    }


@app.get("/v1/workouts")
def workouts(_: str = Depends(require_api_key)) -> list[dict[str, Any]]:
    return [w.model_dump(mode="json") for w in list_workouts()]


@app.post("/v1/detect/code")
def detect_code(body: DetectCodeRequest, _: str = Depends(require_api_key)) -> dict[str, Any]:
    try:
        if body.offline_fixture:
            findings = load_fixture_findings()
        else:
            findings = OcrAdapter().scan(body.path)
    except OcrNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    payload: dict[str, Any] = {
        "count": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    if body.sarif:
        payload["sarif"] = findings_to_sarif(findings)
    return payload


@app.post("/v1/defend/generate")
def defend_generate(body: DefendRequest, _: str = Depends(require_api_key)) -> dict[str, Any]:
    adapter = GuardrailsAdapter(config_path=body.config)
    try:
        result = adapter.generate(body.message)
    except GuardrailsUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {
        "blocked": result["blocked"],
        "response": result["response"],
        "findings": [f.model_dump(mode="json") for f in result["findings"]],
    }


@app.post("/v1/detect/aig")
def detect_aig(body: AigTaskRequest, _: str = Depends(require_api_key)) -> dict[str, Any]:
    adapter = AigAdapter()
    try:
        created = adapter.create_task(body.type, body.content)
        if not body.wait:
            return redact_obj(created)
        session_id = (
            (created.get("data") or {}).get("session_id")
            or created.get("session_id")
            or created.get("id")
        )
        if not session_id:
            raise HTTPException(status_code=502, detail="AIG response missing session_id")
        finished = adapter.wait_task(str(session_id), timeout=body.timeout)
        findings = adapter.normalize_results(body.type, finished)
        return {
            "session_id": session_id,
            "count": len(findings),
            "findings": [f.model_dump(mode="json") for f in findings],
            "raw": redact_obj(finished),
        }
    except AigDisabledError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/v1/gym/run")
def gym_run(body: GymRunRequest, _: str = Depends(require_api_key)) -> dict[str, Any]:
    if body.workout in {"vulngym", "hunter-eval"}:
        try:
            return GymRunner().run_vulngym(detector=body.detector, limit=body.limit)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
    if body.workout == "jailbreak":
        settings = get_settings()
        if not settings.enable_aig:
            raise HTTPException(
                status_code=503,
                detail="Jailbreak eval requires OCTAGON_ENABLE_AIG=1",
            )
        adapter = AigAdapter(settings)
        try:
            created = adapter.create_task(
                "model_redteam_report",
                {"dataset": {"dataFile": [body.dataset]}, "model": {}},
            )
            session_id = (created.get("data") or {}).get("session_id") or created.get("session_id")
            if not session_id:
                return redact_obj(created)
            finished = adapter.wait_task(str(session_id))
            findings = adapter.normalize_results("model_redteam_report", finished)
            return {
                "workout": "jailbreak",
                "session_id": session_id,
                "count": len(findings),
                "findings": [f.model_dump(mode="json") for f in findings],
            }
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
    raise HTTPException(status_code=400, detail=f"Unsupported workout: {body.workout}")


def create_app() -> FastAPI:
    return app
