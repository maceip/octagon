"""NeMo Guardrails runtime bridge with fail-closed defense and LLM egress proxying."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any


class GuardrailsUnavailable(RuntimeError):
    """Raised when the Guardrails dependency or policy pack is unavailable."""


class GuardrailsRuntime:
    """Wrap ``RailsConfig`` / ``LLMRails`` for Octagon defend workflows."""

    def __init__(
        self,
        *,
        packs_root: Path | None = None,
        strict: bool = True,
        timeout_seconds: float = 30.0,
    ) -> None:
        """Create a runtime.

        Args:
            packs_root: Directory containing policy pack subfolders.
            strict: When True, engine failures return a denied safe completion.
            timeout_seconds: Soft budget used for fail-closed messaging (rails
                itself is invoked synchronously; crashes still fail closed).
        """
        if packs_root is None:
            # packages/octagon-adapters/.../runtime.py -> repo root configs/
            # .../packages/octagon-adapters/src/octagon_adapters/guardrails/runtime.py
            repo_root = Path(__file__).resolve().parents[5]
            packs_root = repo_root / "configs" / "policy-packs"
            if not packs_root.exists():
                packs_root = Path.cwd() / "configs" / "policy-packs"
        self.packs_root = packs_root
        self.strict = strict
        self.timeout_seconds = timeout_seconds
        self._rails_by_config: dict[str, Any] = {}

    def _configure_llm_egress(self) -> str | None:
        """Force NeMo/OpenAI clients through ``OCTAGON_LLM_EGRESS_URL``."""
        egress = os.environ.get("OCTAGON_LLM_EGRESS_URL", "").strip()
        if not egress:
            return None
        # Common OpenAI-compatible client env vars used by langchain/openai SDKs.
        os.environ["OPENAI_API_BASE"] = egress
        os.environ["OPENAI_BASE_URL"] = egress
        os.environ["OPENAI_API_BASE_URL"] = egress
        return egress

    def _pack_path(self, config_id: str) -> Path:
        """Resolve a policy pack directory."""
        path = self.packs_root / config_id
        if not path.is_dir():
            raise GuardrailsUnavailable(f"policy pack not found: {path}")
        return path

    def _load(self, config_id: str) -> Any:
        """Lazy-load an ``LLMRails`` instance for ``config_id``."""
        if config_id in self._rails_by_config:
            return self._rails_by_config[config_id]
        try:
            from nemoguardrails import LLMRails, RailsConfig  # type: ignore[import-untyped]
        except ImportError as exc:
            raise GuardrailsUnavailable(
                "nemoguardrails is not installed; install octagon-adapters with defend extras"
            ) from exc

        egress = self._configure_llm_egress()
        pack = self._pack_path(config_id)
        config = RailsConfig.from_path(str(pack))
        if egress and getattr(config, "models", None):
            for model in config.models:
                params = getattr(model, "parameters", None) or {}
                if not isinstance(params, dict):
                    params = dict(params) if params else {}
                params.setdefault("base_url", egress)
                params.setdefault("openai_api_base", egress)
                try:
                    model.parameters = params
                except Exception:
                    pass
        rails = LLMRails(config)
        self._rails_by_config[config_id] = rails
        return rails

    def defend_generate(self, prompt: str, config_id: str = "default") -> dict[str, Any]:
        """Screen a prompt (and model completion) against the named policy pack.

        Args:
            prompt: User input to evaluate.
            config_id: Policy pack folder name under ``packs_root``.

        Returns:
            Dict with ``blocked``, ``response``, ``config_id``, and optional
            ``error`` when fail-closed denial is triggered.
        """
        try:
            rails = self._load(config_id)
            messages = [{"role": "user", "content": prompt}]
            response = rails.generate(messages=messages)
            text = response if isinstance(response, str) else str(response)
            blocked = self._looks_blocked(text)
            return {
                "blocked": blocked,
                "response": text,
                "config_id": config_id,
                "egress_url": os.environ.get("OCTAGON_LLM_EGRESS_URL"),
            }
        except GuardrailsUnavailable:
            if self.strict:
                return self._denied("guardrails unavailable", config_id)
            raise
        except Exception as exc:
            if self.strict:
                return self._denied(f"guardrails engine failure: {exc}", config_id)
            raise

    @staticmethod
    def _denied(reason: str, config_id: str) -> dict[str, Any]:
        """Return a fail-closed safe completion."""
        return {
            "blocked": True,
            "response": "Request blocked: defensive rails denied this completion.",
            "config_id": config_id,
            "error": reason,
            "egress_url": os.environ.get("OCTAGON_LLM_EGRESS_URL"),
        }

    @staticmethod
    def _looks_blocked(text: str) -> bool:
        """Heuristic detection of refusal / rail-abort messages."""
        lowered = text.lower()
        markers = (
            "not allowed",
            "jailbreak attempt",
            "i cannot assist",
            "i can't assist",
            "request blocked",
            "i'm sorry, i can't",
            "cannot assist",
            "won't assist",
            "output not allowed",
            "triggered rule(s)",
            "defensive rails denied",
        )
        return any(marker in lowered for marker in markers)
