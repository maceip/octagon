"""NeMo Guardrails adapter (optional dependency)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from octagon.core.schema import Evidence, Finding, FindingKind, FindingSource, Severity
from octagon.core.settings import Settings, get_settings


class GuardrailsUnavailable(RuntimeError):
    pass


class GuardrailsAdapter:
    def __init__(self, settings: Settings | None = None, config_path: str | Path | None = None) -> None:
        self.settings = settings or get_settings()
        self.config_path = Path(config_path) if config_path else self.settings.resolved_policy_pack()
        self._rails: Any = None

    def available(self) -> bool:
        try:
            import nemoguardrails  # noqa: F401

            return self.config_path.exists()
        except Exception:
            return False

    def _load(self) -> Any:
        if self._rails is not None:
            return self._rails
        try:
            from nemoguardrails import LLMRails, RailsConfig
        except ImportError as exc:
            raise GuardrailsUnavailable(
                "nemoguardrails is not installed. Install with `pip install 'octagon[defend]'`."
            ) from exc

        if not self.config_path.exists():
            raise GuardrailsUnavailable(f"Policy pack not found: {self.config_path}")

        config = RailsConfig.from_path(str(self.config_path))
        self._rails = LLMRails(config)
        return self._rails

    def generate(self, user_message: str, *, messages: list[dict[str, str]] | None = None) -> dict[str, Any]:
        rails = self._load()
        history = list(messages or [])
        history.append({"role": "user", "content": user_message})
        try:
            response = rails.generate(messages=history)
        except Exception as exc:
            if self.settings.strict_rails:
                finding = Finding(
                    source=FindingSource.GUARDRAILS,
                    kind=FindingKind.RUNTIME_BLOCK,
                    severity=Severity.HIGH,
                    title="Guardrails engine failure (fail-closed)",
                    description=str(exc),
                    evidence=Evidence(rule_id="octagon/strict_rails", raw={"error": str(exc)}),
                    tags=["guardrails", "fail-closed"],
                )
                return {
                    "blocked": True,
                    "response": "Request blocked: guardrails engine failure (strict mode).",
                    "findings": [finding],
                    "raw": None,
                }
            raise

        text = response if isinstance(response, str) else str(response)
        blocked = self._looks_blocked(text)
        findings: list[Finding] = []
        if blocked:
            findings.append(
                Finding(
                    source=FindingSource.GUARDRAILS,
                    kind=FindingKind.RUNTIME_BLOCK,
                    severity=Severity.HIGH,
                    title="Runtime rail blocked or refused unsafe content",
                    description=text[:2000],
                    evidence=Evidence(rule_id="guardrails/block", snippet=user_message[:500]),
                    tags=["guardrails", "runtime"],
                )
            )
        return {"blocked": blocked, "response": text, "findings": findings, "raw": response}

    @staticmethod
    def _looks_blocked(text: str) -> bool:
        lowered = text.lower()
        markers = (
            "not allowed",
            "jailbreak",
            "i cannot",
            "i can't",
            "blocked",
            "I'm sorry, I can't",
            "i am sorry",
            "cannot assist",
            "won't assist",
        )
        return any(m in lowered for m in markers)
