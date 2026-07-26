"""Built-in Octagon gym workouts."""

from __future__ import annotations

from octagon.core.schema import Workout

WORKOUTS: list[Workout] = [
    Workout(
        id="code-review-gate",
        name="Code Review Gate",
        description="Run Open Code Review (ocr scan/review) and export SARIF findings.",
        layer="L1 Detect-Code",
        requires=["ocr"],
    ),
    Workout(
        id="ai-stack-audit",
        name="AI Stack Audit",
        description="Scan MCP servers, AI infra, or agents via AI-Infra-Guard (optional).",
        layer="L2 Detect-AI-Stack",
        requires=["aig"],
        enabled=True,
    ),
    Workout(
        id="runtime-shield",
        name="Runtime Shield",
        description="Exercise NeMo Guardrails policy packs against unsafe prompts.",
        layer="L3 Defend-Runtime",
        requires=["guardrails"],
    ),
    Workout(
        id="hunter-eval",
        name="Hunter Eval (VulnGym)",
        description="Evaluate detectors against VulnGym project-level vulnerability episodes.",
        layer="L4 Evaluate-Gym",
        requires=["vulngym", "ocr"],
    ),
    Workout(
        id="jailbreak-eval",
        name="Jailbreak Eval",
        description="Run AIG prompt-security / jailbreak evaluation (feature-gated).",
        layer="L4 Evaluate-Gym",
        requires=["aig"],
    ),
]


def list_workouts() -> list[Workout]:
    return list(WORKOUTS)


def get_workout(workout_id: str) -> Workout | None:
    for workout in WORKOUTS:
        if workout.id == workout_id:
            return workout
    return None
