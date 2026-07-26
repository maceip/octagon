# Octagon Workouts

| ID | Layer | Command |
|---|---|---|
| code-review-gate | L1 | `octagon detect code --path . --sarif-out out.sarif` |
| ai-stack-audit | L2 | `OCTAGON_ENABLE_AIG=1 octagon detect mcp <url>` |
| runtime-shield | L3 | `octagon defend chat "..."` |
| hunter-eval | L4 | `octagon gym run vulngym --limit 3` |
| jailbreak-eval | L4 | AIG `model_redteam_report` via `/v1/detect/aig` |

Offline demo without LLM credentials:

```bash
./scripts/demo_workout.sh
```

VulnGym attribution must remain visible in hunter-eval reports:

> VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym
