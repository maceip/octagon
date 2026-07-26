# Octagon Architecture

Octagon is a **ports-and-adapters** control plane that federates four upstream projects into a defensive cybersecurity gym.

## Capability layers

| Layer | Engine | Integration |
|---|---|---|
| L1 Detect-Code | [Open Code Review](https://github.com/alibaba/open-code-review) | Go binary via subprocess adapter |
| L2 Detect-AI-Stack | [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | Docker sidecars via HTTP adapter |
| L3 Defend-Runtime | [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Python SDK / optional server |
| L4 Evaluate-Gym | [VulnGym](https://github.com/Tencent/VulnGym) + AIG jailbreak | Dataset + scoring harness |

## Design rules

1. **Do not rewrite upstreams.** Adapters only.
2. **One ingress.** Clients talk to Octagon API/CLI/MCP; AIG stays private.
3. **One finding schema.** All adapters normalize into `octagon.core.schema.Finding` and can export SARIF.
4. **Fail closed** for runtime defense when `OCTAGON_STRICT_RAILS=true`.

## Package map

```
src/octagon/
  core/        schema, settings, SARIF, redaction
  adapters/    ocr, aig, guardrails, vulngym
  api/         FastAPI gateway + API-key auth
  cli/         `octagon` Typer CLI
  gym/         workouts + VulnGym runner
  mcp/         JSON-RPC tool server (stdio)
```

## Deploy profiles

- `deploy/docker-compose.laptop.yml` — API only; AIG optional overlay
- `deploy/docker-compose.aig.yml` — localhost-bound AIG for labs
- `deploy/docker-compose.cloud.yml` — AIG internal-only + optional Caddy edge

See [security-model.md](./security-model.md) for threat controls.
