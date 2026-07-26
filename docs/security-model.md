# Octagon Security Model

## Trust boundaries

- **Public / shared network**: only Octagon API (preferably behind TLS reverse proxy).
- **Internal docker network**: AI-Infra-Guard webserver + privileged agent, optional Guardrails server.
- **Ephemeral workspaces**: OCR scans and VulnGym checkouts.

## Critical upstream constraints

### AI-Infra-Guard has no authentication

Upstream documents that A.I.G must not be exposed on public networks. Octagon enforces:

- Cloud compose publishes **no host port** for AIG (`profiles: [aig]` + internal network only).
- Laptop AIG overlay binds `127.0.0.1:8088` only.
- All external callers must present `X-API-Key` to Octagon.

### Privileged AIG agent

The AIG agent container may require `SYS_ADMIN` and `seccomp:unconfined`. Treat hosts running it as high-risk lab nodes. Disable with `OCTAGON_ENABLE_AIG=0` (default).

## Control requirements

| Control | Mechanism |
|---|---|
| AuthN | API keys (`OCTAGON_API_KEYS`) |
| Secret hygiene | `.env` not committed; `octagon.core.redact` |
| Supply chain | Pin OCR/AIG/Guardrails; prefer OCR attestations via `gh attestation verify` |
| Runtime fail-closed | `OCTAGON_STRICT_RAILS=true` |
| Audit | Job metadata under `~/.octagon/results` |
| Egress | Operator-managed allowlists for LLM endpoints and scan targets |

## Safe defaults

- AIG disabled on laptop bootstrap
- API listens on `127.0.0.1` for local CLI-driven use unless Compose publishes it
- Sample fixture app is intentionally vulnerable — never deploy it

## Reporting

Follow responsible disclosure for Octagon itself via GitHub security advisories on this repository.
