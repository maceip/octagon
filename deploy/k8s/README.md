# Kubernetes (phase-2 skeleton)

Compose remains the primary cloud path for v1. A minimal Helm chart can wrap:

- `octagon-api` Deployment + Service + Ingress
- optional `aig-webserver` / `aig-agent` Deployments on an internal NetworkPolicy-denied namespace
- Secret for `OCTAGON_API_KEYS` and LLM credentials

Do **not** expose AIG Services via Ingress. Keep them ClusterIP-only and dial from `octagon-api`.

Suggested next step: generate a Helm chart with `helm create octagon` and port values from `docker-compose.cloud.yml`.
