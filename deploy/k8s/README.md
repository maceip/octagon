# Kubernetes

Compose remains the primary cloud path for v1. A Helm skeleton lives at `deploy/k8s/helm/octagon/`:

- `octagon-api` Deployment + Service
- values knobs for AIG enablement (default off)
- expects Secret `octagon-secrets` with key `api_keys`

```bash
kubectl create secret generic octagon-secrets --from-literal=api_keys='change-me'
helm upgrade --install octagon ./deploy/k8s/helm/octagon
```

Do **not** expose AIG Services via Ingress. Keep them ClusterIP-only and dial from `octagon-api`.
