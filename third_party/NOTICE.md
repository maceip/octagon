# Third-party pins and notices

See root `NOTICE` for license attributions.

Recommended fetch/pin workflow:

```bash
./scripts/pin-upstreams.sh
./scripts/fetch-vulngym.sh
```

Do not vendor full upstream source trees into this repository for v1.
Use release binaries (OCR), container images (AIG), and PyPI packages (NeMo Guardrails).
