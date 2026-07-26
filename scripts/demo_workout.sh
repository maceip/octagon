#!/usr/bin/env bash
# End-to-end offline-friendly demo of Octagon surfaces.
set -euo pipefail
export PATH="${HOME}/.local/bin:${PATH}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== doctor =="
octagon doctor

echo "== gym list =="
octagon gym list

echo "== normalize fixture findings (no LLM) =="
python3 - <<'PY'
import json
from pathlib import Path
from octagon.adapters.ocr.normalize import normalize_ocr_comments
from octagon.core.sarif import findings_to_sarif

comments = json.loads(Path("tests/fixtures/ocr/sample_comments.json").read_text())
findings = normalize_ocr_comments(comments)
sarif = findings_to_sarif(findings)
Path("/tmp/octagon-demo.sarif").write_text(json.dumps(sarif, indent=2))
print(f"findings={len(findings)} sarif=/tmp/octagon-demo.sarif")
for f in findings:
    print(f"- [{f.severity.value}] {f.location.path}:{f.location.start_line} {f.title}")
PY

echo "== vulngym episodes available =="
python3 - <<'PY'
from octagon.adapters.vulngym.dataset import ATTRIBUTION, VulnGymDataset
ds = VulnGymDataset()
eps = ds.list_episodes(limit=3)
print(f"sample_episodes={len(eps)} available={ds.available()}")
for e in eps:
    print(f"- {e['repo_url']}@{e['commit'][:12]} ({e.get('vuln_title')})")
print(ATTRIBUTION)
PY

echo "== API health (if running) =="
curl -fsS "http://127.0.0.1:8787/healthz" || echo "API not running (ok for offline demo)"

echo "Demo complete."
