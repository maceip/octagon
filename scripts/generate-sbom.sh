#!/usr/bin/env bash
# Generate a lightweight CycloneDX-ish SBOM for the Octagon control plane.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/third_party/sbom.json}"
mkdir -p "$(dirname "$OUT")"

python3 - <<PY
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

root = Path("$ROOT")
out = Path("$OUT")

def pip_freeze():
    try:
        raw = subprocess.check_output([sys.executable, "-m", "pip", "freeze"], text=True)
    except Exception as exc:
        return [{"error": str(exc)}]
    comps = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            name, ver = line.split("==", 1)
            comps.append({"type": "library", "name": name, "version": ver, "purl": f"pkg:pypi/{name}@{ver}"})
        else:
            comps.append({"type": "library", "name": line})
    return comps

pins = {}
pins_path = root / "third_party" / "pins.env"
if pins_path.exists():
    for line in pins_path.read_text().splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            pins[k.strip()] = v.strip()

doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "component": {
            "type": "application",
            "name": "octagon",
            "version": "0.1.0",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        "upstream_pins": pins,
        "tools": [{"vendor": "octagon", "name": "generate-sbom.sh"}],
    },
    "components": pip_freeze(),
}
out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
print(f"Wrote {out} ({len(doc['components'])} components)")
PY
