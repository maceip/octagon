#!/usr/bin/env bash
# Fetch VulnGym benchmark JSONL into ~/.octagon/data/vulngym with SHA256 verify.
set -euo pipefail

DEST="${VULNGYM_DATA_DIR:-$HOME/.octagon/data/vulngym}"
DEST="${DEST/#\~/$HOME}"
DATA_DIR="$DEST/data"
# Pin to VulnGym v0.1.4 data revision.
PIN_REF="${VULNGYM_REF:-cd69f7e163e08485ab5496115ae03439cda6e27e}"
BASE_URL="${VULNGYM_BASE_URL:-https://raw.githubusercontent.com/Tencent/VulnGym/${PIN_REF}/data}"

# Hardcoded SHA256 for the pinned revision (do not strip CC-BY-4.0 attribution).
ENTRIES_SHA256="${VULNGYM_ENTRIES_SHA256:-8a0385a987dbad8e573ad06aec1b6b05367dd783b28f3bbf1ce2464aef851bf2}"
REPORTS_SHA256="${VULNGYM_REPORTS_SHA256:-d888554691393d4456bb36547ed18d12801ff54004e7d1edacc0205c21beadf9}"

die() { echo "ERROR: $*" >&2; exit 1; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    die "sha256sum or shasum required"
  fi
}

verify_sha256() {
  local path="$1" expected="$2"
  local got
  got="$(sha256_file "$path")"
  [[ "$got" == "$(echo "$expected" | tr '[:upper:]' '[:lower:]')" ]] \
    || die "SHA256 mismatch for $path (got $got, want $expected)"
}

mkdir -p "$DATA_DIR"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "==> Fetching VulnGym data (ref=$PIN_REF) into $DATA_DIR"
curl -fsSL -o "$tmp/entries.jsonl" "$BASE_URL/entries.jsonl" \
  || die "failed to download entries.jsonl"
curl -fsSL -o "$tmp/reports.jsonl" "$BASE_URL/reports.jsonl" \
  || die "failed to download reports.jsonl"

verify_sha256 "$tmp/entries.jsonl" "$ENTRIES_SHA256"
verify_sha256 "$tmp/reports.jsonl" "$REPORTS_SHA256"

install -m 0644 "$tmp/entries.jsonl" "$DATA_DIR/entries.jsonl"
install -m 0644 "$tmp/reports.jsonl" "$DATA_DIR/reports.jsonl"

cat >"$DEST/ATTRIBUTION.txt" <<'EOF'
VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym
Dataset used by Octagon for curriculum/scoring only; not relicensed.
EOF

echo "VulnGym ready:"
echo "  $DATA_DIR/entries.jsonl"
echo "  $DATA_DIR/reports.jsonl"
echo "Attribution: VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym"
