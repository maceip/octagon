#!/usr/bin/env bash
# Fetch / pin VulnGym data for Octagon gym workouts.
set -euo pipefail

DEST="${VULNGYM_DATA_DIR:-$HOME/.octagon/data/vulngym}"
DEST="${DEST/#\~/$HOME}"
PIN_REF="${VULNGYM_REF:-main}"
REPO_URL="${VULNGYM_REPO:-https://github.com/Tencent/VulnGym.git}"

mkdir -p "$(dirname "$DEST")"

if [[ -d "$DEST/.git" ]]; then
  echo "Updating VulnGym at $DEST (ref=$PIN_REF)"
  git -C "$DEST" fetch --depth 1 origin "$PIN_REF"
  git -C "$DEST" checkout FETCH_HEAD
else
  echo "Cloning VulnGym into $DEST"
  rm -rf "$DEST"
  git clone --depth 1 --branch "$PIN_REF" "$REPO_URL" "$DEST" 2>/dev/null \
    || git clone --depth 1 "$REPO_URL" "$DEST"
fi

if [[ ! -f "$DEST/data/entries.jsonl" ]]; then
  echo "ERROR: entries.jsonl missing after fetch" >&2
  exit 1
fi

echo "VulnGym ready: $DEST/data/entries.jsonl"
echo "Attribution: VulnGym © 2026 Tencent, CC-BY-4.0 — https://github.com/Tencent/VulnGym"
