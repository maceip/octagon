#!/usr/bin/env bash
# Phase 0 bootstrap: local dirs + pinned OCR/Syft binaries with SHA256 verify.
set -euo pipefail

OCTAGON_HOME="${OCTAGON_HOME:-$HOME/.octagon}"
BIN_DIR="$OCTAGON_HOME/bin"
DATA_DIR="$OCTAGON_HOME/data"
ARTIFACTS_DIR="$OCTAGON_HOME/artifacts"

OCR_VERSION="${OCR_VERSION:-v1.7.7}"
SYFT_VERSION="${SYFT_VERSION:-1.49.0}"

# Hardcoded SHA256 pins (release assets). Update when bumping versions.
declare -A OCR_SHA256=(
  [linux-amd64]=8ba1031bfb1246daa96ffb06790d9288cf6f5a8ab16966bd4feb8f0c99b9c104
  [linux-arm64]=9ec3b8b5821a2d067250372b20367f8a631a0fcea115e5021397cf521562debf
  [darwin-amd64]=e4bf27fe5bcbe400bc36401ed559233839ae34cdbec659f55f4fcda33b50be7f
  [darwin-arm64]=c4bc41351eb3a357359e5e707481bae7e4143f8db5f296fbc9f1d7a243600bfd
)

declare -A SYFT_SHA256=(
  [linux-amd64]=7aa2f03ee92739cf643279ba3990548b9925d4e22cae13f46831ee62821147fe
  [linux-arm64]=c7c32de183c32368de197edba75e8dba7632915f7761bacd55149a9ca7fe0fa4
  [darwin-amd64]=a18ba5c48a4e75d0d87cae7b36b93bdfc04ddd5ea69b87bec9f7cd9431a8cdb9
  [darwin-arm64]=4d137302fb3e049cb1b124b1cbd840a77280dc9f50a45a5a4389250a2228b3cb
)

die() { echo "ERROR: $*" >&2; exit 1; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    die "sha256sum or shasum is required"
  fi
}

detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$os" in
    linux|darwin) ;;
    *) die "unsupported OS: $os (need linux or darwin)" ;;
  esac
  case "$arch" in
    x86_64|amd64) arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) die "unsupported architecture: $arch" ;;
  esac
  echo "${os}-${arch}"
}

verify_sha256() {
  local path="$1" expected="$2"
  local got
  got="$(sha256_file "$path")"
  [[ "$got" == "$(echo "$expected" | tr '[:upper:]' '[:lower:]')" ]] \
    || die "SHA256 mismatch for $path (got $got, want $expected)"
}

install_ocr() {
  local plat="$1"
  local asset="opencodereview-${plat}"
  local url="https://github.com/alibaba/open-code-review/releases/download/${OCR_VERSION}/${asset}"
  local expected="${OCR_SHA256[$plat]:-}"
  [[ -n "$expected" ]] || die "no hardcoded OCR SHA256 for platform $plat"

  echo "==> Downloading OCR ${OCR_VERSION} (${plat})"
  local tmp
  tmp="$(mktemp)"
  curl -fsSL -o "$tmp" "$url" || die "OCR download failed: $url"
  verify_sha256 "$tmp" "$expected"
  install -m 0755 "$tmp" "$BIN_DIR/ocr"
  rm -f "$tmp"
  echo "installed $BIN_DIR/ocr"
}

install_syft() {
  local plat="$1"
  local os="${plat%-*}"
  local arch="${plat#*-}"
  local archive="syft_${SYFT_VERSION}_${os}_${arch}.tar.gz"
  local url="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${archive}"
  local expected="${SYFT_SHA256[$plat]:-}"
  [[ -n "$expected" ]] || die "no hardcoded Syft SHA256 for platform $plat"

  echo "==> Downloading Syft v${SYFT_VERSION} (${plat})"
  local tmpdir tmp
  tmpdir="$(mktemp -d)"
  tmp="$tmpdir/$archive"
  curl -fsSL -o "$tmp" "$url" || die "Syft download failed: $url"
  verify_sha256 "$tmp" "$expected"
  tar -xzf "$tmp" -C "$tmpdir" syft
  [[ -f "$tmpdir/syft" ]] || die "syft binary missing from archive"
  install -m 0755 "$tmpdir/syft" "$BIN_DIR/syft"
  rm -rf "$tmpdir"
  echo "installed $BIN_DIR/syft"
}

main() {
  echo "==> Creating Octagon local directories under $OCTAGON_HOME"
  mkdir -p "$BIN_DIR" "$DATA_DIR" "$ARTIFACTS_DIR"

  local plat
  plat="$(detect_platform)"
  echo "==> Platform: $plat"

  install_ocr "$plat"
  install_syft "$plat"

  echo "==> Bootstrap complete"
  echo "    BIN_DIR=$BIN_DIR"
  echo "    DATA_DIR=$DATA_DIR"
  echo "    ARTIFACTS_DIR=$ARTIFACTS_DIR"
  "$BIN_DIR/ocr" version 2>/dev/null || "$BIN_DIR/ocr" --help >/dev/null
  "$BIN_DIR/syft" version
}

main "$@"
