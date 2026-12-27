#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Verified offline/online installer for the Rail CLI.
# Always verifies the downloaded binary against SHA256SUMS.txt before install.
# There is no flag or environment variable to skip checksum verification.

set -euo pipefail

VERSION="0.2.0"
INSTALL_DIR="${HOME:-/tmp}/.local/bin"
BASE_URL=""
RELEASE_DIR=""
ASSET=""
SUMS_FILE=""

usage() {
  cat <<'EOF'
usage: install.sh [--version V] [--install-dir DIR] [--release-dir DIR] [--base-url URL]

  --version V       release version without leading v (default: 0.2.0)
  --install-dir DIR destination directory for the rail binary (default: ~/.local/bin)
  --release-dir DIR local directory containing rail binaries and SHA256SUMS.txt
  --base-url URL    https:// or file:// release base URL (default: GitHub release)

Checksums are mandatory. The installer never disables verification.
EOF
}

die() {
  echo "install.sh: $*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      VERSION="${2#v}"
      shift 2
      ;;
    --install-dir)
      [ "$#" -ge 2 ] || die "--install-dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --release-dir)
      [ "$#" -ge 2 ] || die "--release-dir requires a value"
      RELEASE_DIR="$2"
      shift 2
      ;;
    --base-url)
      [ "$#" -ge 2 ] || die "--base-url requires a value"
      BASE_URL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

case "$VERSION" in
  ''|*[!0-9A-Za-z._-]*) die "invalid version: $VERSION" ;;
esac
[ -n "$INSTALL_DIR" ] || die "install directory is empty"
if [ -n "$RELEASE_DIR" ] && [ -n "$BASE_URL" ]; then
  die "--release-dir and --base-url are mutually exclusive"
fi

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in
  linux) os="linux" ;;
  darwin) os="darwin" ;;
  mingw*|msys*|cygwin*) os="windows" ;;
  *) die "unsupported operating system: $os" ;;
esac
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) die "unsupported architecture: $arch" ;;
esac

ASSET="rail_${VERSION}_${os}_${arch}"
if [ "$os" = "windows" ]; then
  ASSET="${ASSET}.exe"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rail-install.XXXXXX")"
cleanup() {
  rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if [ -n "$RELEASE_DIR" ]; then
  [ -d "$RELEASE_DIR" ] || die "release directory not found: $RELEASE_DIR"
  SOURCE_DIR="$RELEASE_DIR"
  BINARY_SRC="$SOURCE_DIR/$ASSET"
  SUMS_FILE="$SOURCE_DIR/SHA256SUMS.txt"
  [ -f "$BINARY_SRC" ] || die "release asset not found: $ASSET"
  [ -f "$SUMS_FILE" ] || die "SHA256SUMS.txt is required; refusing to install without verification"
else
  if [ -z "$BASE_URL" ]; then
    BASE_URL="https://github.com/rail-fabric/rail/releases/download/v${VERSION}"
  fi
  case "$BASE_URL" in
    https://*) ;;
    file://*)
      local_path="${BASE_URL#file://}"
      [ -d "$local_path" ] || die "file URL directory not found"
      BINARY_SRC="$local_path/$ASSET"
      SUMS_FILE="$local_path/SHA256SUMS.txt"
      [ -f "$BINARY_SRC" ] || die "release asset not found: $ASSET"
      [ -f "$SUMS_FILE" ] || die "SHA256SUMS.txt is required; refusing to install without verification"
      ;;
    *)
      die "insecure or unsupported base URL; use https:// or file://"
      ;;
  esac
  if [ -z "${BINARY_SRC:-}" ]; then
    command -v curl >/dev/null 2>&1 || die "curl is required for https downloads"
    BINARY_SRC="$WORK/$ASSET"
    SUMS_FILE="$WORK/SHA256SUMS.txt"
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      "$BASE_URL/$ASSET" -o "$BINARY_SRC" || die "download failed for $ASSET"
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      "$BASE_URL/SHA256SUMS.txt" -o "$SUMS_FILE" || die "download failed for SHA256SUMS.txt"
  fi
fi

# Extract exactly one well-formed checksum line for the requested asset.
entry_count=0
expected=""
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  case "$line" in
    ''|'#'*) continue ;;
  esac
  hash_part="${line%%[[:space:]]*}"
  rest="${line#"$hash_part"}"
  name_part="${rest#"${rest%%[![:space:]]*}"}"
  name_part="${name_part#\*}"
  case "$hash_part" in
    *[!0-9a-fA-F]*) die "malformed checksum line in SHA256SUMS.txt" ;;
  esac
  [ "${#hash_part}" -eq 64 ] || die "malformed checksum line in SHA256SUMS.txt"
  if [ "$name_part" = "$ASSET" ]; then
    entry_count=$((entry_count + 1))
    expected="$(printf '%s' "$hash_part" | tr '[:upper:]' '[:lower:]')"
  fi
done < "$SUMS_FILE"
[ "$entry_count" -eq 1 ] || die "SHA256SUMS.txt must contain exactly one entry for $ASSET (found $entry_count)"
case "$expected" in
  *[!0-9a-f]*) die "invalid checksum" ;;
esac
[ "$expected" != "0000000000000000000000000000000000000000000000000000000000000000" ] || die "refusing zero checksum"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    die "no sha256 tool found (need sha256sum, shasum, or openssl)"
  fi
}
actual="$(sha256_of "$BINARY_SRC" | tr '[:upper:]' '[:lower:]')"
[ "$actual" = "$expected" ] || die "checksum mismatch for $ASSET (expected $expected, got $actual)"

TARGET_NAME="rail"
if [ "$os" = "windows" ]; then
  TARGET_NAME="rail.exe"
fi
mkdir -p "$INSTALL_DIR"
tmp_target="$(mktemp "$INSTALL_DIR/.rail-install.XXXXXX")"
cp "$BINARY_SRC" "$tmp_target"
chmod 0755 "$tmp_target"
mv -f "$tmp_target" "$INSTALL_DIR/$TARGET_NAME"
echo "installed $INSTALL_DIR/$TARGET_NAME"
echo "version $VERSION"
echo "sha256 $actual"
