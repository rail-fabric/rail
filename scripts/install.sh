#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Verified offline/online installer for the Rail CLI.
# Always verifies the downloaded artifact against SHA256SUMS.txt before install.
# There is no flag or environment variable to skip checksum verification.

set -euo pipefail

VERSION="0.2.3"
INSTALL_DIR="${HOME:-/tmp}/.local/bin"
BASE_URL=""
RELEASE_DIR=""
ASSET=""
SUMS_FILE=""
LOCAL_DIR=""
REMOTE_URL=""
ENTRY_COUNT=0
EXPECTED=""

usage() {
  cat <<'EOF'
usage: install.sh [--version V] [--install-dir DIR] [--release-dir DIR] [--base-url URL]

  --version V       release version without leading v (default: 0.2.3)
  --install-dir DIR destination directory for the rail binary (default: ~/.local/bin)
  --release-dir DIR local directory containing rail assets and SHA256SUMS.txt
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

# Release assets: POSIX targets are raw binaries; Windows targets are .zip
# archives containing rail.exe. Legacy raw .exe assets are still accepted when
# SHA256SUMS.txt has no .zip entry.
if [ "$os" = "windows" ]; then
  ASSET="rail_${VERSION}_windows_${arch}.zip"
else
  ASSET="rail_${VERSION}_${os}_${arch}"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rail-install.XXXXXX")"
cleanup() {
  rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

download() {
  url="$1"
  out="$2"
  case "$url" in
    http://127.0.0.1*|http://localhost*|http://\[::1\]*)
      # Loopback HTTP is permitted only for local mock release-server tests.
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$out" || return 1
      elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$out" "$url" || return 1
      else
        die "curl or wget is required for downloads"
      fi
      ;;
    *)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "$url" -o "$out" || return 1
      elif command -v wget >/dev/null 2>&1; then
        wget --https-only -q -O "$out" "$url" || return 1
      else
        die "curl or wget is required for https downloads"
      fi
      ;;
  esac
}

if [ -n "$RELEASE_DIR" ]; then
  [ -d "$RELEASE_DIR" ] || die "release directory not found: $RELEASE_DIR"
  LOCAL_DIR="$RELEASE_DIR"
  SUMS_FILE="$LOCAL_DIR/SHA256SUMS.txt"
elif [ -n "$BASE_URL" ]; then
  case "$BASE_URL" in
    https://*) REMOTE_URL="${BASE_URL%/}" ;;
    http://127.0.0.1*|http://localhost*|http://\[::1\]*)
      # Loopback HTTP is permitted only for local mock release-server tests.
      REMOTE_URL="${BASE_URL%/}"
      ;;
    file://*)
      LOCAL_DIR="${BASE_URL#file://}"
      [ -d "$LOCAL_DIR" ] || die "file URL directory not found"
      SUMS_FILE="$LOCAL_DIR/SHA256SUMS.txt"
      ;;
    *)
      die "insecure or unsupported base URL; use https:// or file://"
      ;;
  esac
else
  REMOTE_URL="https://github.com/rail-fabric/rail/releases/download/v${VERSION}"
fi

if [ -z "$SUMS_FILE" ]; then
  SUMS_FILE="$WORK/SHA256SUMS.txt"
  download "$REMOTE_URL/SHA256SUMS.txt" "$SUMS_FILE" || die "download failed for SHA256SUMS.txt"
fi
[ -f "$SUMS_FILE" ] || die "SHA256SUMS.txt is required; refusing to install without verification"

# Extract exactly one well-formed checksum line for the requested asset.
scan_sums_for() {
  want="$1"
  ENTRY_COUNT=0
  EXPECTED=""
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
    [ -n "$name_part" ] || die "malformed checksum line in SHA256SUMS.txt"
    if [ "$name_part" = "$want" ]; then
      ENTRY_COUNT=$((ENTRY_COUNT + 1))
      EXPECTED="$(printf '%s' "$hash_part" | tr '[:upper:]' '[:lower:]')"
    fi
  done < "$SUMS_FILE"
}

scan_sums_for "$ASSET"
if [ "$os" = "windows" ] && [ "$ENTRY_COUNT" -eq 0 ]; then
  case "$ASSET" in
    *.zip)
      legacy_asset="${ASSET%.zip}.exe"
      scan_sums_for "$legacy_asset"
      if [ "$ENTRY_COUNT" -eq 1 ]; then
        ASSET="$legacy_asset"
      fi
      ;;
  esac
fi
[ "$ENTRY_COUNT" -eq 1 ] || die "SHA256SUMS.txt must contain exactly one entry for $ASSET (found $ENTRY_COUNT)"
case "$EXPECTED" in
  *[!0-9a-f]*) die "invalid checksum" ;;
esac
[ "$EXPECTED" != "0000000000000000000000000000000000000000000000000000000000000000" ] || die "refusing zero checksum"

if [ -n "$LOCAL_DIR" ]; then
  BINARY_SRC="$LOCAL_DIR/$ASSET"
  [ -f "$BINARY_SRC" ] || die "release asset not found: $ASSET"
else
  BINARY_SRC="$WORK/$ASSET"
  download "$REMOTE_URL/$ASSET" "$BINARY_SRC" || die "download failed for $ASSET"
fi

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
actual="$(sha256_of "$BINARY_SRC" | sed 's/\\//g' | tr -d '\r' | tr '[:upper:]' '[:lower:]')"
[ "$actual" = "$EXPECTED" ] || die "checksum mismatch for $ASSET (expected $EXPECTED, got $actual)"

TARGET_NAME="rail"
if [ "$os" = "windows" ]; then
  TARGET_NAME="rail.exe"
fi

# Windows release archives contain rail.exe. Extract only that member from the
# verified archive; never trust arbitrary paths inside the archive.
BIN_TO_INSTALL="$BINARY_SRC"
case "$ASSET" in
  *.zip)
    extract_dir="$WORK/extract"
    mkdir -p "$extract_dir"
    if command -v unzip >/dev/null 2>&1; then
      unzip -p "$BINARY_SRC" rail.exe > "$extract_dir/rail.exe" 2>/dev/null || rm -f "$extract_dir/rail.exe"
    fi
    if [ ! -s "$extract_dir/rail.exe" ] && command -v tar >/dev/null 2>&1; then
      rm -f "$extract_dir/rail.exe"
      tar -xf "$BINARY_SRC" -C "$extract_dir" rail.exe >/dev/null 2>&1 || true
    fi
    if [ ! -s "$extract_dir/rail.exe" ] && command -v python3 >/dev/null 2>&1; then
      python3 - "$BINARY_SRC" "$extract_dir/rail.exe" <<'PY' >/dev/null 2>&1 || true
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    names = [n for n in zf.namelist() if n.replace("\\", "/") == "rail.exe"]
    if len(names) != 1:
        raise SystemExit(1)
    with zf.open(names[0]) as src, open(sys.argv[2], "wb") as dst:
        dst.write(src.read())
PY
    fi
    if [ ! -s "$extract_dir/rail.exe" ] && command -v powershell.exe >/dev/null 2>&1; then
      ps_zip="$(printf '%s' "$BINARY_SRC" | sed "s/'/''/g")"
      ps_dir="$(printf '%s' "$extract_dir" | sed "s/'/''/g")"
      powershell.exe -NoProfile -NonInteractive -Command "Expand-Archive -LiteralPath '$ps_zip' -DestinationPath '$ps_dir' -Force" >/dev/null 2>&1 || true
    fi
    [ -s "$extract_dir/rail.exe" ] || die "cannot extract rail.exe from $ASSET (need unzip, tar, python3, or PowerShell)"
    BIN_TO_INSTALL="$extract_dir/rail.exe"
    ;;
esac

mkdir -p "$INSTALL_DIR"
tmp_target="$(mktemp "$INSTALL_DIR/.rail-install.XXXXXX")"
cp "$BIN_TO_INSTALL" "$tmp_target"
chmod 0755 "$tmp_target"
mv -f "$tmp_target" "$INSTALL_DIR/$TARGET_NAME"
echo "installed $INSTALL_DIR/$TARGET_NAME"
echo "version $VERSION"
echo "sha256 $actual"

path_contains_dir() {
  dir="$1"
  clean="${dir%/}"
  [ -n "$clean" ] || clean="/"
  case ":$PATH:" in
    *":$clean:"*) return 0 ;;
  esac
  if command -v cygpath >/dev/null 2>&1; then
    unix_dir="$(cygpath -u "$clean" 2>/dev/null || true)"
    win_dir="$(cygpath -w "$clean" 2>/dev/null || true)"
    old_ifs="$IFS"
    IFS=':'
    for entry in $PATH; do
      [ -n "$entry" ] || continue
      entry_clean="${entry%/}"
      [ -n "$entry_clean" ] || entry_clean="/"
      if [ "$entry_clean" = "$clean" ] || { [ -n "$unix_dir" ] && [ "$entry_clean" = "$unix_dir" ]; }; then
        IFS="$old_ifs"
        return 0
      fi
      if [ -n "$win_dir" ]; then
        entry_win="$(cygpath -w "$entry_clean" 2>/dev/null || true)"
        if [ -n "$entry_win" ] && [ "$(printf '%s' "$entry_win" | tr '[:upper:]' '[:lower:]')" = "$(printf '%s' "$win_dir" | tr '[:upper:]' '[:lower:]')" ]; then
          IFS="$old_ifs"
          return 0
        fi
      fi
    done
    IFS="$old_ifs"
  fi
  return 1
}

if ! path_contains_dir "$INSTALL_DIR"; then
  posix_dir="$INSTALL_DIR"
  win_dir="$INSTALL_DIR"
  if [ "$INSTALL_DIR" = "${HOME:-}/.local/bin" ]; then
    posix_dir='$HOME/.local/bin'
    win_dir='$env:USERPROFILE\.local\bin'
  fi
  echo "install.sh: warning: $INSTALL_DIR is not on PATH" >&2
  echo "Add Rail to PATH, then open a new shell:" >&2
  echo "  POSIX shells (bash/zsh):" >&2
  echo "    export PATH=\"$posix_dir:\$PATH\"" >&2
  echo "    # persist: echo 'export PATH=\"$posix_dir:\$PATH\"' >> ~/.bashrc" >&2
  echo "  Windows PowerShell:" >&2
  echo "    \$env:Path = \"$win_dir;\$env:Path\"" >&2
  echo "    [Environment]::SetEnvironmentVariable(\"Path\", \"$win_dir;\" + [Environment]::GetEnvironmentVariable(\"Path\",\"User\"), \"User\")" >&2
fi
