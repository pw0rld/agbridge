#!/usr/bin/env bash
# agbridge installer for Linux, macOS, and Windows Git Bash/MSYS2/Cygwin.
# For native Windows PowerShell, use install.ps1 instead.
#
# Usage:
#   curl -sSL https://github.com/pw0rld/agbridge/raw/main/scripts/install.sh | bash
#
# Installs into ~/bin by default — no sudo, no root needed. Make sure
# ~/bin is on your PATH; the script prints a one-liner to add it if it
# isn't.
#
# Environment overrides:
#   VERSION=v0.1.0-phase-b                pin a specific release (default: latest)
#   INSTALL_DIR=/opt/bin                  install path (default: $HOME/bin)
#   REPO=user/fork                        target a fork (default: pw0rld/agbridge)
#   AGBRIDGE_INSECURE_SKIP_CHECKSUM=1     bypass SHA256SUMS verification (not recommended)
set -euo pipefail

REPO="${REPO:-pw0rld/agbridge}"
VERSION="${VERSION:-}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/bin}"
AGBRIDGE_INSECURE_SKIP_CHECKSUM="${AGBRIDGE_INSECURE_SKIP_CHECKSUM:-0}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
EXE_SUFFIX=""
case "$OS" in
  linux|darwin) ;;
  mingw*|msys*|cygwin*) OS="windows"; EXE_SUFFIX=".exe" ;;
  *) echo "agbridge: unsupported OS: $OS" >&2; exit 1 ;;
esac

ARCH="$(uname -m)"
# Windows may report the emulated shell's architecture via uname.
# On WSL, keep uname's Linux architecture even if Windows env vars exist.
if [ "$OS" = "windows" ]; then
  ARCH="${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-$ARCH}}"
fi
ARCH="$(printf '%s' "$ARCH" | tr '[:upper:]' '[:lower:]')"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "agbridge: unsupported arch: $ARCH" >&2; exit 1 ;;
esac

if [ -z "$VERSION" ]; then
  echo "agbridge: detecting latest release for $REPO …"
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep '"tag_name":' | head -1 | sed -E 's/.*"([^"]+)".*/\1/')"
  if [ -z "$VERSION" ]; then
    echo "agbridge: could not detect latest release; pass VERSION=…" >&2
    exit 1
  fi
fi

BIN="agbridge-${OS}-${ARCH}${EXE_SUFFIX}"
INSTALL_NAME="agbridge${EXE_SUFFIX}"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${BIN}"
SUMS_URL="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS"

TMP="$(mktemp)"
trap 'rm -f "$TMP" "$TMP.sums"' EXIT

echo "agbridge: downloading $URL"
if ! curl -fsSL "$URL" -o "$TMP"; then
  echo "agbridge: download failed" >&2
  exit 1
fi

# Verify SHA-256 checksum strictly (fail-closed unless explicitly bypassed).
if [ "$AGBRIDGE_INSECURE_SKIP_CHECKSUM" = "1" ]; then
  echo "agbridge: WARNING: AGBRIDGE_INSECURE_SKIP_CHECKSUM=1 set; skipping SHA-256 verification!" >&2
else
  if ! curl -fsSL "$SUMS_URL" -o "$TMP.sums"; then
    echo "agbridge: failed to download SHA256SUMS from $SUMS_URL" >&2
    exit 1
  fi
  EXPECTED="$(awk -v bin="$BIN" '$2 == bin || $2 == "*" bin { print tolower($1) }' "$TMP.sums")"
  MATCH_COUNT="$(printf '%s\n' "$EXPECTED" | sed '/^$/d' | wc -l | tr -d ' ')"
  if [ "$MATCH_COUNT" -ne 1 ] || ! printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "agbridge: missing or invalid SHA-256 entry for $BIN in SHA256SUMS" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$TMP" | awk '{print tolower($1)}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "$TMP" | awk '{print tolower($1)}')"
  else
    echo "agbridge: neither sha256sum nor shasum is installed; cannot verify checksum" >&2
    exit 1
  fi
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "agbridge: checksum mismatch for $BIN! expected $EXPECTED got $ACTUAL" >&2
    exit 1
  fi
  echo "agbridge: SHA-256 verified ($ACTUAL)"
fi

mkdir -p "$INSTALL_DIR"
if [ ! -w "$INSTALL_DIR" ]; then
  echo "agbridge: $INSTALL_DIR is not writable" >&2
  echo "agbridge: pick a writable path, e.g. INSTALL_DIR=\$HOME/bin or INSTALL_DIR=/tmp" >&2
  exit 1
fi
install -m 0755 "$TMP" "$INSTALL_DIR/$INSTALL_NAME"

echo "agbridge: installed to $INSTALL_DIR/$INSTALL_NAME"

case ":${PATH}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo
    echo "agbridge: $INSTALL_DIR is not on your PATH. Add this line to your shell rc:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    echo
    ;;
esac

"$INSTALL_DIR/$INSTALL_NAME" --help 2>&1 | head -3 || true
