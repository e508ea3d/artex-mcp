#!/bin/sh
# artex-mcp installer for macOS and Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/e508ea3d/artex-mcp/main/install.sh | sh
#
# Environment:
#   ARTEX_MCP_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   ARTEX_MCP_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#
# Downloads the release archive for this OS/CPU from GitHub Releases, verifies it
# against the release's checksums.txt, and installs the artex-mcp binary.
set -eu

REPO="e508ea3d/artex-mcp"
BASE="${ARTEX_MCP_RELEASE_URL:-https://github.com/$REPO/releases}"
INSTALL_DIR="${ARTEX_MCP_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  *) die "unsupported OS $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m); build from source instead" ;;
esac

tag="${ARTEX_MCP_VERSION:-}"
if [ -z "$tag" ]; then
  # /releases/latest redirects to /releases/tag/<tag>; no API token or rate limit involved.
  url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/latest")" ||
    die "cannot reach $BASE (no release published yet?)"
  tag="${url##*/}"
  [ -n "$tag" ] && [ "$tag" != "latest" ] || die "no release found at $BASE"
fi
version="${tag#v}"
archive="artex-mcp_${version}_${os}_${arch}.tar.gz"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading artex-mcp $tag for $os/$arch..."
curl -fsSL -o "$tmp/$archive" "$BASE/download/$tag/$archive" || die "download failed: $archive"
curl -fsSL -o "$tmp/checksums.txt" "$BASE/download/$tag/checksums.txt" || die "download failed: checksums.txt"

expected="$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")"
[ -n "$expected" ] || die "$archive is not listed in checksums.txt"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$archive" | awk '{ print $1 }')"
else
  actual="$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')"
fi
[ "$expected" = "$actual" ] || die "checksum mismatch for $archive"

tar -xzf "$tmp/$archive" -C "$tmp" artex-mcp
mkdir -p "$INSTALL_DIR"
mv -f "$tmp/artex-mcp" "$INSTALL_DIR/artex-mcp"
chmod 755 "$INSTALL_DIR/artex-mcp"
if [ "$os" = darwin ]; then
  xattr -d com.apple.quarantine "$INSTALL_DIR/artex-mcp" 2>/dev/null || true
fi

bin="$INSTALL_DIR/artex-mcp"
say "Installed $("$bin" version) to $bin"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) say "Note: $INSTALL_DIR is not on your PATH. MCP configs use the absolute path anyway." ;;
esac
say ""
say "Next:"
say "  1. Verify:   ARTEX_URL=http://localhost:8787 ARTEX_PASSWORD='...' $bin check"
say "  2. Connect your AI client using the absolute path: $bin"
say "     See https://github.com/$REPO#connect-your-ai-client"
