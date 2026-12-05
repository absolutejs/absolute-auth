#!/usr/bin/env bash
# Installs the pinned Bun (scripts/ops/bun-runtime.env) into a directory and
# prints that directory, for PATH. A copy already there is reused only if it
# reports the pinned version; a download is used only if its SHA-256 matches
# the pin, so neither a cache nor the network is trusted.
#   bash scripts/ops/install-bun-runtime.sh [dir]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=bun-runtime.env
source "$here/bun-runtime.env"
dir="${1:-$HOME/.cache/absolutejs/bun-runtime/$BUN_RUNTIME_VERSION}"

if [[ -x "$dir/bun" ]] && [[ "$("$dir/bun" --version)" == "$BUN_RUNTIME_VERSION" ]]; then
  echo "$dir"
  exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/bun.zip" "$BUN_RUNTIME_URL"
actual="$(sha256sum "$work/bun.zip" | cut -c1-64)"
if [[ "$actual" != "$BUN_RUNTIME_SHA256" ]]; then
  echo "Bun runtime checksum mismatch: expected $BUN_RUNTIME_SHA256, got $actual" >&2
  exit 1
fi
unzip -q "$work/bun.zip" -d "$work"
mkdir -p "$dir"
install -m 0755 "$work"/bun-*/bun "$dir/bun"
ln -sf bun "$dir/bunx"
reported="$("$dir/bun" --version)"
if [[ "$reported" != "$BUN_RUNTIME_VERSION" ]]; then
  echo "Installed Bun reports $reported, expected $BUN_RUNTIME_VERSION" >&2
  exit 1
fi
echo "$dir"
