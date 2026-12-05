#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# The shared publisher may bootstrap an older Bun. Use the same verified
# native-checking runtime as CI before executing this package's release gates.
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  export PATH="$(bash scripts/install-bun-runtime.sh):$PATH"
fi
bun run typecheck
bun run typecheck:credentials
bun run lint
bun run test
bun run build
bun run check:guide
bun run verify-package
bunx --no-install absolute-changelog check
