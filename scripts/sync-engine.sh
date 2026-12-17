#!/usr/bin/env bash
# Copies the crash-test engine from the UserB monorepo (where it's developed) into src/engine.
# In the public repository the engine already lives in src/engine, so this does nothing.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
src="$here/../../packages/runner/src"
[ -f "$src/url-check.ts" ] || exit 0
mkdir -p "$here/src/engine"
for f in url-check.ts url-extra.ts secrets.ts; do cp "$src/$f" "$here/src/engine/$f"; done
