#!/usr/bin/env bash
# Run from the repository root on a disposable checkout.
set -euo pipefail
out=${1:?unique output directory required}
mkdir -p "$out"
go test -c -tags no_fs_access -o "$out/admin-fixture.test" ./internal/admin
go build -tags no_fs_access -o "$out/catalogue-tool" ./tools/catalogue
node tests/js_strict_parse.cjs
node --test tests/community_ui_test.cjs
root=$PWD
if [ -z "${PLAYWRIGHT_MODULE:-}" ]; then
 for module in "$HOME"/.npm/_npx/*/node_modules/playwright; do
  if [ -d "$module" ]; then export PLAYWRIGHT_MODULE="$module"; break; fi
 done
fi
node community/shield-receipt-ui.cjs
node --test community/shield-labels-ui.cjs
node --test community/integration-ui.cjs
cd community-broker
npm ci --no-audit --no-fund
npm run check
npm test
cd "$root"
node community/shield-journey.mjs "$root/$out/admin-fixture.test" "$root/$out/catalogue-tool" "$root/$out/browser"
