#!/bin/sh
# Test-only features must not be on in a release build. release.yml builds
# `--workspace --release` (resolver 2), so dev-dependency features stay off; this
# fails if a normal edge turns one on, or if a release script names one.
set -eu
fail=0
features='test-support|test-util'
tree=$(cargo tree --workspace -e features,no-dev --prefix none)
if hits=$(printf '%s\n' "$tree" | grep -E "^lodeline-[a-z-]+ feature \"($features)\""); then
  echo "test-only feature on a normal edge:" >&2
  printf '%s\n' "$hits" | sort -u >&2
  fail=1
fi
if hits=$(grep -nE "$features" .github/workflows/release.yml packaging/build.sh); then
  echo "release build names a test-only feature:" >&2
  printf '%s\n' "$hits" >&2
  fail=1
fi
[ "$fail" -eq 0 ] && echo "release feature check: ok"
exit "$fail"
