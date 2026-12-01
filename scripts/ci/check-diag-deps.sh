#!/bin/sh
# lodeline-diag promises no network call and no TLS stack (crates/lodeline-diag/src/lib.rs).
# Fail when its normal dependency tree names a TLS, HTTP client or sender crate.
set -eu
tree=$(cargo tree -p lodeline-diag -e normal --prefix none)
banned='^(rustls|reqwest|hyper|native-tls|openssl|lodeline-sender) '
if hits=$(printf '%s\n' "$tree" | grep -E "$banned"); then
  echo "lodeline-diag must not depend on a network or TLS crate:" >&2
  printf '%s\n' "$hits" | sort -u >&2
  exit 1
fi
echo "lodeline-diag dependency ban: ok"
