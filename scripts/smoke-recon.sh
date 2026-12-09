#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/engine"
cargo test -p e84n-core --lib
cargo check -p e84n-api
echo "SMOKE: catalog loads"
cargo run -p e84n-api --quiet >/tmp/84n-smoke.log 2>&1 & PID=$!
sleep 2
kill $PID >/dev/null 2>&1 || true
if grep -q "loaded catalog" /tmp/84n-smoke.log; then echo "catalog load OK"; else echo "catalog load not confirmed"; tail -n 40 /tmp/84n-smoke.log; exit 1; fi
