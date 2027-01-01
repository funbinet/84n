#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export E84N_DATA_DIR="${E84N_DATA_DIR:-$ROOT/data}"
export E84N_WORDLISTS_DIR="${E84N_WORDLISTS_DIR:-$E84N_DATA_DIR/wordlists}"
export E84N_BIND="${E84N_BIND:-127.0.0.1:8411}"

mkdir -p "$E84N_DATA_DIR/db" "$E84N_DATA_DIR/reports" "$E84N_DATA_DIR/artifacts" "$E84N_WORDLISTS_DIR"

if [ ! -d ui/dist ]; then
  echo "[84n] building ui..."
  (cd ui && npm ci && npm run build)
fi

export E84N_BOOTSTRAP_EMAIL="${E84N_BOOTSTRAP_EMAIL:-owner@84n.local}"
export E84N_BOOTSTRAP_PASSWORD="${E84N_BOOTSTRAP_PASSWORD:-84n-local-dev}"

echo "[84n] building engine..."
(cd engine && cargo build --release -p e84n-api)

echo "[84n] starting on http://$E84N_BIND"
exec "$ROOT/engine/target/release/e84n-api"
