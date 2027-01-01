#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PORT="${E2E_PORT:-18411}"
DATA_DIR="${E2E_DATA_DIR:-$(mktemp -d /tmp/84n-e2e-XXXXXX)}"
STATE_FILE="${E2E_STATE_FILE:-$DATA_DIR/state.json}"
API_BIN="${E84N_API_BIN:-$ROOT/engine/target/debug/e84n-api}"
LOG_FILE="${E2E_LOG_FILE:-$DATA_DIR/engine.log}"

if [ "${E2E_SKIP_BUILD:-0}" != "1" ] && [ ! -x "$API_BIN" ]; then
  echo "[e2e] building engine..."
  cargo build --manifest-path engine/Cargo.toml -p e84n-api
fi

start_server() {
  E84N_BIND="127.0.0.1:${PORT}" \
  E84N_DATA_DIR="$DATA_DIR" \
  E84N_BOOTSTRAP_EMAIL="owner@e2e.local" \
  E84N_BOOTSTRAP_PASSWORD="e2e-owner-pass" \
  E84N_JWT_SECRET="e2e-jwt-secret" \
  E84N_MASTER_KEY="e2e-master-key" \
  E84N_EGRESS_ALLOW_DIRECT="true" \
  TERMINAL_ENABLED="true" \
  RUST_LOG="e84n_api=warn" \
  "$API_BIN" >>"$LOG_FILE" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    if ! kill -0 "$SERVER_PID" >/dev/null 2>&1; then
      echo "[e2e] server exited early"; tail -60 "$LOG_FILE"; return 1
    fi
    sleep 0.25
  done
  echo "[e2e] server did not become healthy"; tail -60 "$LOG_FILE"; return 1
}

stop_server() {
  if [ -n "${SERVER_PID:-}" ] && kill -0 "$SERVER_PID" >/dev/null 2>&1; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap 'stop_server' EXIT

echo "[e2e] data dir: $DATA_DIR"
start_server
export E2E_BASE_URL="http://127.0.0.1:${PORT}"
export E2E_STATE_FILE="$STATE_FILE"
export E2E_PHASE="main"
python3 "$ROOT/scripts/e2e_v2.py"
stop_server

echo "[e2e] restarting server for persistence checks..."
start_server
export E2E_PHASE="restart"
python3 "$ROOT/scripts/e2e_v2.py"

echo "[e2e] PASS"
