#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${E84N_DATA_DIR:-/app/data}"
REPORT_DIR="${E84N_REPORT_DIR:-$DATA_DIR/reports}"
mkdir -p "$DATA_DIR/db" "$DATA_DIR/reports" "$DATA_DIR/artifacts" "$DATA_DIR/logs" "$DATA_DIR/exports" "$DATA_DIR/tmp" "$DATA_DIR/tools/bin" "$DATA_DIR/tools/manifests" "$DATA_DIR/tools/logs" "$DATA_DIR/secrets"
mkdir -p "${E84N_WORDLISTS_DIR:-/app/wordlists}"
mkdir -p "$REPORT_DIR"

# Ensure tools bin is on PATH for downloaded providers
export PATH="$DATA_DIR/tools/bin:$PATH"

echo "84N engine starting"
echo "bind=${E84N_BIND:-0.0.0.0:8411}"
echo "data_dir=$DATA_DIR"
echo "report_dir=$REPORT_DIR"

exec "$@"
