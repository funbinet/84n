#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${E84N_DATA_DIR:-/app/data}"
mkdir -p "$DATA_DIR/db" "$DATA_DIR/reports" "$DATA_DIR/artifacts" "$DATA_DIR/logs" "$DATA_DIR/exports" "$DATA_DIR/tmp"

echo "84N engine starting"
echo "bind=${E84N_BIND:-0.0.0.0:8411}"
echo "data_dir=$DATA_DIR"

exec "$@"
