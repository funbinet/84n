#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${E84N_DATA_DIR:-/app/data}"
REPORT_DIR="${E84N_REPORT_DIR:-$DATA_DIR/reports}"
mkdir -p "$DATA_DIR/db" "$DATA_DIR/reports" "$DATA_DIR/artifacts" "$DATA_DIR/logs" "$DATA_DIR/exports" "$DATA_DIR/tmp" "$DATA_DIR/tools/bin" "$DATA_DIR/tools/manifests" "$DATA_DIR/tools/logs" "$DATA_DIR/secrets"
WL_DIR="${E84N_WORDLISTS_DIR:-/app/wordlists}"
mkdir -p "$WL_DIR"
mkdir -p "$REPORT_DIR"
# Unpack bundled wordlists if present and directory is empty
if [ -f /app/deploy/wordlists.zip ] && [ -z "$(ls -A "$WL_DIR" 2>/dev/null)" ]; then
  echo "unpacking bundled wordlists..."
  unzip -oq /app/deploy/wordlists.zip -d /tmp/84n-wl-unpack
  if [ -d /tmp/84n-wl-unpack/84n-wl ]; then
    cp -a /tmp/84n-wl-unpack/84n-wl/. "$WL_DIR"/
  else
    cp -a /tmp/84n-wl-unpack/. "$WL_DIR"/
  fi
  rm -rf /tmp/84n-wl-unpack
fi

# Ensure tools bin is on PATH for downloaded providers
export PATH="$DATA_DIR/tools/bin:$PATH"

echo "84N engine starting"
echo "bind=${E84N_BIND:-0.0.0.0:8411}"
echo "data_dir=$DATA_DIR"
echo "report_dir=$REPORT_DIR"

exec "$@"
