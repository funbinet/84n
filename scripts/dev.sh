#!/usr/bin/env bash
set -euo pipefail
echo "84N dev: run engine and ui separately"
echo "Engine: (cd engine && E84N_BIND=127.0.0.1:8411 cargo run -p e84n-api)"
echo "UI:     (cd ui && npm install && npm run dev)"
