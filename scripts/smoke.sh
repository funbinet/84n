#!/usr/bin/env bash
set -euo pipefail
BASE="${1:-http://localhost:8411}"
curl -fsS "$BASE/healthz"
echo
curl -fsS "$BASE/api/v1/system/info"
echo
