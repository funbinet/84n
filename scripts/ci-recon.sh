#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
python3 scripts/check-recon-catalog.py
python3 scripts/check-recon-duplicates.py
python3 scripts/validate-json-schema.py schemas/assets.schema.json <(cat <<'JSON'
{"assets":[{"host":"api.example.com","score":50,"sources":["subs.txt"],"next":["http-probe"]}]}
JSON
)
python3 scripts/validate-json-schema.py schemas/graph.schema.json <(cat <<'JSON'
{"nodes":[{"id":"api.example.com","type":"host"}],"edges":[]}
JSON
)
cd "$ROOT/engine"
cargo test -p e84n-core --lib
cargo check -p e84n-api
cd "$ROOT"
npm --prefix ui run build
echo "CI RECON OK"
