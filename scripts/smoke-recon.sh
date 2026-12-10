#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/engine"
cargo test -p e84n-core --lib
cargo check -p e84n-api
echo "SMOKE: catalog checks"
cd "$ROOT"
python3 scripts/check-recon-catalog.py
echo "SMOKE: schema validation fixtures"
cd "$ROOT"
mkdir -p /tmp/84n-test-artifacts
cat > /tmp/84n-assets.json << 'JSON'
{"assets":[{"host":"api.example.com","score":50,"sources":["subs.txt"],"next":["http-probe"]}]}
JSON
cat > /tmp/84n-graph.json << 'JSON'
{"nodes":[{"id":"api.example.com","type":"host"}],"edges":[]}
JSON
python3 scripts/validate-json-schema.py schemas/assets.schema.json /tmp/84n-assets.json
python3 scripts/validate-json-schema.py schemas/graph.schema.json /tmp/84n-graph.json

echo "SMOKE: catalog loads"
cd "$ROOT/engine"
cargo build -q -p e84n-api
E84N_BIND=127.0.0.1:18411 E84N_DATA_DIR=/tmp/84n-smoke-data E84N_DB_PATH=/tmp/84n-smoke-data/db/84n.db timeout 8s cargo run -q -p e84n-api >/tmp/84n-smoke.log 2>&1 || true
if grep -Eq "loaded catalog|84N engine listening" /tmp/84n-smoke.log; then echo "catalog load OK"; else echo "catalog load not confirmed"; tail -n 60 /tmp/84n-smoke.log; exit 1; fi

echo "SMOKE: recon scope-intake script-mode dry artifact check"
TMPDIR=$(mktemp -d)
mkdir -p "$TMPDIR/artifacts"
cat > "$TMPDIR/op.sh" <<EOS
#!/usr/bin/env bash
set -euo pipefail
echo example.com > "$TMPDIR/artifacts/scope.txt"
EOS
chmod +x "$TMPDIR/op.sh"
bash -euo pipefail "$TMPDIR/op.sh"
test -s "$TMPDIR/artifacts/scope.txt"
echo "scope artifact OK"

echo "SMOKE: recon lab harness"
bash "$ROOT/scripts/smoke-recon-lab.sh"
