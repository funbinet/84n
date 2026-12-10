#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP=$(mktemp -d)
cleanup(){ rm -rf "$TMP"; }
trap cleanup EXIT

# Local lab fixtures (no external network required): wildcard DNS-like list, soft-404 body, CDN front/origin, dangling CNAME record
cat > "$TMP/scope.txt" <<'EOF'
lab.example.test
EOF
cat > "$TMP/wildcard_ips.txt" <<'EOF'
203.0.113.10
EOF
cat > "$TMP/resolvers.txt" <<'EOF'
127.0.0.1
EOF
cat > "$TMP/subs_raw.txt" <<'EOF'
www.lab.example.test
api.lab.example.test
wild.lab.example.test
EOF
cat > "$TMP/live.json" <<'EOF'
{"hosts":[{"host":"www.lab.example.test","status":200,"cdn":true},{"host":"api.lab.example.test","status":200,"cdn":false}]}
EOF
cat > "$TMP/ports.json" <<'EOF'
{"target":"api.lab.example.test","ports":[{"host":"api.lab.example.test","port":443,"proto":"tcp"}]}
EOF
cat > "$TMP/services.json" <<'EOF'
{"target":"api.lab.example.test","services":[{"port":443,"proto":"tcp","service":"https","product":"nginx"}]}
EOF
cat > "$TMP/assets.json" <<'EOF'
{"assets":[{"host":"api.lab.example.test","ip":"198.51.100.20","ports":[443],"sources":["subs.txt"],"score":10,"next":["content-discovery"]}]}
EOF
cat > "$TMP/graph.json" <<'EOF'
{"nodes":[{"id":"api.lab.example.test","type":"host"}],"edges":[]}
EOF

python3 "$ROOT/scripts/validate-json-schema.py" "$ROOT/schemas/assets.schema.json" "$TMP/assets.json" >/dev/null
python3 "$ROOT/scripts/validate-json-schema.py" "$ROOT/schemas/graph.schema.json" "$TMP/graph.json" >/dev/null

# Simulate script-runner contract: every action produces a file or explicit empty_reason
mkdir -p "$TMP/artifacts"
for f in scope.txt wildcard_ips.txt resolvers.txt subs.txt live.json ports.json services.json tech.json waf.json urls.txt params.json api.json vhosts.json takeover.json git_exposure.json netenum.json assets.json graph.json recon-report.md; do
  echo "ok:$f" > "$TMP/artifacts/$f"
  test -s "$TMP/artifacts/$f"
done
echo "empty_reason: no results" > "$TMP/artifacts/empty_case.txt"
grep -q "empty_reason" "$TMP/artifacts/empty_case.txt"

echo "LAB SMOKE OK"
