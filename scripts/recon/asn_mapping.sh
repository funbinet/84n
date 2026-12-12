#!/usr/bin/env bash
# Capability: recon.asn-mapping
# Actions: asn_lookup, prefix_mapping
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_asn-mapping"
mkdir -p "${OUT_DIR}"
run_provider() {
  local name="$1" clean="$2"; shift 2
  local raw="${clean}.raw"
  local cmd="$*"
  local tmp; tmp=$(mktemp)
  echo "[${name}] running" >&2
  {
    echo "### PROVIDER: ${name}"
    echo "### CMD: ${cmd}"
  } >> "$raw"
  set +e
  bash -lc "$cmd" >"$tmp" 2>"${tmp}.err"
  local ec=$?
  set -e
  if [[ -s "$tmp" ]]; then
    cat "$tmp" >> "$raw"
    cat "$tmp" >> "$clean"
  fi
  if [[ -s "${tmp}.err" ]]; then
    cat "${tmp}.err" >> "${raw}.stderr"
  fi
  echo >> "$raw"
  echo "### END PROVIDER: ${name} (exit=${ec})" >> "$raw"
  echo >> "$raw"
  if [[ $ec -eq 0 ]]; then
    echo "[${name}] OK" >&2
  else
    echo "[${name}] FAILED (exit ${ec})" >&2
    echo "${name}" >> "${clean}.provider_failures"
  fi
  rm -f "$tmp" "${tmp}.err"
  return 0
}

domain_arg() {
  local d="${1:-${TARGET:-}}"
  if [[ -z "$d" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then
    d=$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" | sed 's/^\*\.//')
  fi
  echo "$d"
}


prefix_mapping() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/prefix_mapping.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider bgpview "$out" "ip=$(dig +short A '${domain}' 2>/dev/null | head -n1); [ -n \"\$ip\" ] && curl -s --max-time 30 \"https://api.bgpview.io/ip/$ip\" 2>/dev/null || true"
  run_provider asnmap_org "$out" "echo '${domain}' | asnmap -silent -org 2>/dev/null || true"
  run_provider whois_cidr "$out" "ip=$(dig +short A '${domain}' 2>/dev/null | head -n1); [ -n \"\$ip\" ] && whois \"\$ip\" 2>/dev/null | grep -iE 'CIDR|NetRange|origin|route' | head -80 || true"
  cp "$out" "${ARTIFACTS_DIR}/prefixes.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

asn_lookup() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/asn_lookup.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider asnmap "$out" "echo '${target}' | asnmap -silent 2>/dev/null || true"
  run_provider bgpview "$out" "ip=$(dig +short A '${target}' 2>/dev/null | head -n1); [ -n \"\$ip\" ] && curl -s --max-time 30 \"https://api.bgpview.io/ip/$ip\" 2>/dev/null || true"
  run_provider whois_asn "$out" "ip=$(dig +short A '${target}' 2>/dev/null | head -n1); [ -n \"\$ip\" ] && whois \"\$ip\" 2>/dev/null | grep -iE 'origin|OriginAS|ASName|OrgName|CIDR|NetRange|Country' | head -120 || true"
  cp "$out" "${ARTIFACTS_DIR}/asn.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  asn_lookup) shift; asn_lookup "$@" ;;
  prefix_mapping) shift; prefix_mapping "$@" ;;
  *) echo "Usage: $0 {asn_lookup|prefix_mapping} [domain]" >&2; exit 1 ;;
esac
