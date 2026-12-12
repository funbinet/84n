#!/usr/bin/env bash
# Capability: recon.ip-intelligence
# Actions: ip_reputation, geo_asn
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_ip-intelligence"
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


geo_asn() {
  local ip; ip=$(arg1 "${1:-}"); [[ -z "$ip" ]] && { echo "ip required" >&2; return 1; }
  local out="$OUT_DIR/geo_asn.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider whois_ip "$out" "whois '${ip}' 2>/dev/null | grep -iE 'country|org|netname|origin|cidr|descr' | head -120 || true"
  run_provider bgpview "$out" "curl -s --max-time 20 'https://api.bgpview.io/ip/${ip}' 2>/dev/null || true"
  run_provider ip_api "$out" "curl -s --max-time 20 'http://ip-api.com/json/${ip}' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
ip_reputation() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/ip_reputation.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider ipinfo "$out" "curl -s --max-time 20 'https://ipinfo.io/${target}/json' 2>/dev/null || true"
  run_provider bgpview "$out" "curl -s --max-time 20 'https://api.bgpview.io/ip/${target}' 2>/dev/null || true"
  run_provider whois "$out" "whois '${target}' 2>/dev/null | grep -iE 'OrgName|Organization|Country|NetRange|CIDR|origin|descr|abuse' | head -120 || true"
  cp "$out" "${ARTIFACTS_DIR}/ip_intel.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  ip_reputation) shift; ip_reputation "$@" ;;
  geo_asn) shift; geo_asn "$@" ;;
  *) echo "Usage: $0 {ip_reputation|geo_asn} [ip]" >&2; exit 1 ;;
esac
