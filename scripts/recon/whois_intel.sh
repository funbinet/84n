#!/usr/bin/env bash
# Capability: recon.whois-intelligence
# Actions: registrant_lookup, rdap_lookup, reverse_whois
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_whois-intelligence"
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


rdap_lookup() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/rdap_lookup.json"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider rdap "$out" "curl -sL --max-time 30 'https://rdap.org/domain/${domain}' 2>/dev/null || true"
  run_provider rdap_arin "$out" "curl -sL --max-time 30 'https://rdap.arin.net/registry/domain/${domain}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/rdap.json" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
reverse_whois() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/reverse_whois.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider whois_registrant "$out" "whois '${domain}' 2>/dev/null | grep -iE 'Registrant|Org|Organization|Registrar|Name Server|Email' | head -120 || true"
  run_provider amass_intel "$out" "amass intel -whois -d '${domain}' 2>/dev/null | head -200 || true"
  cat "$out"; [[ -s "$out" ]]
}

registrant_lookup() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/registrant_lookup.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider whois "$out" "whois '${domain}' 2>/dev/null | grep -iE 'Registrant|Registry|Admin|Tech|Billing|Organization|Org|Name Server|Registrar|Creation Date|Expiry|Updated Date|Email|Phone|Country|State|City' | head -200 || true"
  run_provider whois_full "$out" "whois '${domain}' 2>/dev/null | head -200 || true"
  cp "$out" "${ARTIFACTS_DIR}/whois_registrant.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  registrant_lookup) shift; registrant_lookup "$@" ;;
  rdap_lookup) shift; rdap_lookup "$@" ;;
  reverse_whois) shift; reverse_whois "$@" ;;
  *) echo "Usage: $0 {registrant_lookup|rdap_lookup|reverse_whois} [domain]" >&2; exit 1 ;;
esac
