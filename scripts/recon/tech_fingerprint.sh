#!/usr/bin/env bash
# Capability: recon.tech-fingerprint
# Actions: fingerprint, waf_detect
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_tech-fingerprint"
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

url_arg() {
  local u="${1:-${TARGET:-}}"
  if [[ -z "$u" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then
    u="https://$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" | sed 's/^\*\.//')"
  fi
  echo "$u"
}


waf_detect() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local out="$OUT_DIR/waf_detect.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider wafw00f "$out" "wafw00f -a '${url}' 2>/dev/null || true"
  run_provider nmap_waf "$out" "nmap --script http-waf-detect,http-waf-fingerprint -p 80,443 '$(echo "${url}" | sed -E 's#https?://##; s#/.*##')' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}

fingerprint() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local out="$OUT_DIR/fingerprint.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider whatweb "$out" "whatweb --color=never -a 3 '${url}' 2>/dev/null || true"
  run_provider httpx_tech "$out" "printf '%s\\n' '${url}' | httpx -silent -status-code -title -tech-detect -web-server -cdn -asn 2>/dev/null || true"
  run_provider webanalyze "$out" "printf '%s\\n' '${url}' | webanalyze -silent 2>/dev/null || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/fingerprint.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

ACTION="${1:-}"; case "$ACTION" in
  fingerprint) shift; fingerprint "$@" ;;
  waf_detect) shift; waf_detect "$@" ;;
  *) echo "Usage: $0 {fingerprint|waf_detect} [url]" >&2; exit 1 ;;
esac
