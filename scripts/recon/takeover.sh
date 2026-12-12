#!/usr/bin/env bash
# Capability: recon.takeover
# Actions: takeover_check, cname_verify
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_takeover"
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


cname_verify() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/cname_verify.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  local subs="${ARTIFACTS_DIR}/subs.txt"
  if [[ -s "$subs" ]]; then
    run_provider dnsx_cname "$out" "cat '${subs}' | dnsx -silent -cname -resp 2>/dev/null || true"
  fi
  run_provider dig_cname "$out" "dig +short CNAME '${domain}' 2>/dev/null | sed 's/^/${domain}\tCNAME\t/' || true"
  run_provider nmap_cname "$out" "nmap --script dns-check-zone -sn '${domain}' 2>/dev/null | head -120 || true"
  cat "$out"; [[ -s "$out" ]]
}
takeover_check() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/takeover_check.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  local subs="${ARTIFACTS_DIR}/subs.txt"
  if [[ -s "$subs" ]]; then
    run_provider nuclei_takeover "$out" "nuclei -l '${subs}' -t http/takeovers/ -silent -nc 2>/dev/null || true"
    run_provider subjack "$out" "subjack -w '${subs}' -ssl -a -t 50 -timeout 20 2>/dev/null || true"
  else
    run_provider nuclei_takeover "$out" "echo '${domain}' | nuclei -t http/takeovers/ -silent -nc 2>/dev/null || true"
  fi
  run_provider dnsx_cname "$out" "printf '%s\n' '${domain}' | dnsx -silent -cname -resp 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/takeover.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  takeover_check) shift; takeover_check "$@" ;;
  cname_verify) shift; cname_verify "$@" ;;
  *) echo "Usage: $0 {takeover_check|cname_verify} [domain]" >&2; exit 1 ;;
esac
