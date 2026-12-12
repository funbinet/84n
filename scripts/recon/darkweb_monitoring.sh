#!/usr/bin/env bash
# Capability: recon.darkweb-monitoring
# Actions: darkweb_search, credential_leak
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_darkweb-monitoring"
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


credential_leak() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/credential_leak.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider h8mail_breach "$out" "h8mail -t '${target}' 2>/dev/null | head -200 || true"
  run_provider leakcheck "$out" "curl -s --max-time 20 'https://leakcheck.io/api/public?check=${target}' 2>/dev/null || true"
  run_provider dehashed_hint "$out" "echo 'Use dehashed/haveibeenpwned API keys for full results on ${target}'"
  cat "$out"; [[ -s "$out" ]]
}
darkweb_search() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/darkweb_search.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider onionsearch "$out" "onionsearch '${target}' 2>/dev/null | head -200 || true"
  run_provider ahmia "$out" "curl -s --max-time 30 'https://ahmia.fi/search/?q=${target}' 2>/dev/null | grep -oE 'https?://[^\" ]+' | head -100 || true"
  cp "$out" "${ARTIFACTS_DIR}/darkweb.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  darkweb_search) shift; darkweb_search "$@" ;;
  credential_leak) shift; credential_leak "$@" ;;
  *) echo "Usage: $0 {darkweb_search|credential_leak} [target]" >&2; exit 1 ;;
esac
