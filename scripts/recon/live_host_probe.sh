#!/usr/bin/env bash
# Capability: recon.live-host-probe
# Actions: probe_live, build_contract
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_live-host-probe"
mkdir -p "${OUT_DIR}" "${ARTIFACTS_DIR}"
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

target_arg(){ local t="${1:-${TARGET:-}}"; if [[ -z "$t" && -s "${SCOPE_FILE}" ]]; then t=$(head -n1 "${SCOPE_FILE}"|sed 's/^\*\.//'); fi; echo "$t"; }



build_contract() {
  local src="${OUT_DIR}/httpx.json"
  [[ -s "${ARTIFACTS_DIR}/live.json" ]] && src="${ARTIFACTS_DIR}/live.json"
  if [[ -s "$src" ]]; then
    cp "$src" "${ARTIFACTS_DIR}/live.json" 2>/dev/null || true
    grep -Eo 'https?://[^" ]+' "$src" | sed 's/[",]$//' | sort -u > "${ARTIFACTS_DIR}/live.txt" || true
  else
    echo '{"hosts":[]}' > "${ARTIFACTS_DIR}/live.json"
    : > "${ARTIFACTS_DIR}/live.txt"
  fi
  wc -l < "${ARTIFACTS_DIR}/live.txt" | tr -d ' '
}

probe_live() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/live.json"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider httpx "$out" "printf '%s\\n' '${target}' | httpx -silent -json -title -tech-detect -status-code -follow-redirects 2>/dev/null || true"
  run_provider httprobe "$out" "printf '%s\\n' '${target}' | httprobe 2>/dev/null || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/live.json" 2>/dev/null || true
  grep -Eo 'https?://[^" ]+' "$out" | sed 's/[\"]$//' | sort -u > "${ARTIFACTS_DIR}/live.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

ACTION="${1:-}"; case "$ACTION" in
  probe_live) shift; probe_live "$@" ;;
  build_contract) shift; build_contract "$@" ;;
  *) echo "Usage: $0 {probe_live|build_contract} [domain]" >&2; exit 1 ;;
esac
