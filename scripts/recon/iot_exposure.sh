#!/usr/bin/env bash
# Capability: recon.iot-exposure
# Actions: iot_scan, banner_enum
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_iot-exposure"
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


banner_enum() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/banner_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_banner "$out" "nmap -sV --script banner -Pn -n '${target}' 2>/dev/null || true"
  run_provider curl_cam "$out" "curl -sI --max-time 10 'http://${target}:8080' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
iot_scan() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/iot_scan.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_iot "$out" "nmap -sV -Pn -n -p 23,80,81,443,554,1883,5683,8080,8443,8883,9000 '${target}' 2>/dev/null || true"
  run_provider httpx_iot "$out" "printf '%s\n' '${target}' | httpx -silent -status-code -title -web-server -tech-detect -ports 80,81,443,554,8080,8443,9000 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/iot_scan.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  iot_scan) shift; iot_scan "$@" ;;
  banner_enum) shift; banner_enum "$@" ;;
  *) echo "Usage: $0 {iot_scan|banner_enum} [target]" >&2; exit 1 ;;
esac
