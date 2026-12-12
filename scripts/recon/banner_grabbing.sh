#!/usr/bin/env bash
# Capability: recon.banner-grabbing
# Actions: banner_grab, version_detect
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_banner-grabbing"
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


version_detect() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/version_detect.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_sv "$out" "nmap -sV --version-intensity 5 -Pn -n '${target}' 2>/dev/null || true"
  run_provider amap "$out" "amap -bq '${target}' 80 443 22 21 25 2>/dev/null || true"
  run_provider whatweb "$out" "whatweb --no-errors 'http://${target}' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
banner_grab() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/banner_grab.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_banner "$out" "nmap -sV --script=banner -Pn -n '${target}' 2>/dev/null || true"
  run_provider nc_banner "$out" "printf '\\r\\n' | nc -nv -w 3 '${target}' 80 2>/dev/null | head -80 || true"
  run_provider curl_headers "$out" "curl -sI --max-time 10 'http://${target}' 2>/dev/null | head -80 || true"
  cp "$out" "${ARTIFACTS_DIR}/banners.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  banner_grab) shift; banner_grab "$@" ;;
  version_detect) shift; version_detect "$@" ;;
  *) echo "Usage: $0 {banner_grab|version_detect} [target]" >&2; exit 1 ;;
esac
