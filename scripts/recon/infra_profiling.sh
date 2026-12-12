#!/usr/bin/env bash
# Capability: recon.infra-profiling
# Actions: infra_profile, exposure_map
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_infra-profiling"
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


exposure_map() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/exposure_map.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_vuln "$out" "nmap --script vuln -Pn -n '${target}' 2>/dev/null | head -400 || true"
  run_provider httpx_probe "$out" "echo '${target}' | httpx -silent -sc -title -tech-detect -ip -cdn 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
infra_profile() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/infra_profile.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider httpx "$out" "printf '%s\n' '${target}' | httpx -silent -status-code -title -tech-detect -web-server -cdn -asn -ip 2>/dev/null || true"
  run_provider nmap "$out" "nmap -sV --top-ports 100 -Pn -n '${target}' 2>/dev/null || true"
  run_provider whatweb "$out" "whatweb --color=never -a 3 '${target}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/infra_profile.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  infra_profile) shift; infra_profile "$@" ;;
  exposure_map) shift; exposure_map "$@" ;;
  *) echo "Usage: $0 {infra_profile|exposure_map} [target]" >&2; exit 1 ;;
esac
