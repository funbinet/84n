#!/usr/bin/env bash
# Capability: recon.network-mapping
# Actions: host_discovery, port_scan, service_enum
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_network-mapping"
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

target_arg() {
  local t="${1:-${TARGET:-}}"
  if [[ -z "$t" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then
    t=$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" | sed 's/^\*\.//')
  fi
  echo "$t"
}


port_scan() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/port_scan.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider naabu "$out" "naabu -host '${target}' -top-ports 1000 -silent 2>/dev/null || true"
  run_provider masscan "$out" "masscan '${target}' -p1-10000 --rate 1000 2>/dev/null || true"
  run_provider nmap_top "$out" "nmap --top-ports 1000 -T4 -Pn -n '${target}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/ports.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
service_enum() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/service_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_sv "$out" "nmap -sV -sC --top-ports 1000 -Pn -n '${target}' 2>/dev/null || true"
  run_provider nmap_scripts "$out" "nmap --script banner,ssl-cert,http-title -Pn -n '${target}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/services.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

host_discovery() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/host_discovery.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider nmap_ping "$out" "nmap -sn -Pn -n '${target}' 2>/dev/null || true"
  run_provider fping "$out" "fping -a -q -g '${target}' 2>/dev/null || true"
  run_provider masscan_ping "$out" "masscan '${target}' -p80,443 --rate 1000 2>/dev/null || true"
  run_provider ping "$out" "ping -c 1 -W 2 '${target}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/hosts.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  host_discovery) shift; host_discovery "$@" ;;
  port_scan) shift; port_scan "$@" ;;
  service_enum) shift; service_enum "$@" ;;
  *) echo "Usage: $0 {host_discovery|port_scan|service_enum} [target]" >&2; exit 1 ;;
esac
