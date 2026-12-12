#!/usr/bin/env bash
# Capability: recon.username-discovery
# Actions: username_enum, profile_correlation
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_username-discovery"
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


profile_correlation() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/profile_correlation.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider social_analyzer "$out" "social-analyzer --username '${target}' --metadata --extract --silent 2>/dev/null | head -400 || true"
  run_provider holehe "$out" "holehe '${target}' 2>/dev/null | head -200 || true"
  run_provider blackbird "$out" "blackbird -u '${target}' 2>/dev/null | head -200 || true"
  cat "$out"; [[ -s "$out" ]]
}
username_enum() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/username_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider sherlock "$out" "sherlock '${target}' --print-found 2>/dev/null | head -300 || true"
  run_provider maigret "$out" "maigret '${target}' --print-found 2>/dev/null | head -300 || true"
  run_provider whatsmyname "$out" "whatsmyname -u '${target}' 2>/dev/null | head -300 || true"
  cp "$out" "${ARTIFACTS_DIR}/usernames.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in username_enum) shift; username_enum "$@";; profile_correlation) shift; profile_correlation "$@";; *) echo "Usage: $0 {username_enum|profile_correlation} [target]" >&2; exit 1;; esac
