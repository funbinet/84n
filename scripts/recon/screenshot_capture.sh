#!/usr/bin/env bash
# Capability: recon.screenshot
# Actions: screenshot_live
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_screenshot"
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

target_arg(){ local t="${1:-${TARGET:-}}"; if [[ -z "$t" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then t=$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}"|sed 's/^\*\.//'); fi; echo "$t"; }


screenshot_live() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/screenshot_live.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  local in="${ARTIFACTS_DIR}/live.txt"
  if [[ ! -s "$in" ]]; then printf '%s
' "$target" > "$in"; fi
  mkdir -p "${ARTIFACTS_DIR}/screenshots"
  run_provider gowitness "$out" "gowitness scan file -f '${in}' --screenshot-path '${ARTIFACTS_DIR}/screenshots' --write-db 2>/dev/null || true; find '${ARTIFACTS_DIR}/screenshots' -maxdepth 2 -type f | sort | head -500 || true"
  run_provider eyewitness "$out" "eyewitness --web -f '${in}' -d '${ARTIFACTS_DIR}/eyewitness' --no-prompt 2>/dev/null || true; find '${ARTIFACTS_DIR}/eyewitness' -maxdepth 3 -type f -name '*.png' | sort | head -500 || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/screenshots.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}


ACTION="${1:-}"; case "$ACTION" in screenshot_live) shift; screenshot_live "$@";; *) echo "Usage: $0 {screenshot_live} [url]" >&2; exit 1;; esac
