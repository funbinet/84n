#!/usr/bin/env bash
# Capability: recon.code-leakage
# Actions: secret_scan, git_history
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_code-leakage"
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


git_history() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/git_history.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider trufflehog_git "$out" "trufflehog git '${target}' --json 2>/dev/null | head -200 || true"
  run_provider gitleaks_git "$out" "gitleaks detect --source '${target}' --log-opts='--all' --no-banner 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
secret_scan() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/secret_scan.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider gitleaks "$out" "gitleaks detect --source '${target}' --no-git -v 2>/dev/null | head -300 || true"
  run_provider trufflehog "$out" "trufflehog filesystem '${target}' 2>/dev/null | head -300 || true"
  run_provider semgrep "$out" "semgrep --config p/secrets '${target}' 2>/dev/null | head -300 || true"
  cp "$out" "${ARTIFACTS_DIR}/secrets.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  secret_scan) shift; secret_scan "$@" ;;
  git_history) shift; git_history "$@" ;;
  *) echo "Usage: $0 {secret_scan|git_history} [target]" >&2; exit 1 ;;
esac
