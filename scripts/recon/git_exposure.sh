#!/usr/bin/env bash
# Capability: recon.git-exposure
# Actions: git_leak, repo_dump
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_git-exposure"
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

url_arg() {
  local u="${1:-${TARGET:-}}"
  if [[ -z "$u" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then
    u="https://$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" | sed 's/^\*\.//')"
  fi
  echo "$u"
}


repo_dump() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local out="$OUT_DIR/repo_dump.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider git_dumper "$out" "git-dumper '${url%/}/.git/' '${OUT_DIR}/dump' 2>/dev/null || true; find '${OUT_DIR}/dump' -maxdepth 2 -type f 2>/dev/null | head -200 || true"
  run_provider gitleaks_dump "$out" "if [ -d '${OUT_DIR}/dump' ]; then gitleaks detect --source '${OUT_DIR}/dump' --no-banner 2>/dev/null || true; fi"
  cat "$out"; [[ -s "$out" ]]
}
git_leak() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local out="$OUT_DIR/git_leak.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider gitdumper "$out" "git-dumper '${url}/.git/' '${OUT_DIR}/gitdump' 2>/dev/null || true; find '${OUT_DIR}/gitdump' -maxdepth 3 -type f 2>/dev/null | head -200 || true"
  run_provider trufflehog "$out" "trufflehog git '${url}' 2>/dev/null | head -200 || true"
  run_provider gitleaks "$out" "gitleaks detect --source '${OUT_DIR}/gitdump' --no-git -v 2>/dev/null | head -200 || true"
  cp "$out" "${ARTIFACTS_DIR}/git_leak.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in git_leak) shift; git_leak "$@";; repo_dump) shift; repo_dump "$@";; *) echo "Usage: $0 {git_leak|repo_dump} [url]" >&2; exit 1;; esac
