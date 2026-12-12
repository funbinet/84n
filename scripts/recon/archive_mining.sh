#!/usr/bin/env bash
# Capability: recon.archive-mining
# Actions: archive_urls, parameter_mine
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_archive-mining"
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

domain_arg() {
  local d="${1:-${TARGET:-}}"
  if [[ -z "$d" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then
    d=$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" | sed 's/^\*\.//')
  fi
  echo "$d"
}


parameter_mine() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/parameter_mine.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  local src="${ARTIFACTS_DIR}/archive_urls.txt"
  run_provider paramspider "$out" "paramspider -d '${domain}' 2>/dev/null || true"
  run_provider grep_params "$out" "if [ -s '$src' ]; then grep -Eo 'https?://[^ ]*\\?[^ ]+' '$src' | head -2000; fi || true"
  run_provider unfurl_keys "$out" "if [ -s '$src' ]; then cat '$src' | unfurl keys 2>/dev/null | sort -u | head -500; fi || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/params.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

archive_urls() {
  local domain; domain=$(domain_arg "${1:-}"); [[ -z "$domain" ]] && { echo "domain required" >&2; return 1; }
  local out="$OUT_DIR/archive_urls.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider gau "$out" "echo '${domain}' | gau --subs 2>/dev/null | head -1000 || true"
  run_provider waybackurls "$out" "echo '${domain}' | waybackurls 2>/dev/null | head -1000 || true"
  run_provider waymore "$out" "waymore -i '${domain}' -mode U -oU '${OUT_DIR}/waymore_urls.txt' 2>/dev/null || true; cat '${OUT_DIR}/waymore_urls.txt' 2>/dev/null | head -1000 || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/archive_urls.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in
  archive_urls) shift; archive_urls "$@" ;;
  parameter_mine) shift; parameter_mine "$@" ;;
  *) echo "Usage: $0 {archive_urls|parameter_mine} [domain]" >&2; exit 1 ;;
esac
