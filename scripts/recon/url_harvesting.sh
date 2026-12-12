#!/usr/bin/env bash
# Capability: recon.url-harvesting
# Actions: crawl_urls, endpoint_extract
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_url-harvesting"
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


endpoint_extract() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local out="$OUT_DIR/endpoint_extract.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider gau "$out" "echo '${url}' | gau --subs 2>/dev/null | head -2000 || true"
  run_provider waybackurls "$out" "echo '${url}' | waybackurls 2>/dev/null | head -2000 || true"
  run_provider katana_js "$out" "katana -u '${url}' -silent -jc -d 2 2>/dev/null || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/endpoints.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

crawl_urls() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local out="$OUT_DIR/crawl_urls.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider katana "$out" "katana -u '${url}' -silent -nc -d 2 2>/dev/null || true"
  run_provider gospider "$out" "gospider -s '${url}' -d 2 -t 5 --js -q 2>/dev/null | sed -n 's/.*- \\(http[^ ]*\\).*/\\1/p' || true"
  run_provider hakrawler "$out" "echo '${url}' | hakrawler -d 2 -subs 2>/dev/null || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/urls.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}

ACTION="${1:-}"; case "$ACTION" in
  crawl_urls) shift; crawl_urls "$@" ;;
  endpoint_extract) shift; endpoint_extract "$@" ;;
  *) echo "Usage: $0 {crawl_urls|endpoint_extract} [url]" >&2; exit 1 ;;
esac
