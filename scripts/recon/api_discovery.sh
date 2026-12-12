#!/usr/bin/env bash
# Capability: recon.api-discovery
# Actions: api_path_discovery
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_api-discovery"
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

url_arg(){ local u="${1:-${TARGET:-}}"; if [[ -z "$u" && -s "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}" ]]; then u="https://$(head -n1 "${SCOPE_FILE:-${ARTIFACTS_DIR:-/data/artifacts}/scope.txt}"|sed 's/^\*\.//')"; fi; echo "$u"; }


api_path_discovery() {
  local url; url=$(url_arg "${1:-}"); [[ -z "$url" ]] && { echo "url required" >&2; return 1; }
  local base; base="$url"
  local out="$OUT_DIR/api_path_discovery.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider kiterunner "$out" "kr scan '${base}' -w /usr/share/wordlists/dirb/common.txt -x 20 -j 10 2>/dev/null | head -500 || true"
  run_provider ffuf_api "$out" "ffuf -u '${base}/FUZZ' -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc 200,201,202,204,301,302,307,401,403,405 -s 2>/dev/null | sed 's#^#${base}/#' | head -500 || true"
  run_provider httpx_probe "$out" "printf '%s
' '${base}/api' '${base}/api/v1' '${base}/graphql' '${base}/swagger.json' '${base}/openapi.json' | httpx -silent -status-code -content-type -title 2>/dev/null || true"
  sort -u "$out" -o "$out" 2>/dev/null || true
  cp "$out" "${ARTIFACTS_DIR}/api_endpoints.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}


ACTION="${1:-}"; case "$ACTION" in api_path_discovery) shift; api_path_discovery "$@";; *) echo "Usage: $0 {api_path_discovery} [url]" >&2; exit 1;; esac
