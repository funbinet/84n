#!/usr/bin/env bash
# scripts/recon/scope_intake.sh
# Capability: recon.scope-intake
# Actions: normalize_scope, wildcard_baseline, resolver_pool

set -euo pipefail

ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
WILDCARD_FILE="${ARTIFACTS_DIR}/wildcard_ips.txt"
RESOLVERS_FILE="${ARTIFACTS_DIR}/resolvers.txt"

mkdir -p "${ARTIFACTS_DIR}"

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



normalize_scope() {
    local target="${1:-${TARGET:-}}"
    if [[ -z "${target}" ]]; then
        echo "[normalize_scope] ERROR: target required" >&2
        return 1
    fi
    local out_file="${SCOPE_FILE}"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    # Normalize: lowercase, strip scheme, strip path, strip port
    local normalized=$(echo "${target}" | tr '[:upper:]' '[:lower:]' | sed -E 's#^https?://##; s#/.*##; s#:.*##')
    echo "${normalized}" | tee "${out_file}"
    return 0
}

wildcard_baseline() {
    local domain="${1:-}"
    if [[ -z "${domain}" ]]; then
        if [[ -s "${SCOPE_FILE}" ]]; then
            domain=$(head -n1 "${SCOPE_FILE}")
        else
            echo "[wildcard_baseline] ERROR: domain required" >&2
            return 1
        fi
    fi
    local out_file="${WILDCARD_FILE}"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    # Test for wildcard DNS by resolving random subdomains
    for i in 1 2 3; do
        local rand_sub="rand${i}${RANDOM}.${domain}"
        if command -v dig >/dev/null 2>&1; then
            dig +short A "${rand_sub}" 2>/dev/null | while read -r ip; do
                if [[ -n "${ip}" ]]; then
                    echo "${ip}" >> "${out_file}"
                fi
            done
        fi
    done

    # Deduplicate
    if [[ -s "${out_file}" ]]; then
        sort -u "${out_file}" -o "${out_file}"
    else
        echo '[]' > "${out_file}"
    fi
    return 0
}

resolver_pool() {
    local out_file="${RESOLVERS_FILE}"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    # Extract resolvers from /etc/resolv.conf and add public ones
    {
        awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null
        echo "1.1.1.1"
        echo "8.8.8.8"
        echo "9.9.9.9"
        echo "208.67.222.222"
    } | sort -u > "${out_file}"
    return 0
}

# Dispatcher
ACTION="${1:-}"
case "${ACTION}" in
    normalize_scope) shift; normalize_scope "$@" ;;
    wildcard_baseline) shift; wildcard_baseline "$@" ;;
    resolver_pool) shift; resolver_pool "$@" ;;
    *) echo "Usage: $0 {normalize_scope|wildcard_baseline|resolver_pool} [args...]" >&2; exit 1 ;;
esac