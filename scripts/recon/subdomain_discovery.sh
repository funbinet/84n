#!/usr/bin/env bash
# Capability: recon.subdomain-discovery
# Actions: passive_enum, active_enum, recursive_enum, brute_force, permutation, ct_historical, resolution
set -euo pipefail

ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
WILDCARD_FILE="${ARTIFACTS_DIR}/wildcard_ips.txt"
RESOLVERS_FILE="${ARTIFACTS_DIR}/resolvers.txt"
WL_SUBDOMAINS="${WL_SUBDOMAINS:-}"
OUT_DIR="${ARTIFACTS_DIR}/recon_subdomain-discovery"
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
    local domain="${1:-${TARGET:-}}"
    if [[ -z "${domain}" && -s "${SCOPE_FILE}" ]]; then
        domain=$(head -n1 "${SCOPE_FILE}" | sed 's/^\*\.//')
    fi
    echo "${domain}"
}

post_clean() {
    local out_file="$1"
    if [[ -s "${out_file}" ]]; then
        sed 's/\*\.//g' "${out_file}" | tr ',' '\n' | tr '[:upper:]' '[:lower:]' | sed '/^$/d' | sort -u -o "${out_file}"
    fi
    # scope filter
    if [[ -s "${out_file}" && -s "${SCOPE_FILE}" ]]; then
        local scope
        scope=$(head -n1 "${SCOPE_FILE}")
        grep -E "(^|\\.)${scope}$" "${out_file}" > "${out_file}.scoped" 2>/dev/null || true
        if [[ -s "${out_file}.scoped" ]]; then mv "${out_file}.scoped" "${out_file}"; else rm -f "${out_file}.scoped"; fi
    fi
}

passive_enum() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[passive_enum] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/passive_enum.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    run_provider "subfinder" "${out_file}" "subfinder -d '${domain}' -all -silent 2>/dev/null || true"
    run_provider "amass" "${out_file}" "amass enum -passive -d '${domain}' -silent 2>/dev/null || true"
    run_provider "assetfinder" "${out_file}" "assetfinder --subs-only '${domain}' 2>/dev/null || true"
    run_provider "findomain" "${out_file}" "findomain -t '${domain}' -q 2>/dev/null || true"
    run_provider "crtndstry" "${out_file}" "crtndstry -d '${domain}' 2>/dev/null || true"
    run_provider "sublist3r" "${out_file}" "sublist3r -d '${domain}' -n 2>/dev/null || true"
    run_provider "crtsh" "${out_file}" "curl -s --max-time 30 'https://crt.sh/?q=%25.${domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(x.get('name_value','') for x in d))))\nexcept Exception: pass\" || true"

    post_clean "${out_file}"
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]]
}

active_enum() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[active_enum] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/active_enum.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    run_provider "amass_active" "${out_file}" "amass enum -d '${domain}' -active -silent 2>/dev/null || true"
    run_provider "subfinder_recursive" "${out_file}" "subfinder -d '${domain}' -recursive -all -silent 2>/dev/null || true"
    local wl_dns; wl_dns=$(pick_wordlist dns "${WL_SUBDOMAINS}")
    if command -v shuffledns >/dev/null 2>&1; then
        run_provider "shuffledns" "${out_file}" "shuffledns -d '${domain}' -w '${wl_dns}' -silent 2>/dev/null || true"
    fi

    post_clean "${out_file}"
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]]
}

recursive_enum() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[recursive_enum] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/recursive_enum.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    run_provider "subfinder_recursive" "${out_file}" "subfinder -d '${domain}' -recursive -all -silent 2>/dev/null || true"
    local wl_dns; wl_dns=$(pick_wordlist dns "${WL_SUBDOMAINS}")
    run_provider "amass_brute" "${out_file}" "amass enum -d '${domain}' -active -brute -w '${wl_dns}' -silent 2>/dev/null || true"

    post_clean "${out_file}"
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]]
}

brute_force() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[brute_force] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/brute_force.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    local wl_dns; wl_dns=$(pick_wordlist dns "${WL_SUBDOMAINS}")
    run_provider "dnsx_brute" "${out_file}" "dnsx -d '${domain}' -w '${wl_dns}' -silent 2>/dev/null || true"
    run_provider "puredns" "${out_file}" "puredns bruteforce '${wl_dns}' '${domain}' -r '${RESOLVERS_FILE}' --quiet 2>/dev/null || true"
    run_provider "shuffledns_bruteforce" "${out_file}" "shuffledns -mode bruteforce -d '${domain}' -w '${wl_dns}' -silent 2>/dev/null || true"
    run_provider "gobuster_dns" "${out_file}" "gobuster dns --domain '${domain}' -w '${wl_dns}' -q 2>/dev/null | awk '{print \$2}' || true"

    post_clean "${out_file}"
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]]
}

permutation() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[permutation] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/permutation.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    # Build a small permutation seed from known subs
    local seed="${OUT_DIR}/perm_seed.txt"
    cat "${ARTIFACTS_DIR}/subs_raw.txt" "${ARTIFACTS_DIR}/subs.txt" 2>/dev/null | sed 's/\..*//' | sort -u | head -200 > "${seed}" || true
    local wl_dns; wl_dns=$(pick_wordlist dns "${WL_SUBDOMAINS}")
    if [[ -s "${seed}" ]]; then
        run_provider "puredns_mutate" "${out_file}" "puredns resolve '${seed}' -r '${RESOLVERS_FILE}' --quiet 2>/dev/null || true"
    fi
    run_provider "amass_brute_perm" "${out_file}" "amass enum -d '${domain}' -brute -w '${wl_dns}' -silent 2>/dev/null || true"
    run_provider "alterx" "${out_file}" "echo '${domain}' | alterx -silent 2>/dev/null | head -500 || true"

    post_clean "${out_file}"
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]]
}

ct_historical() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[ct_historical] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/ct_historical.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    run_provider "crtndstry" "${out_file}" "crtndstry -d '${domain}' 2>/dev/null || true"
    run_provider "sublist3r" "${out_file}" "sublist3r -d '${domain}' -n 2>/dev/null || true"
    run_provider "subfinder_all" "${out_file}" "subfinder -d '${domain}' -all -silent 2>/dev/null || true"
    run_provider "curl_crtsh" "${out_file}" "curl -s --max-time 30 'https://crt.sh/?q=%25.${domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(x.get('name_value','') for x in d))))\nexcept Exception: pass\" || true"

    post_clean "${out_file}"
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]]
}

resolution() {
    local domain; domain=$(domain_arg "${1:-}")
    [[ -z "${domain}" ]] && { echo "[resolution] ERROR: domain required" >&2; return 1; }
    local out_file="${OUT_DIR}/resolution.txt"
    local fail_file="${out_file}.provider_failures"
    : > "${out_file}"; : > "${out_file}.raw"; : > "${fail_file}"

    # Merge known subs then resolve
    local merged="${OUT_DIR}/merged.txt"
    cat "${ARTIFACTS_DIR}/subs_raw.txt" "${OUT_DIR}/passive_enum.txt" "${OUT_DIR}/active_enum.txt" "${OUT_DIR}/brute_force.txt" "${OUT_DIR}/ct_historical.txt" 2>/dev/null | sed 's/\t.*//' | tr '[:upper:]' '[:lower:]' | sed '/^$/d' | sort -u > "${merged}" || true

    if [[ -s "${merged}" ]]; then
        run_provider "dnsx_resolve" "${out_file}" "cat '${merged}' | dnsx -silent -a -resp 2>/dev/null || true"
        run_provider "puredns_resolve" "${out_file}" "puredns resolve '${merged}' -r '${RESOLVERS_FILE}' --quiet 2>/dev/null || true"
    fi
    run_provider "dig_ns" "${out_file}" "dig +short NS '${domain}' 2>/dev/null || true"

    post_clean "${out_file}"
    # Also publish canonical subs.txt
    if [[ -s "${out_file}" ]]; then
        sed 's/\t.*//' "${out_file}" | sed 's/ .*//' | sort -u > "${ARTIFACTS_DIR}/subs.txt" || true
    elif [[ -s "${merged}" ]]; then
        cp "${merged}" "${ARTIFACTS_DIR}/subs.txt"
    fi
    cat "${out_file}" 2>/dev/null || true
    [[ -s "${out_file}" ]] || [[ -s "${ARTIFACTS_DIR}/subs.txt" ]]
}

ACTION="${1:-}"
case "${ACTION}" in
    passive_enum) shift; passive_enum "$@" ;;
    active_enum) shift; active_enum "$@" ;;
    recursive_enum) shift; recursive_enum "$@" ;;
    brute_force) shift; brute_force "$@" ;;
    permutation) shift; permutation "$@" ;;
    ct_historical) shift; ct_historical "$@" ;;
    resolution) shift; resolution "$@" ;;
    *)
        echo "Usage: $0 {passive_enum|active_enum|recursive_enum|brute_force|permutation|ct_historical|resolution} [domain]" >&2
        exit 1
        ;;
esac
