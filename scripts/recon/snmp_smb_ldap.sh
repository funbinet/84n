#!/usr/bin/env bash
# Capability: recon.snmp-smb-ldap
# Actions: snmp_enum, smb_enum, ldap_enum
set -euo pipefail
ARTIFACTS_DIR="${ARTIFACTS_DIR:-/data/artifacts}"
SCOPE_FILE="${ARTIFACTS_DIR}/scope.txt"
OUT_DIR="${ARTIFACTS_DIR}/recon_snmp-smb-ldap"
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


smb_enum() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/smb_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider enum4linux "$out" "enum4linux -a '${target}' 2>/dev/null | head -300 || true"
  run_provider smbclient "$out" "smbclient -L //'${target}' -N 2>/dev/null || true"
  run_provider nmap_smb "$out" "nmap -p 445 --script smb-enum-shares,smb-enum-users,smb-os-discovery '${target}' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
ldap_enum() {
  local target; target=$(arg1 "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/ldap_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider ldapsearch "$out" "ldapsearch -x -H 'ldap://${target}' -s base namingContexts 2>/dev/null | head -200 || true"
  run_provider nmap_ldap "$out" "nmap -p 389,636 --script ldap-rootdse,ldap-search '${target}' 2>/dev/null || true"
  cat "$out"; [[ -s "$out" ]]
}
snmp_enum() {
  local target; target=$(target_arg "${1:-}"); [[ -z "$target" ]] && { echo "target required" >&2; return 1; }
  local out="$OUT_DIR/snmp_enum.txt"; : > "$out"; : > "$out.raw"; : > "$out.provider_failures"
  run_provider snmpwalk "$out" "snmpwalk -v2c -c public '${target}' 2>/dev/null | head -200 || true"
  run_provider onesixtyone "$out" "onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt '${target}' 2>/dev/null || true"
  run_provider nmap_snmp "$out" "nmap -sU -p 161 --script=snmp-info,snmp-sysdescr '${target}' 2>/dev/null || true"
  cp "$out" "${ARTIFACTS_DIR}/snmp.txt" 2>/dev/null || true
  cat "$out"; [[ -s "$out" ]]
}
ACTION="${1:-}"; case "$ACTION" in snmp_enum) shift; snmp_enum "$@";; smb_enum) shift; smb_enum "$@";; ldap_enum) shift; ldap_enum "$@";; *) echo "Usage: $0 {snmp_enum|smb_enum|ldap_enum} [target]" >&2; exit 1;; esac
