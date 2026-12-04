#!/usr/bin/env bash
set -euo pipefail

log() { printf '[tool-install] %s\n' "$*"; }
warn() { printf '[tool-install] WARN: %s\n' "$*" >&2; }

install_pacman() {
  local pkgs=("$@")
  pacman -S --noconfirm --needed "${pkgs[@]}" || warn "pacman install failed for: ${pkgs[*]}"
}

log "Updating package databases"
pacman -Syu --noconfirm || warn "pacman -Syu failed"

log "Installing common pack (pacman)"
install_pacman \
  nmap masscan whois bind tcpdump traceroute net-tools iputils iproute2 openbsd-netcat \
  curl wget git jq ripgrep unzip zip file which procps-ng iana-etc ca-certificates \
  python python-pip python-pipx \
  sqlmap nikto ffuf gobuster dirb wfuzz hydra john hashcat \
  smbclient samba openssh socat net-snmp \
  seclists wordlists \
  exploitdb metasploit \
  radare2 gdb binwalk foremost strings

# Try optional packages that may not exist in all repos
for pkg in nuclei subfinder httpx amass feroxbuster gau waybackurls dnsx naabu katana; do
  pacman -S --noconfirm --needed "$pkg" 2>/dev/null || warn "optional pacman package not available: $pkg"
done

# Python tooling via pipx
export PIPX_HOME=/opt/pipx
export PIPX_BIN_DIR=/usr/local/bin
mkdir -p "$PIPX_HOME" "$PIPX_BIN_DIR"
if command -v pipx >/dev/null 2>&1; then
  for tool in impacket crackmapexec bloodhound; do
    pipx install "$tool" 2>/dev/null || warn "pipx install failed: $tool"
  done
fi

# Go-based ProjectDiscovery binaries fallback (release downloads) - best effort
install_pd_release() {
  local name="$1" repo="$2" ver="$3" arch="amd64"
  if command -v "$name" >/dev/null 2>&1; then return 0; fi
  local url="https://github.com/${repo}/releases/download/v${ver}/${name}_${ver}_linux_${arch}.zip"
  local tmp="/tmp/${name}.zip"
  log "Installing ${name} from release"
  if curl -fsSL "$url" -o "$tmp"; then
    unzip -o "$tmp" -d "/tmp/${name}" >/dev/null || true
    local bin
    bin=$(find "/tmp/${name}" -type f -name "$name" | head -n1)
    if [ -n "$bin" ]; then install -m 0755 "$bin" "/usr/local/bin/${name}"; fi
    rm -rf "$tmp" "/tmp/${name}"
  else
    warn "failed to download ${name}"
  fi
}

# Pinned known-good versions (update periodically)
install_pd_release subfinder projectdiscovery/subfinder 2.6.6 || true
install_pd_release httpx projectdiscovery/httpx 1.6.9 || true
install_pd_release nuclei projectdiscovery/nuclei 3.3.2 || true
install_pd_release dnsx projectdiscovery/dnsx 1.2.1 || true
install_pd_release naabu projectdiscovery/naabu 2.3.3 || true
install_pd_release katana projectdiscovery/katana 1.1.0 || true

log "Cleaning pacman cache"
pacman -Scc --noconfirm || true

log "Tool install complete"
