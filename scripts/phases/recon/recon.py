from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

PHASE = {"id": "recon", "name": "Reconnaissance", "order": 1}

WORDLIST_FALLBACK = ["www", "api", "dev", "staging", "test", "admin", "portal", "mail", "vpn", "git", "cdn", "static", "assets", "m", "beta", "old", "app", "auth", "sso", "internal", "jenkins", "grafana", "kibana", "backup", "files", "media", "shop", "blog", "docs", "status", "monitor", "db", "sql", "s3", "bucket"]

WORDLIST_CANDIDATES = [
    os.path.expanduser("~/SecLists/Discovery/DNS/subdomains-top1million-5000.txt"),
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
]


def eprint(*a):
    print(*a, file=sys.stderr, flush=True)


def slug(s):
    s = re.sub(r"[^a-z0-9]+", "_", s.strip().lower())
    return re.sub(r"_+", "_", s).strip("_")


def norm(s):
    return re.sub(r"[^a-z0-9]+", " ", s.strip().lower()).strip()


def ensure_dir(p):
    pathlib.Path(p).mkdir(parents=True, exist_ok=True)


def parse_args(argv):
    out = {}
    flags = {"run", "manifest", "help"}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--") and "=" in a:
            k, v = a[2:].split("=", 1)
            out[k] = v
            i += 1
            continue
        if a.startswith("--"):
            k = a[2:]
            if k in flags:
                out[k] = "true"
                i += 1
                continue
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                out[k] = argv[i + 1]
                i += 2
            else:
                out[k] = "true"
                i += 1
            continue
        i += 1
    return out


def pick_wordlist():
    env = os.environ.get("WL_SUBDOMAINS", "").strip()
    if env and os.path.isfile(env):
        return env
    for c in WORDLIST_CANDIDATES:
        if os.path.isfile(c):
            return c
    d = os.environ.get("E84N_RUN_DIR", os.environ.get("OUTDIR", "/tmp"))
    ensure_dir(d)
    p = os.path.join(d, "fallback-wordlist.txt")
    if not os.path.isfile(p):
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(WORDLIST_FALLBACK) + "\n")
    return p


IN_TARGET = [{"key": "target", "type": "text", "required": True, "help": "domain, IP, CIDR, or URL"}]
IN_DOMAIN = [{"key": "domain", "type": "domain", "required": True, "help": "root domain in scope"}]
IN_URL = [{"key": "url", "type": "url", "required": True, "help": "target URL"}]
IN_IP = [{"key": "ip", "type": "text", "required": True, "help": "target IP or CIDR"}]
IN_USER = [{"key": "username", "type": "text", "required": True, "help": "username or handle"}]
IN_LIMIT = [{"key": "limit", "type": "integer", "required": False, "default": "200", "help": "max results"}]
IN_DEPTH = [{"key": "depth", "type": "integer", "required": False, "default": "3", "help": "crawl or recursion depth"}]
IN_PORT = [{"key": "port", "type": "integer", "required": False, "default": "443", "help": "target port"}]


def extract_hosts(lines):
    out = []
    for l in lines:
        for m in re.findall(r"([a-zA-Z0-9._-]+\.[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3})", l):
            out.append(m.strip(".").lower())
    return out


def extract_urls(lines):
    out = []
    for l in lines:
        out.extend(re.findall(r"https?://[^\s'\"<>]+", l))
    return out


def extract_ips(lines):
    out = []
    for l in lines:
        out.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", l))
    return out


def extract_cidr(lines):
    out = []
    for l in lines:
        out.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", l))
    return out


def extract_asn(lines):
    out = []
    for l in lines:
        out.extend(re.findall(r"\bAS\d{2,7}\b", l))
    return out


def extract_emails(lines):
    out = []
    for l in lines:
        out.extend(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", l))
    return out


def extract_secrets(lines):
    pats = [r"AKIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{20,}", r"sk_live_[A-Za-z0-9]{16,}", r"xox[baprs]-[A-Za-z0-9-]{10,}", r"AIza[0-9A-Za-z_-]{35}", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"]
    out = []
    for l in lines:
        for p in pats:
            out.extend(re.findall(p, l))
    return out


def extract_tech(lines):
    pats = ["nginx", "apache", "iis", "tomcat", "jetty", "cloudflare", "akamai", "fastly", "wordpress", "drupal", "joomla", "react", "angular", "vue", "next.js", "nuxt", "laravel", "django", "flask", "spring", "express", "php", "asp.net", "graphql", "jenkins", "grafana", "kibana", "gitlab"]
    low = "\n".join(lines).lower()
    return [p for p in pats if p in low]


POST = {
    "lowercase": lambda ls: [l.lower() for l in ls],
    "sort_unique": lambda ls: sorted({l.strip() for l in ls if l.strip()}),
    "dedupe": lambda ls: list(dict.fromkeys([l.strip() for l in ls if l.strip()])),
    "strip_scheme": lambda ls: [re.sub(r"^https?://", "", l.strip()).split("/")[0] for l in ls],
    "extract_hosts": extract_hosts,
    "extract_urls": extract_urls,
    "extract_ips": extract_ips,
    "extract_cidr": extract_cidr,
    "extract_asn": extract_asn,
    "extract_emails": extract_emails,
    "extract_secrets": extract_secrets,
    "extract_tech": extract_tech,
    "first_200": lambda ls: ls[:200],
    "first_500": lambda ls: ls[:500],
}


class Ctx:
    def __init__(self, cap, action, target, inputs):
        self.cap = cap
        self.action = action
        self.target = target or ""
        self.inputs = inputs
        self.run_dir = os.environ.get("E84N_RUN_DIR", os.getcwd())
        ensure_dir(self.run_dir)
        self.buf = []
        self.provider_status = []

    def get(self, k, d=""):
        if self.inputs.get(k):
            return str(self.inputs[k])
        for name in (k, k.upper(), f"E84N_INPUT_{k.upper()}"):
            v = os.environ.get(name)
            if v:
                return str(v)
        return d

    def out_path(self, name):
        p = name.replace("{artifacts}", self.run_dir)
        return p if os.path.isabs(p) else os.path.join(self.run_dir, p)

    def render(self, cmd):
        vals = {
            "target": self.target,
            "domain": self.get("domain", self.target),
            "url": self.get("url", self.target),
            "ip": self.get("ip", self.target),
            "username": self.get("username", self.target),
            "limit": self.get("limit", "200"),
            "depth": self.get("depth", "3"),
            "port": self.get("port", "443"),
            "outdir": self.run_dir,
            "artifacts": self.run_dir,
            "wordlist": pick_wordlist(),
            "targets": os.path.join(self.run_dir, slug(self.action["name"]) + "_targets.tmp.txt"),
        }
        for k, v in self.inputs.items():
            vals[k] = str(v)
        s = cmd
        for k, v in vals.items():
            s = s.replace("{" + k + "}", v)
        return s

    def run_provider(self, name, cmd, raw, sink=None):
        real = self.render(cmd)
        eprint(f"[{name}] {real}")
        with open(raw, "a", encoding="utf-8", errors="ignore") as rf:
            rf.write(f"### PROVIDER: {name}\n### CMD: {real}\n")
        status = {"name": name, "exit": None, "error": "", "cmd": real}
        timeout = int(self.action.get("timeout") or 900)
        try:
            p = subprocess.run(real, shell=True, cwd=self.run_dir, text=True, capture_output=True, timeout=min(timeout, 3600))
            out = p.stdout or ""
            err = p.stderr or ""
            status["exit"] = p.returncode
            if out:
                with open(raw, "a", encoding="utf-8", errors="ignore") as rf:
                    rf.write(out if out.endswith("\n") else out + "\n")
                self.buf.extend(out.splitlines())
                if sink:
                    with open(sink, "a", encoding="utf-8", errors="ignore") as sf:
                        sf.write(out if out.endswith("\n") else out + "\n")
            if err:
                with open(raw + ".stderr", "a", encoding="utf-8", errors="ignore") as ef:
                    ef.write(err if err.endswith("\n") else err + "\n")
                # keep a short stderr marker in stdout buffer for evidence
                for line in err.splitlines()[:3]:
                    line=line.strip()
                    if line:
                        self.buf.append(f"[stderr:{name}] {line[:300]}")
            with open(raw, "a", encoding="utf-8", errors="ignore") as rf:
                rf.write(f"### END {name} exit={p.returncode}\n\n")
        except subprocess.TimeoutExpired:
            status["error"] = f"timeout>{min(timeout,3600)}s"
            with open(raw, "a", encoding="utf-8", errors="ignore") as rf:
                rf.write(f"### END {name} error=timeout\n\n")
            self.buf.append(f"[timeout:{name}] exceeded {min(timeout,3600)}s")
        except Exception as ex:
            status["error"] = str(ex)
            with open(raw, "a", encoding="utf-8", errors="ignore") as rf:
                rf.write(f"### END {name} error={ex}\n\n")
            self.buf.append(f"[error:{name}] {ex}")
        self.provider_status.append(status)
        return 0

    def finalize(self, out, raw):
        lines = self.buf
        for step in self.action.get("post") or []:
            fn = POST.get(step)
            if fn:
                lines = fn(lines)
        lines = [l for l in lines if l and str(l).strip()]
        # ensure evidence when all providers failed/empty
        if not lines:
            lines = [
                f"empty_reason: no output for {self.cap['id']}:{self.action['name']}",
                f"target: {self.target}",
                f"capability: {self.cap.get('id','')}",
                f"action: {self.action.get('name','')}",
            ]
            for st in self.provider_status:
                if st.get("error"):
                    lines.append(f"provider_error: {st.get('name')} {st.get('error')}")
                else:
                    lines.append(f"provider_exit: {st.get('name')} {st.get('exit')}")
        with open(out, "w", encoding="utf-8", errors="ignore") as f:
            for l in lines:
                f.write(str(l) + "\n")
        # append small status footer to stdout/raw evidence
        footer = [f"[status] capability={self.cap.get('id','')} action={self.action.get('name','')} target={self.target} providers={len(self.provider_status)}"]
        for st in self.provider_status:
            footer.append(f"[provider] name={st.get('name')} exit={st.get('exit')} error={st.get('error','')}")
        with open(raw, "a", encoding="utf-8", errors="ignore") as rf:
            rf.write("\n".join(footer) + "\n")
        sys.stdout.write("\n".join(lines + footer))
        # run metadata
        meta = {
            "capability": self.cap.get("id"),
            "action": self.action.get("name"),
            "target": self.target,
            "inputs": self.inputs,
            "out_file": out,
            "raw_file": raw,
            "providers": self.provider_status,
        }
        try:
            with open(os.path.join(self.run_dir, "run.json"), "w", encoding="utf-8") as mf:
                json.dump(meta, mf, indent=2)
        except Exception:
            pass
        return 0

    def execute(self):
        out = self.out_path(self.action["out_file"])
        raw = out + ".raw"
        ensure_dir(str(pathlib.Path(out).parent))
        for p in (out, raw, raw + ".stderr"):
            if os.path.exists(p):
                os.remove(p)
        targets = os.path.join(self.run_dir, slug(self.action["name"]) + "_targets.tmp.txt")
        if os.path.exists(targets):
            os.remove(targets)
        if self.action.get("discover"):
            label, cmd = self.action["discover"]
            self.run_provider(label, cmd, raw, sink=targets)
        for label, cmd in self.action["cmds"]:
            self.run_provider(label, cmd, raw)
        return self.finalize(out, raw)


def A(name, label, out, cmds, inputs=None, post=None, discover=None, timeout=900, tc="normal", noise="low", depth="", parser="lines", success=".+", failure="", provides=None, requires=None, idempotent=True, network=True):
    name = " ".join(str(name).upper().split())
    label = " ".join(str(label).upper().split())
    return {
        "name": name,
        "label": label,
        "timeout": timeout,
        "parser": parser,
        "out_file": out,
        "inputs": inputs or IN_TARGET,
        "runner": "script",
        "binary": "phases/recon/recon.py",
        "args": ["--run", "--capability", "", "--action", name, "--target", "{target}"],
        "output": parser,
        "network": network,
        "post": post or ["sort_unique"],
        "post_inputs": [],
        "success_regex": success,
        "failure_regex": failure,
        "timeout_class": tc,
        "idempotent": idempotent,
        "depth": depth,
        "requires_artifacts": requires or [],
        "provides": provides or [],
        "artifact_schema": "",
        "noise": noise,
        "discover": discover,
        "cmds": cmds,
    }


def std_actions(cap_id, key, base, timeout=900):
    t = "{" + key + "}"
    return [
        A("Baseline", "Baseline", "{artifacts}/" + base + "/baseline.txt", [
            ("normalize", "printf '%s\\n' '" + t + "' | sed 's#^https\\?://##;s#/.*$##' | tr '[:upper:]' '[:lower:]' | sort -u"),
            ("resolve", "dig +short '" + t + "' A AAAA CNAME 2>/dev/null | head -80 || host '" + t + "' 2>/dev/null | head -80 || true"),
            ("http", "curl -sI --max-time 12 'https://" + t + "' 2>/dev/null | head -40; echo ---; curl -sI --max-time 12 'http://" + t + "' 2>/dev/null | head -40 || true"),
        ], post=["dedupe"], timeout=120, tc="short", depth="passive"),
        A("Deep Probe", "Deep Probe", "{artifacts}/" + base + "/deep_probe.txt", [
            ("nmap", "nmap -Pn -n --top-ports 100 -sV --version-light -T3 '" + t + "' 2>/dev/null | head -200 || true"),
            ("httpx", "printf '%s\\n' https://" + t + " http://" + t + " | httpx -silent -status-code -title -tech-detect -server -ip -cdn -json 2>/dev/null | head -80 || true"),
            ("tls", "echo | openssl s_client -connect " + t + ":443 -servername " + t + " 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null | head -80 || true"),
        ], post=["dedupe"], timeout=timeout, depth="active"),
        A("External Refs", "External Refs", "{artifacts}/" + base + "/external_refs.txt", [
            ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25." + t + "&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(x.get('name_value','').replace('*.','') for x in d))))\nexcept Exception: pass\" | head -200 || true"),
            ("wayback", "curl -s --max-time 25 'https://web.archive.org/cdx/search/cdx?url=*." + t + "/*&output=text&fl=original&collapse=urlkey&limit=150' 2>/dev/null | head -150 || true"),
            ("urlscan", "curl -s --max-time 25 'https://urlscan.io/api/v1/search/?q=domain:" + t + "' 2>/dev/null | python3 -m json.tool 2>/dev/null | head -120 || true"),
        ], post=["dedupe"], timeout=timeout, depth="passive"),
        A("Evidence Summary", "Evidence Summary", "{artifacts}/" + base + "/evidence_summary.txt", [
            ("collect", "find {artifacts}/" + base + " -type f -name '*.txt' ! -name '*summary*' -exec tail -n 60 {} + 2>/dev/null | sed '/^$/d' | sort -u | head -300 || true"),
            ("hosts", "find {artifacts}/" + base + " -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-zA-Z0-9._-]+\\.[a-zA-Z]{2,}|([0-9]{1,3}\\.){3}[0-9]{1,3})' | sort -u | head -200 || true"),
            ("urls", "find {artifacts}/" + base + " -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | sort -u | head -200 || true"),
        ], post=["dedupe"], timeout=180, depth="confirm"),
        A("Consolidate", "Consolidate", "{artifacts}/" + base + "/consolidated.txt", [
            ("merge", "find {artifacts}/" + base + " -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -2000 || true"),
            ("hosts", "find {artifacts}/" + base + " -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-zA-Z0-9._-]+\\.[a-zA-Z]{2,}|([0-9]{1,3}\\.){3}[0-9]{1,3})' | head -500 || true"),
            ("urls", "find {artifacts}/" + base + " -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -500 || true"),
        ], post=["dedupe"], timeout=180, depth="confirm", provides=["artifact:" + base + "/consolidated.txt"]),
    ]


CAP_RECON_SCOPE_INTAKE = {"id": "recon.scope-intake", "phase": "recon", "label": "SCOPE INTAKE", "summary": "Normalize scope, establish wildcard baseline, publish resolver pool", "risk": "R0", "noise": "silent", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 300, "opsec_safe": True, "schema": 3, "requires_artifacts": [], "provides": ["artifact:scope.txt", "artifact:wildcard_ips.txt", "artifact:resolvers.txt"], "inputs": IN_TARGET}

ACTIONS_SCOPE_INTAKE = [
    A("Normalize Scope", "Normalize Scope", "{artifacts}/scope.txt", [
        ("normalize", "printf '%s\\n' '{target}' | sed 's#^https\\?://##;s#/.*$##;s#:.*$##' | tr '[:upper:]' '[:lower:]' | sed '/^$/d'"),
        ("validate", "printf '%s\\n' '{target}' | grep -Eo '([a-zA-Z0-9._-]+\\.[a-zA-Z]{2,}|([0-9]{1,3}\\.){3}[0-9]{1,3}(/[0-9]{1,2})?)'"),
        ("write", "sort -u {artifacts}/scope.txt 2>/dev/null || true"),
    ], post=["lowercase", "sort_unique"], timeout=120, tc="short", depth="passive", provides=["artifact:scope.txt"]),
    A("Wildcard Baseline", "Wildcard Baseline", "{artifacts}/wildcard_ips.txt", [
        ("probe", "for i in 1 2 3 4; do dig +short A r$i$(date +%s)$i.{domain} 2>/dev/null; done | sort -u"),
        ("probe2", "for i in 1 2; do host -t a random$i$(date +%s).{domain} 2>/dev/null | awk '{print $NF}'; done"),
        ("fallback", "dig +short A nonexistent$(date +%s).{domain} 2>/dev/null"),
    ], post=["extract_ips", "sort_unique"], timeout=120, tc="short", depth="passive", provides=["artifact:wildcard_ips.txt"], requires=["artifact:scope.txt"]),
    A("Resolver Pool", "Resolver Pool", "{artifacts}/resolvers.txt", [
        ("system", "grep -Eo 'nameserver [0-9.]+' /etc/resolv.conf 2>/dev/null | awk '{print $2}'"),
        ("public", "printf '%s\\n' 1.1.1.1 8.8.8.8 9.9.9.9 208.67.222.222 8.8.4.4 1.0.0.1"),
        ("probe", "for r in 1.1.1.1 8.8.8.8 9.9.9.9; do dig +short +time=2 +tries=1 @$r example.com 2>/dev/null >/dev/null && echo $r; done"),
    ], post=["extract_ips", "sort_unique"], timeout=120, tc="short", depth="passive", network=True, provides=["artifact:resolvers.txt"]),
    A("CIDR Expand", "CIDR Expand", "{artifacts}/scope_cidr.txt", [
        ("ip", "dig +short A '{target}' 2>/dev/null | head -1"),
        ("whois", "ip=$(dig +short A '{target}' 2>/dev/null | head -1); [ -n \"$ip\" ] && whois \"$ip\" 2>/dev/null | grep -Ei '^(cidr|netrange|origin|orgname):' | head -40 || true"),
        ("bgp", "ip=$(dig +short A '{target}' 2>/dev/null | head -1); [ -n \"$ip\" ] && curl -s --max-time 20 \"https://api.bgpview.io/ip/$ip\" 2>/dev/null | head -c 4000 || true"),
        ("mapcidr", "ip=$(dig +short A '{target}' 2>/dev/null | head -1); [ -n \"$ip\" ] && echo \"$ip/24\" | mapcidr -silent 2>/dev/null | head -30 || true"),
    ], post=["dedupe"], timeout=240, depth="passive", provides=["artifact:scope_cidr.txt"]),
    A("Seed Expansion", "Seed Expansion", "{artifacts}/scope_seed_expansion.txt", [
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(x.get('name_value','').replace('*.','') for x in d))))\nexcept Exception: pass\" | head -200 || true"),
        ("wayback", "curl -s --max-time 25 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=100' 2>/dev/null | sed -E 's#https?://##; s#/.*##' | sort -u | head -100 || true"),
        ("subfinder", "subfinder -d '{domain}' -silent 2>/dev/null | head -200 || true"),
        ("amass", "amass enum -passive -d '{domain}' -silent 2>/dev/null | head -100 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=600, depth="passive"),
    A("Scope Validate", "Scope Validate", "{artifacts}/scope_validate.txt", [
        ("dns", "dig +short A '{target}' 2>/dev/null | head -20 || true"),
        ("mx", "dig +short MX '{target}' 2>/dev/null | head -20 || true"),
        ("ns", "dig +short NS '{target}' 2>/dev/null | head -20 || true"),
        ("whois", "whois '{target}' 2>/dev/null | grep -Ei 'domain name|registrar|creation date|status' | head -20 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Scope Consolidate", "Scope Consolidate", "{artifacts}/scope_consolidated.txt", [
        ("merge", "find {artifacts} -maxdepth 1 -type f -name 'scope*' -exec cat {} + 2>/dev/null | head -500 || true"),
        ("hosts", "find {artifacts} -maxdepth 1 -type f -name 'scope*' -exec cat {} + 2>/dev/null | grep -Eo '([a-zA-Z0-9._-]+\\.[a-zA-Z]{2,})' | sort -u | head -200 || true"),
        ("ips", "find {artifacts} -maxdepth 1 -type f -name 'scope*' -exec cat {} + 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -200 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="confirm"),
    A("Root Variants", "Root Variants", "{artifacts}/scope_variants.txt", [
        ("apex", "printf '%s\\n' '{domain}' 'www.{domain}'"),
        ("tld", "whois '{domain}' 2>/dev/null | grep -Ei 'domain name|nserver' | head -20 || true"),
        ("ct", "curl -s --max-time 20 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"common_name\":\"[^\"]+' | head -60 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=180, tc="short", depth="passive"),
    A("Scope Summary", "Scope Summary", "{artifacts}/scope_summary.txt", [
        ("target", "printf 'target: %s\\n' '{target}'"),
        ("domain", "printf 'domain: %s\\n' '{domain}'"),
        ("resolved", "dig +short A '{target}' 2>/dev/null | head -10 || true"),
        ("files", "find {artifacts} -maxdepth 1 -type f -name 'scope*' 2>/dev/null | sort | head -40 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="confirm"),
    A("Scope Reverse DNS", "Scope Reverse DNS", "{artifacts}/scope_reverse.txt", [
        ("ip", "dig +short A '{target}' 2>/dev/null | head -5 || true"),
        ("ptr", "ip=$(dig +short A '{target}' 2>/dev/null | head -1); [ -n \"$ip\" ] && dig +short -x \"$ip\" 2>/dev/null | head -10 || true"),
        ("range", "ip=$(dig +short A '{target}' 2>/dev/null | head -1); [ -n \"$ip\" ] && whois \"$ip\" 2>/dev/null | grep -Ei 'netrange|cidr|inetnum' | head -10 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
]

CAP_RECON_SUBDOMAIN_DISCOVERY = {"id": "recon.subdomain-discovery", "phase": "recon", "label": "SUBDOMAIN DISCOVERY", "summary": "Passive, active, recursive, brute, permutation, CT and resolution enumeration", "risk": "R1", "noise": "medium", "mitre": ["T1595", "T1590"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:subs.txt"], "inputs": IN_DOMAIN}

ACTIONS_SUBDOMAIN_DISCOVERY = [
    A("Passive Sweep", "Passive Sweep", "{artifacts}/subdomains/passive.txt", [
        ("subfinder", "subfinder -d '{domain}' -all -recursive -silent -timeout 30 2>/dev/null | head -1000 || true"),
        ("amass", "amass enum -passive -d '{domain}' -timeout 10 -silent 2>/dev/null | head -500 || true"),
        ("assetfinder", "assetfinder --subs-only '{domain}' 2>/dev/null | head -500 || true"),
        ("crtsh", "curl -s --max-time 30 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(n for x in d for n in x.get('name_value','').split())))\nexcept Exception: pass\" | head -800 || true"),
        ("hackertarget", "curl -s --max-time 30 'https://api.hackertarget.com/hostsearch/?q={domain}' 2>/dev/null | cut -d, -f1 | head -300 || true"),
    ], post=["lowercase", "strip_scheme", "extract_hosts", "sort_unique"], timeout=1800, depth="passive", provides=["artifact:subs_passive.txt"]),
    A("Active Sweep", "Active Sweep", "{artifacts}/subdomains/active.txt", [
        ("amass", "amass enum -d '{domain}' -active -silent -timeout 15 2>/dev/null | head -500 || true"),
        ("shuffledns", "shuffledns -mode bruteforce -d '{domain}' -w '{wordlist}' -r {artifacts}/resolvers.txt -silent 2>/dev/null | head -500 || true"),
        ("dnsx", "dnsx -d '{domain}' -w '{wordlist}' -silent -a 2>/dev/null | head -500 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=1800, depth="active", provides=["artifact:subs_active.txt"]),
    A("Brute Sweep", "Brute Sweep", "{artifacts}/subdomains/brute.txt", [
        ("puredns", "puredns bruteforce '{wordlist}' '{domain}' -r {artifacts}/resolvers.txt --quiet 2>/dev/null | head -1000 || true"),
        ("shuffledns", "shuffledns -mode bruteforce -d '{domain}' -w '{wordlist}' -silent 2>/dev/null | head -500 || true"),
        ("gobuster", "gobuster dns --domain '{domain}' -w '{wordlist}' -q 2>/dev/null | awk '{print $2}' | head -300 || true"),
        ("dnsx", "dnsx -d '{domain}' -w '{wordlist}' -silent 2>/dev/null | head -300 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=1800, depth="active", provides=["artifact:subs_brute.txt"]),
    A("Permutation Sweep", "Permutation Sweep", "{artifacts}/subdomains/permutation.txt", discover=("seed", "cat {artifacts}/subdomains/*.txt 2>/dev/null | head -200 || echo '{domain}'"), cmds=[
        ("alterx", "cat {targets} | alterx -silent 2>/dev/null | head -1000 || true"),
        ("gotator", "gotator -sub {targets} -perm '{wordlist}' -depth 2 -numbers 3 -mindup -fast -silent 2>/dev/null | head -1000 || true"),
        ("resolve", "cat {targets} | dnsx -silent -a 2>/dev/null | head -500 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=1800, depth="active", provides=["artifact:subs_permutation.txt"]),
    A("CT Historical", "CT Historical", "{artifacts}/subdomains/ct.txt", [
        ("crtsh", "curl -s --max-time 30 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(n for x in d for n in x.get('name_value','').split())))\nexcept Exception: pass\" | head -1000 || true"),
        ("certspotter", "curl -s --max-time 25 'https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(n for i in d for n in i.get('dns_names',[])))\nexcept Exception: pass\" | head -500 || true"),
        ("crtndstry", "crtndstry -d '{domain}' 2>/dev/null | head -300 || true"),
        ("sublist3r", "sublist3r -d '{domain}' -n 2>/dev/null | head -300 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=1800, depth="passive", provides=["artifact:subs_ct.txt"]),
    A("Recursive Sweep", "Recursive Sweep", "{artifacts}/subdomains/recursive.txt", [
        ("subfinder", "subfinder -d '{domain}' -recursive -all -silent 2>/dev/null | head -800 || true"),
        ("depth2", "subfinder -d '{domain}' -all -silent 2>/dev/null | head -200 | while read s; do subfinder -d \"$s\" -silent 2>/dev/null | head -50; done | head -800 || true"),
        ("resolve", "dnsx -silent -a 2>/dev/null <<< \"$(cat {artifacts}/subdomains/recursive.txt 2>/dev/null)\" | head -500 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=1800, depth="active", provides=["artifact:subs_recursive.txt"]),
    A("Resolve Subs", "Resolve Subs", "{artifacts}/subdomains/resolved.txt", discover=("merge", "cat {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -3000 || true"), cmds=[
        ("dnsx", "cat {targets} | dnsx -silent -a -resp -wd {artifacts}/wildcard_ips.txt 2>/dev/null | head -1000 || true"),
        ("puredns", "puredns resolve {targets} -r {artifacts}/resolvers.txt --quiet 2>/dev/null | head -1000 || true"),
        ("host", "head -100 {targets} | while read h; do host \"$h\" 2>/dev/null | grep -E 'has address|has IPv6'; done | head -500 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=1800, depth="confirm", provides=["artifact:subs.txt"]),
    A("Wildcard Drop", "Wildcard Drop", "{artifacts}/subdomains/wildcard_drop.txt", discover=("merge", "cat {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -2000 || true"), cmds=[
        ("wildcard", "cat {artifacts}/wildcard_ips.txt 2>/dev/null | head -20"),
        ("resolve", "head -300 {targets} | while read h; do ip=$(dig +short A \"$h\" 2>/dev/null | head -1); [ -n \"$ip\" ] && echo \"$h $ip\"; done | head -600 || true"),
        ("filter", "grep -vFf {artifacts}/wildcard_ips.txt <(dig +short A $(head -1 {targets}) 2>/dev/null) 2>/dev/null || true"),
    ], post=["dedupe"], timeout=900, depth="confirm"),
    A("Takeover Candidates", "Takeover Candidates", "{artifacts}/subdomains/takeover_candidates.txt", discover=("merge", "cat {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -1000 || true"), cmds=[
        ("cname", "cat {targets} | while read h; do c=$(dig +short CNAME \"$h\" 2>/dev/null | head -1); [ -n \"$c\" ] && echo \"$h $c\"; done | head -400 || true"),
        ("dangling", "cat {targets} | while read h; do c=$(dig +short CNAME \"$h\" 2>/dev/null | head -1); [ -n \"$c\" ] && ! host \"$c\" >/dev/null 2>&1 && echo \"DANGLING $h $c\"; done | head -200 || true"),
        ("nuclei", "nuclei -l {targets} -t http/takeovers/ -silent -nc 2>/dev/null | head -100 || true"),
    ], post=["dedupe"], timeout=1200, depth="confirm"),
    A("Subdomain Diff", "Subdomain Diff", "{artifacts}/subdomains/diff.txt", discover=("merge", "cat {artifacts}/subdomains/passive.txt {artifacts}/subdomains/active.txt 2>/dev/null | sort -u | head -2000 || true"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -2000 || true"),
        ("resolve", "cat {targets} | dnsx -silent 2>/dev/null | head -1000 || true"),
    ], post=["sort_unique"], timeout=600, depth="confirm"),
]

CAP_RECON_DNS_MAPPING = {"id": "recon.dns-mapping", "phase": "recon", "label": "DNS MAPPING", "summary": "Full record extraction, zone transfer, DNSSEC walk and mail auth posture", "risk": "R0", "noise": "low", "mitre": ["T1590"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:dns_records.txt"], "inputs": IN_DOMAIN}

ACTIONS_DNS_MAPPING = [
    A("Record Dump", "Record Dump", "{artifacts}/dns/records.txt", [
        ("any", "dig +noall +answer '{domain}' ANY 2>/dev/null | head -80 || true"),
        ("a", "dig +short A '{domain}' 2>/dev/null | sed 's/^/A\\t/'"),
        ("aaaa", "dig +short AAAA '{domain}' 2>/dev/null | sed 's/^/AAAA\\t/'"),
        ("cname", "dig +short CNAME '{domain}' 2>/dev/null | sed 's/^/CNAME\\t/'"),
        ("dnsx", "printf '%s\\n' '{domain}' | dnsx -silent -json -a -aaaa -cname -ns -mx -txt -soa -caa 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=300, tc="normal", depth="passive", provides=["artifact:dns_records.txt"]),
    A("Mail Auth", "Mail Auth", "{artifacts}/dns/mail_auth.txt", [
        ("mx", "dig +short MX '{domain}' 2>/dev/null | sed 's/^/MX\\t/'"),
        ("txt", "dig +short TXT '{domain}' 2>/dev/null | sed 's/^/TXT\\t/' | head -40"),
        ("spf", "dig +short TXT '{domain}' 2>/dev/null | grep -i 'v=spf1' | sed 's/^/SPF\\t/'"),
        ("dmarc", "dig +short TXT '_dmarc.{domain}' 2>/dev/null | sed 's/^/DMARC\\t/'"),
        ("dkim", "for s in default google selector1 selector2 k1 mail; do v=$(dig +short TXT \"$s._domainkey.{domain}\" 2>/dev/null); [ -n \"$v\" ] && echo \"DKIM\\t$s\\t$v\"; done | head -20"),
    ], post=["dedupe"], timeout=300, depth="passive", provides=["artifact:mail_auth.txt"]),
    A("Zone Transfer", "Zone Transfer", "{artifacts}/dns/zone_transfer.txt", discover=("ns", "dig +short NS '{domain}' 2>/dev/null | head -10"), cmds=[
        ("axfr", "cat {targets} | while read ns; do echo \"== $ns\"; dig AXFR '{domain}' @\"$ns\" +noall +answer 2>/dev/null | head -300; done"),
        ("dnsrecon", "dnsrecon -d '{domain}' -t axfr 2>/dev/null | head -300 || true"),
        ("fierce", "fierce --domain '{domain}' 2>/dev/null | head -200 || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:zone_transfer.txt"]),
    A("SOA NS", "SOA NS", "{artifacts}/dns/soa_ns.txt", [
        ("ns", "dig +short NS '{domain}' 2>/dev/null | sed 's/^/NS\\t/'"),
        ("soa", "dig +short SOA '{domain}' 2>/dev/null | sed 's/^/SOA\\t/'"),
        ("parent", "dig +noall +authority '{domain}' 2>/dev/null | head -40"),
        ("whois", "whois '{domain}' 2>/dev/null | grep -i 'name server' | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="passive", provides=["artifact:soa_ns.txt"]),
    A("Authoritative Trace", "Authoritative Trace", "{artifacts}/dns/trace.txt", [
        ("trace", "dig +trace '{domain}' 2>/dev/null | tail -150 || true"),
        ("zonewalk", "dnsrecon -d '{domain}' -t zonewalk 2>/dev/null | head -200 || true"),
        ("dnssec", "dig +dnssec '{domain}' DS 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("TXT Intel", "TXT Intel", "{artifacts}/dns/txt_intel.txt", [
        ("txt", "dig +short TXT '{domain}' 2>/dev/null | head -60"),
        ("sub", "for s in _dmarc _domainkey _acme-challenge _github-pages-challenge _amazonses; do dig +short TXT \"$s.{domain}\" 2>/dev/null; done | head -40"),
        ("caa", "dig +short CAA '{domain}' 2>/dev/null | head -20"),
        ("tlsa", "dig +short TLSA '_443._tcp.{domain}' 2>/dev/null | head -20"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("SRV Enum", "SRV Enum", "{artifacts}/dns/srv.txt", [
        ("srv", "for s in _sip._tcp _sip._udp _xmpp-server._tcp _ldap._tcp _kerberos._tcp _autodiscover._tcp; do dig +short SRV \"$s.{domain}\" 2>/dev/null | sed \"s|^|$s\\t|\"; done | head -60"),
        ("naptr", "dig +short NAPTR '{domain}' 2>/dev/null | head -20"),
        ("host", "host -t srv _ldap._tcp.{domain} 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("DNS Diff", "DNS Diff", "{artifacts}/dns/diff.txt", discover=("records", "dig +short A AAAA MX NS TXT '{domain}' 2>/dev/null | head -100"), cmds=[
        ("sorted", "sort -u {targets} 2>/dev/null | head -200"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("verify", "dig '{domain}' 2>/dev/null | grep -E 'status|ANSWER:' | head -10 || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Resolver Check", "Resolver Check", "{artifacts}/dns/resolvers.txt", [
        ("resolv", "cat /etc/resolv.conf 2>/dev/null | grep -E 'nameserver|search' | head -20"),
        ("public", "for r in 1.1.1.1 8.8.8.8 9.9.9.9; do dig +short +time=2 @$r '{domain}' A 2>/dev/null | sed \"s|^|$r\\t|\"; done | head -30"),
        ("soa", "dig SOA '{domain}' +short 2>/dev/null | head -5"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Record Summary", "Record Summary", "{artifacts}/dns/summary.txt", [
        ("count", "for t in A AAAA MX NS TXT SOA CAA; do echo \"$t $(dig +short $t '{domain}' 2>/dev/null | wc -l)\"; done"),
        ("ttl", "dig '{domain}' 2>/dev/null | grep -E '^[a-z0-9._-]+\\..*IN' | head -40 || true"),
        ("flags", "dig '{domain}' 2>/dev/null | grep -E 'flags:' | head -5 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAP_RECON_EMAIL_HARVESTING = {"id": "recon.email-harvesting", "phase": "recon", "label": "EMAIL HARVESTING", "summary": "Harvest emails and mail infrastructure from public sources", "risk": "R1", "noise": "low", "mitre": ["T1589"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:emails.txt"], "inputs": IN_DOMAIN + IN_LIMIT}

ACTIONS_EMAIL_HARVESTING = [
    A("Source Harvest", "Source Harvest", "{artifacts}/email/source.txt", [
        ("theharvester", "theHarvester -d '{domain}' -b duckduckgo -l {limit} 2>/dev/null | head -200 || true"),
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -100 || true"),
        ("hackertarget", "curl -s --max-time 25 'https://api.hackertarget.com/hostsearch/?q={domain}' 2>/dev/null | head -100 || true"),
    ], post=["extract_emails", "sort_unique"], timeout=600, depth="passive", provides=["artifact:emails.txt"]),
    A("All Sources", "All Sources", "{artifacts}/email/all.txt", [
        ("theharvester", "theHarvester -d '{domain}' -b all -l {limit} 2>/dev/null | head -400 || true"),
        ("pgp", "curl -s --max-time 25 'https://keys.openpgp.org/search?q=%40{domain}' 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -80 || true"),
        ("github", "curl -s --max-time 25 'https://api.github.com/search/users?q=@{domain}' 2>/dev/null | head -c 3000 || true"),
    ], post=["extract_emails", "sort_unique"], timeout=900, depth="passive"),
    A("Pattern Verify", "Pattern Verify", "{artifacts}/email/patterns.txt", discover=("names", "theHarvester -d '{domain}' -b all -l 100 2>/dev/null | grep -Eo '[a-zA-Z]+' | sort -u | head -20 || true"), cmds=[
        ("patterns", "for n in admin info support sales hr finance it dev ops; do echo \"$n@{domain}\"; done"),
        ("firstlast", "cat {targets} | head -10 | while read n; do echo \"$n@{domain}\"; echo \"$n.Admin@{domain}\"; done"),
        ("names", "cat {targets} | head -20"),
    ], post=["extract_emails", "sort_unique"], timeout=300, depth="active"),
    A("MX Infrastructure", "MX Infrastructure", "{artifacts}/email/mx.txt", discover=("mx", "dig +short MX '{domain}' 2>/dev/null | awk '{print $NF}' | head -10"), cmds=[
        ("hosts", "cat {targets} | head -20"),
        ("resolve", "cat {targets} | while read h; do dig +short A \"$h\" 2>/dev/null | sed \"s|^|$h\\t|\"; done | head -60"),
        ("banner", "cat {targets} | head -3 | while read h; do echo \"== $h\"; timeout 8 bash -c \"echo QUIT | nc -w 4 $h 25\" 2>/dev/null | head -6; done"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("SMTP Probe", "SMTP Probe", "{artifacts}/email/smtp.txt", discover=("mx", "dig +short MX '{domain}' 2>/dev/null | awk '{print $NF}' | head -5"), cmds=[
        ("ehlo", "cat {targets} | while read h; do echo \"== $h\"; timeout 8 bash -c \"printf 'EHLO probe\\r\\nQUIT\\r\\n' | nc -w 5 $h 25\" 2>/dev/null | head -12; done"),
        ("starttls", "cat {targets} | while read h; do echo \"== $h\"; timeout 8 bash -c \"printf 'EHLO x\\r\\nSTARTTLS\\r\\n' | nc -w 5 $h 25\" 2>/dev/null | grep -i starttls; done"),
        ("dmarc", "dig +short TXT _dmarc.{domain} 2>/dev/null | head -5"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Provider Fingerprint", "Provider Fingerprint", "{artifacts}/email/provider.txt", [
        ("spf", "dig +short TXT '{domain}' 2>/dev/null | grep -i 'v=spf1' | head -10"),
        ("mxprov", "dig +short MX '{domain}' 2>/dev/null | grep -Ei 'google|outlook|mimecast|proofpoint|zoho|proton|mailgun|sendgrid|amazonaws' | head -20"),
        ("dmarc", "dig +short TXT _dmarc.{domain} 2>/dev/null | head -10"),
        ("dkim", "for s in default selector1 google; do dig +short TXT \"$s._domainkey.{domain}\" 2>/dev/null | head -2; done"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Email Pivot", "Email Pivot", "{artifacts}/email/pivot.txt", discover=("emails", "cat {artifacts}/email/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | sort -u | head -20"), cmds=[
        ("localpart", "cat {targets} | cut -d@ -f1 | sort -u | head -40"),
        ("usernames", "cat {targets} | cut -d@ -f1 | while read u; do echo \"$u\"; echo \"$u.admin\"; done | head -60"),
        ("domain", "cat {targets} | cut -d@ -f2 | sort -u | head -10"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Email Dedupe", "Email Dedupe", "{artifacts}/email/dedupe.txt", discover=("merge", "cat {artifacts}/email/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | sort -u | head -500"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("domainfilter", "grep -F '@{domain}' {targets} 2>/dev/null | head -300 || true"),
        ("out", "cat {targets} 2>/dev/null | head -500"),
    ], post=["extract_emails", "sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Mail Score", "Mail Score", "{artifacts}/email/score.txt", [
        ("spfcount", "dig +short TXT '{domain}' 2>/dev/null | grep -ci 'v=spf1' || true"),
        ("dmarc", "dig +short TXT _dmarc.{domain} 2>/dev/null | grep -ci 'p=' || true"),
        ("dkimcount", "for s in default selector1 google; do dig +short TXT \"$s._domainkey.{domain}\" 2>/dev/null | wc -l; done | paste -sd+ | bc 2>/dev/null || true"),
        ("mxcount", "dig +short MX '{domain}' 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Mail Summary", "Mail Summary", "{artifacts}/email/summary.txt", [
        ("mx", "dig +short MX '{domain}' 2>/dev/null | head -20"),
        ("txt", "dig +short TXT '{domain}' 2>/dev/null | grep -Ei 'spf|dmarc|verification' | head -20"),
        ("hosts", "cat {artifacts}/email/*.txt 2>/dev/null | grep -Eo '([a-zA-Z0-9._-]+\\.[a-zA-Z]{2,})' | sort -u | head -60"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAP_RECON_WHOIS_INTELLIGENCE = {"id": "recon.whois-intelligence", "phase": "recon", "label": "WHOIS INTELLIGENCE", "summary": "WHOIS, RDAP, reverse WHOIS and registration pivots", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 600, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:whois.txt"], "inputs": IN_DOMAIN}

ACTIONS_WHOIS_INTELLIGENCE = [
    A("Registrant Lookup", "Registrant Lookup", "{artifacts}/whois/registrant.txt", [
        ("whois", "whois '{domain}' 2>/dev/null | head -200 || true"),
        ("fields", "whois '{domain}' 2>/dev/null | grep -Ei 'registrant|admin|tech|org|country|created|expiry' | head -60 || true"),
        ("status", "whois '{domain}' 2>/dev/null | grep -Ei 'status|registrar' | head -30 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive", provides=["artifact:whois.txt"]),
    A("RDAP Lookup", "RDAP Lookup", "{artifacts}/whois/rdap.json", [
        ("rdap", "curl -sL --max-time 25 'https://rdap.org/domain/{domain}' 2>/dev/null | head -c 20000 || true"),
        ("iana", "whois -h whois.iana.org '{domain}' 2>/dev/null | head -40 || true"),
        ("root", "dig +short '{domain}' NS 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive", provides=["artifact:rdap.json"]),
    A("Reverse Whois", "Reverse Whois", "{artifacts}/whois/reverse.txt", discover=("org", "whois '{domain}' 2>/dev/null | grep -Ei '^(orgname|registrant organization|org-name):' | head -3 | cut -d: -f2- | sed 's/^ *//'"), cmds=[
        ("org", "cat {targets} 2>/dev/null | head -5"),
        ("search", "cat {targets} 2>/dev/null | head -2 | while read o; do curl -s --max-time 20 \"https://api.hackertarget.com/whois/?q=$o\" 2>/dev/null | head -40; done"),
        ("domains", "cat {targets} 2>/dev/null | head -2 | while read o; do curl -s --max-time 20 \"https://rdap.org/entities?fn=$o\" 2>/dev/null | head -c 3000; done"),
    ], post=["dedupe"], timeout=300, depth="active", provides=["artifact:reverse_whois.txt"]),
    A("NS Pivot", "NS Pivot", "{artifacts}/whois/ns_pivot.txt", [
        ("ns", "dig +short NS '{domain}' 2>/dev/null | sed 's/\\.$//' | head -20"),
        ("soa", "dig +short SOA '{domain}' 2>/dev/null | head -5"),
        ("same_ns", "for n in $(dig +short NS '{domain}' 2>/dev/null | head -3); do dig +short \"$n\" A 2>/dev/null; done | head -20"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive", provides=["artifact:ns_pivot.txt"]),
    A("Registrar Trace", "Registrar Trace", "{artifacts}/whois/registrar.txt", [
        ("registrar", "whois '{domain}' 2>/dev/null | grep -i 'registrar' | head -10 || true"),
        ("abuse", "whois '{domain}' 2>/dev/null | grep -Ei 'abuse|email' | head -20 || true"),
        ("dates", "whois '{domain}' 2>/dev/null | grep -Ei 'creation|expir|updated' | head -10 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive"),
    A("Contact Pivot", "Contact Pivot", "{artifacts}/whois/contacts.txt", [
        ("emails", "whois '{domain}' 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -20 || true"),
        ("phones", "whois '{domain}' 2>/dev/null | grep -Eo '\\+?[0-9][0-9 .()-]{7,}' | head -20 || true"),
        ("orgs", "whois '{domain}' 2>/dev/null | grep -Ei 'org|company|name:' | head -20 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive"),
    A("Expiry Watch", "Expiry Watch", "{artifacts}/whois/expiry.txt", [
        ("dates", "whois '{domain}' 2>/dev/null | grep -Ei 'expir' | head -10 || true"),
        ("rdap", "curl -sL --max-time 20 'https://rdap.org/domain/{domain}' 2>/dev/null | grep -Eo '\"eventAction\":\"[a-z]+\",\"eventDate\":\"[^\"]+' | head -10 || true"),
        ("status", "whois '{domain}' 2>/dev/null | grep -Ei 'status' | head -10 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive"),
    A("Registrant Summary", "Registrant Summary", "{artifacts}/whois/summary.txt", [
        ("org", "whois '{domain}' 2>/dev/null | grep -Ei 'registrant|org' | head -20 || true"),
        ("country", "whois '{domain}' 2>/dev/null | grep -Ei 'country' | head -10 || true"),
        ("ns", "dig +short NS '{domain}' 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=120, tc="short", depth="confirm"),
    A("Domain Age", "Domain Age", "{artifacts}/whois/age.txt", [
        ("created", "whois '{domain}' 2>/dev/null | grep -Ei 'creation date|created' | head -5 || true"),
        ("rdap", "curl -sL --max-time 20 'https://rdap.org/domain/{domain}' 2>/dev/null | grep -o '\"registration\"[^,]*' | head -5 || true"),
        ("epoch", "date -u +%s"),
    ], post=["dedupe"], timeout=120, tc="short", depth="confirm"),
    A("Whois Consolidate", "Whois Consolidate", "{artifacts}/whois/consolidated.txt", [
        ("merge", "find {artifacts}/whois -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1000 || true"),
        ("hosts", "find {artifacts}/whois -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-zA-Z0-9._-]+\\.[a-zA-Z]{2,})' | head -200 || true"),
        ("emails", "find {artifacts}/whois -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAP_RECON_CERTIFICATE_INTEL = {"id": "recon.certificate-intel", "phase": "recon", "label": "CERTIFICATE INTEL", "summary": "Certificate SANs, metadata, expiry audit and TLS inventory", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:certs.txt"], "inputs": IN_DOMAIN + IN_PORT}

ACTIONS_CERTIFICATE_INTEL = [
    A("SAN Harvest", "SAN Harvest", "{artifacts}/certs/san.txt", [
        ("tlsx", "tlsx -u '{domain}' -san -cn -silent 2>/dev/null | head -200 || true"),
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n print('\\n'.join(sorted(set(n for x in d for n in x.get('name_value','').split()))))\nexcept Exception: pass\" | head -500 || true"),
        ("openssl", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | head -40 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=600, depth="passive", provides=["artifact:certs.txt"]),
    A("Cert Metadata", "Cert Metadata", "{artifacts}/certs/metadata.txt", [
        ("subject", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -subject -issuer -dates -serial 2>/dev/null | head -20 || true"),
        ("fingerprint", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | head -5 || true"),
        ("tlsx", "tlsx -u '{domain}' -expired -self-signed -mismatched -silent 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=300, depth="passive", provides=["artifact:cert_meta.txt"]),
    A("Expiry Audit", "Expiry Audit", "{artifacts}/certs/expiry.txt", [
        ("enddate", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | head -3 || true"),
        ("days", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -checkend 2592000 2>/dev/null | head -3 || true"),
        ("tlsx", "tlsx -u '{domain}' -expired -silent 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=300, depth="passive", provides=["artifact:cert_expiry.txt"]),
    A("TLS Inventory", "TLS Inventory", "{artifacts}/certs/tls.txt", [
        ("versions", "nmap -Pn -p {port} --script ssl-enum-ciphers '{domain}' 2>/dev/null | head -80 || true"),
        ("sslscan", "sslscan --no-colour {domain}:{port} 2>/dev/null | head -80 || true"),
        ("tlsx", "tlsx -u '{domain}' -tls-version -cipher -silent 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:tls.txt"]),
    A("JARM Cluster", "JARM Cluster", "{artifacts}/certs/jarm.txt", [
        ("jarm", "httpx -u '{domain}' -jarm -silent 2>/dev/null | head -20 || true"),
        ("favicon", "httpx -u '{domain}' -favicon -silent 2>/dev/null | head -20 || true"),
        ("server", "curl -sI --max-time 15 'https://{domain}' 2>/dev/null | grep -Ei 'server|x-powered' | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("CT Subdomains", "CT Subdomains", "{artifacts}/certs/ct_subs.txt", [
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | sort -u | head -300 || true"),
        ("certspotter", "curl -s --max-time 25 'https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | sort -u | head -300 || true"),
        ("tlsx", "tlsx -u '{domain}' -san -silent 2>/dev/null | head -100 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=600, depth="passive"),
    A("Chain Check", "Chain Check", "{artifacts}/certs/chain.txt", [
        ("chain", "echo | openssl s_client -connect {domain}:{port} -servername {domain} -showcerts 2>/dev/null | grep -E 'subject=|issuer=|Verify return' | head -20 || true"),
        ("verify", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | grep -E 'Verify return code' | head -5 || true"),
        ("ocsp", "echo | openssl s_client -connect {domain}:{port} -servername {domain} -status 2>/dev/null | grep -A2 'OCSP Response' | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Cert Diff", "Cert Diff", "{artifacts}/certs/diff.txt", discover=("san", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | grep -Eo '[a-z0-9.*_-]+\\.[a-z]{2,}' | sort -u | head -50"), cmds=[
        ("names", "cat {targets} 2>/dev/null | head -60"),
        ("resolve", "cat {targets} 2>/dev/null | head -30 | while read h; do dig +short A \"$h\" 2>/dev/null | sed \"s|^|$h\\t|\"; done | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("TLS Summary", "TLS Summary", "{artifacts}/certs/summary.txt", [
        ("protocols", "nmap -Pn -p {port} --script ssl-enum-ciphers '{domain}' 2>/dev/null | grep -Ei 'TLSv|SSLv' | head -20 || true"),
        ("grade", "sslscan --no-colour {domain}:{port} 2>/dev/null | grep -Ei 'SSLv|TLSv|weak|accepted' | head -30 || true"),
        ("expiry", "echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -dates 2>/dev/null | head -5 || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Cert Consolidate", "Cert Consolidate", "{artifacts}/certs/consolidated.txt", [
        ("merge", "find {artifacts}/certs -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1500 || true"),
        ("hosts", "find {artifacts}/certs -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -300 || true"),
        ("ports", "find {artifacts}/certs -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo ':[0-9]{2,5}' | head -50 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAP_RECON_ASN_MAPPING = {"id": "recon.asn-mapping", "phase": "recon", "label": "ASN MAPPING", "summary": "Map domains and IPs to ASN, prefixes and peers", "risk": "R1", "noise": "low", "mitre": ["T1590"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 600, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:asn.txt"], "inputs": IN_TARGET}

ACTIONS_ASN_MAPPING = [
    A("ASN Lookup", "ASN Lookup", "{artifacts}/asn/lookup.txt", discover=("ip", "dig +short A '{target}' 2>/dev/null | head -1"), cmds=[
        ("ip", "cat {targets} 2>/dev/null | head -3"),
        ("whois", "cat {targets} 2>/dev/null | head -1 | while read ip; do whois \"$ip\" 2>/dev/null | grep -Ei 'origin|asn|netname|orgname|cidr' | head -40; done"),
        ("bgp", "cat {targets} 2>/dev/null | head -1 | while read ip; do curl -s --max-time 20 \"https://api.bgpview.io/ip/$ip\" 2>/dev/null | head -c 4000; done"),
        ("asnmap", "asnmap -d '{target}' -silent 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=300, depth="passive", provides=["artifact:asn.txt"]),
    A("Prefix Mapping", "Prefix Mapping", "{artifacts}/asn/prefixes.txt", discover=("asn", "whois $(dig +short A '{target}' 2>/dev/null | head -1) 2>/dev/null | grep -Eio 'origin:\\s*AS[0-9]+' | grep -Eo 'AS[0-9]+' | head -3"), cmds=[
        ("asn", "cat {targets} 2>/dev/null | head -5"),
        ("routes", "cat {targets} 2>/dev/null | head -3 | while read a; do whois -h whois.radb.net -- \"-i origin $a\" 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -60; done"),
        ("bgpview", "cat {targets} 2>/dev/null | head -2 | while read a; do curl -s --max-time 20 \"https://api.bgpview.io/asn/${a#AS}/prefixes\" 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -60; done"),
    ], post=["extract_cidr", "sort_unique"], timeout=600, depth="passive", provides=["artifact:prefixes.txt"]),
    A("Org Enrich", "Org Enrich", "{artifacts}/asn/org.txt", [
        ("whois", "whois '{target}' 2>/dev/null | grep -Ei 'org-name|orgname|descr|country|as-name' | head -40 || true"),
        ("bgpview", "curl -s --max-time 20 'https://api.bgpview.io/asn/{target}' 2>/dev/null | head -c 4000 || true"),
        ("rdap", "curl -s --max-time 20 'https://rdap.arin.net/registry/ip/{target}' 2>/dev/null | head -c 3000 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
    A("Prefix Origin", "Prefix Origin", "{artifacts}/asn/origin.txt", [
        ("whois", "whois '{target}' 2>/dev/null | grep -Ei 'route|origin|mnt-by|cidr|netrange' | head -60 || true"),
        ("bgp", "curl -s --max-time 20 'https://api.bgpview.io/prefix/{target}' 2>/dev/null | head -c 4000 || true"),
        ("ipinfo", "curl -s --max-time 20 'https://ipinfo.io/{target}/json' 2>/dev/null | head -c 2000 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
    A("Peer Map", "Peer Map", "{artifacts}/asn/peers.txt", [
        ("peers", "curl -s --max-time 20 'https://api.bgpview.io/asn/{target}/peers' 2>/dev/null | grep -Eo '\"asn\":[0-9]+|\"name\":\"[^\"]+' | head -80 || true"),
        ("upstreams", "curl -s --max-time 20 'https://api.bgpview.io/asn/{target}/upstreams' 2>/dev/null | grep -Eo '\"asn\":[0-9]+|\"name\":\"[^\"]+' | head -80 || true"),
        ("downstreams", "curl -s --max-time 20 'https://api.bgpview.io/asn/{target}/downstreams' 2>/dev/null | grep -Eo '\"asn\":[0-9]+|\"name\":\"[^\"]+' | head -80 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
    A("ASN Domains", "ASN Domains", "{artifacts}/asn/domains.txt", [
        ("reverse", "curl -s --max-time 25 'https://api.hackertarget.com/reverseiplookup/?q={target}' 2>/dev/null | head -100 || true"),
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{target}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | head -100 || true"),
        ("ptr", "for i in 1 2 3; do dig +short -x \"$(echo {target} | sed \"s/\\.[0-9]*$/$(printf '.%s' $i)/\")\" 2>/dev/null; done | head -20"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=300, depth="passive"),
    A("Netblock Expand", "Netblock Expand", "{artifacts}/asn/netblock.txt", discover=("cidr", "whois $(dig +short A '{target}' 2>/dev/null | head -1) 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -3"), cmds=[
        ("cidr", "cat {targets} 2>/dev/null | head -5"),
        ("mapcidr", "cat {targets} 2>/dev/null | head -2 | while read c; do echo \"$c\" | mapcidr -silent -max-ips 256 2>/dev/null | head -60; done"),
        ("count", "cat {targets} 2>/dev/null | head -2 | while read c; do echo \"$c\"; done | wc -l"),
    ], post=["extract_ips", "sort_unique"], timeout=300, depth="active"),
    A("Geo Check", "Geo Check", "{artifacts}/asn/geo.txt", [
        ("ipinfo", "curl -s --max-time 15 'https://ipinfo.io/{target}/json' 2>/dev/null | head -c 1500 || true"),
        ("asn", "dig +short '{target}' A 2>/dev/null | head -3"),
        ("country", "curl -s --max-time 15 'https://ipinfo.io/{target}/country' 2>/dev/null | head -3 || true"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive"),
    A("ASN Diff", "ASN Diff", "{artifacts}/asn/diff.txt", discover=("asn", "whois $(dig +short A '{target}' 2>/dev/null | head -1) 2>/dev/null | grep -Eio 'AS[0-9]+' | sort -u | head -5"), cmds=[
        ("list", "cat {targets} 2>/dev/null | head -10"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("verify", "cat {targets} 2>/dev/null | head -3 | while read a; do whois -h whois.radb.net -- \"-i origin $a\" 2>/dev/null | grep -c route; done"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("ASN Summary", "ASN Summary", "{artifacts}/asn/summary.txt", [
        ("asn", "whois $(dig +short A '{target}' 2>/dev/null | head -1) 2>/dev/null | grep -Ei 'origin|asn|netname' | head -20 || true"),
        ("prefixes", "whois $(dig +short A '{target}' 2>/dev/null | head -1) 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -20 || true"),
        ("org", "whois $(dig +short A '{target}' 2>/dev/null | head -1) 2>/dev/null | grep -Ei 'orgname|descr' | head -10 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
]

CAP_RECON_IP_INTELLIGENCE = {"id": "recon.ip-intelligence", "phase": "recon", "label": "IP INTELLIGENCE", "summary": "IP reputation, geo, ASN and reverse DNS intelligence", "risk": "R1", "noise": "low", "mitre": ["T1590"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 600, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:ip_intel.txt"], "inputs": IN_IP}

ACTIONS_IP_INTELLIGENCE = [
    A("IP Reputation", "IP Reputation", "{artifacts}/ipintel/reputation.txt", [
        ("ipinfo", "curl -s --max-time 15 'https://ipinfo.io/{ip}/json' 2>/dev/null | head -c 2000 || true"),
        ("greynoise", "curl -s --max-time 15 'https://api.greynoise.io/v3/community/{ip}' 2>/dev/null | head -c 2000 || true"),
        ("ptr", "dig +short -x '{ip}' 2>/dev/null | head -10 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive", provides=["artifact:ip_intel.txt"]),
    A("Geo ASN", "Geo ASN", "{artifacts}/ipintel/geo.txt", [
        ("geo", "curl -s --max-time 15 'https://ipinfo.io/{ip}/json' 2>/dev/null | grep -Eo '\"(city|region|country|org|loc)\": ?\"[^\"]+' | head -10 || true"),
        ("whois", "whois '{ip}' 2>/dev/null | grep -Ei 'orgname|netrange|cidr|country' | head -30 || true"),
        ("asn", "curl -s --max-time 15 'https://api.bgpview.io/ip/{ip}' 2>/dev/null | grep -Eo '\"asn\":[0-9]+|\"name\":\"[^\"]+' | head -10 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Reverse DNS", "Reverse DNS", "{artifacts}/ipintel/reverse.txt", [
        ("ptr", "dig +short -x '{ip}' 2>/dev/null | head -20 || true"),
        ("host", "host '{ip}' 2>/dev/null | head -10 || true"),
        ("hackertarget", "curl -s --max-time 20 'https://api.hackertarget.com/reverseiplookup/?q={ip}' 2>/dev/null | head -80 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=180, tc="short", depth="passive"),
    A("Netblock Expand", "Netblock Expand", "{artifacts}/ipintel/netblock.txt", discover=("cidr", "whois '{ip}' 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -2"), cmds=[
        ("cidr", "cat {targets} 2>/dev/null | head -3"),
        ("expand", "cat {targets} 2>/dev/null | head -1 | while read c; do echo \"$c\" | mapcidr -silent -max-ips 256 2>/dev/null | head -100; done"),
        ("count", "cat {targets} 2>/dev/null | head -1 | wc -l"),
    ], post=["extract_ips", "sort_unique"], timeout=300, depth="active"),
    A("Port Peek", "Port Peek", "{artifacts}/ipintel/ports.txt", [
        ("nmap", "nmap -Pn -n --top-ports 50 -T4 '{ip}' 2>/dev/null | grep -E '^[0-9]+/' | head -60 || true"),
        ("nc", "for p in 22 80 443 445 3389; do timeout 3 bash -c \"</dev/tcp/{ip}/$p\" 2>/dev/null && echo \"open $p\"; done"),
        ("httpx", "printf '%s\\n' http://{ip} https://{ip} | httpx -silent -status-code -title 2>/dev/null | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("IP Pivot", "IP Pivot", "{artifacts}/ipintel/pivot.txt", [
        ("hostnames", "dig +short -x '{ip}' 2>/dev/null | head -10"),
        ("siblings", "curl -s --max-time 20 'https://api.hackertarget.com/reverseiplookup/?q={ip}' 2>/dev/null | head -40 || true"),
        ("cert", "echo | openssl s_client -connect {ip}:443 2>/dev/null | openssl x509 -noout -subject 2>/dev/null | head -5 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Reputation Detail", "Reputation Detail", "{artifacts}/ipintel/reputation_detail.txt", [
        ("greynoise", "curl -s --max-time 15 'https://api.greynoise.io/v3/community/{ip}' 2>/dev/null | head -c 2000 || true"),
        ("abuse", "curl -s --max-time 15 'https://api.abuseipdb.com/api/v2/check?ipAddress={ip}' 2>/dev/null | head -c 2000 || true"),
        ("ptr", "dig +short -x '{ip}' 2>/dev/null | head -5"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("IP Diff", "IP Diff", "{artifacts}/ipintel/diff.txt", discover=("resolved", "dig +short A '{ip}' 2>/dev/null | head -5"), cmds=[
        ("list", "cat {targets} 2>/dev/null | head -10"),
        ("reverse", "cat {targets} 2>/dev/null | head -3 | while read a; do dig +short -x \"$a\" 2>/dev/null; done | head -20"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("IP Summary", "IP Summary", "{artifacts}/ipintel/summary.txt", [
        ("org", "whois '{ip}' 2>/dev/null | grep -Ei 'orgname|netname|descr' | head -10 || true"),
        ("country", "whois '{ip}' 2>/dev/null | grep -Ei 'country' | head -5 || true"),
        ("ptr", "dig +short -x '{ip}' 2>/dev/null | head -5 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("IP Consolidate", "IP Consolidate", "{artifacts}/ipintel/consolidated.txt", [
        ("merge", "find {artifacts}/ipintel -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("hosts", "find {artifacts}/ipintel -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -200 || true"),
        ("ips", "find {artifacts}/ipintel -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | head -200 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAP_RECON_CLOUD_STORAGE = {"id": "recon.cloud-storage", "phase": "recon", "label": "CLOUD STORAGE", "summary": "Discover exposed buckets and audit storage permissions", "risk": "R1", "noise": "low", "mitre": ["T1530"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:cloud_buckets.txt"], "inputs": IN_TARGET}

ACTIONS_CLOUD_STORAGE = [
    A("Bucket Enum", "Bucket Enum", "{artifacts}/cloud/buckets.txt", [
        ("cloud_enum", "cloud_enum -k '{target}' -l {artifacts}/cloud/enum_raw.txt -t 20 2>/dev/null | head -200 || true"),
        ("s3", "for n in $(echo '{target}' | cut -d. -f1) $(echo '{target}' | cut -d. -f1)-dev $(echo '{target}' | cut -d. -f1)-backup; do curl -s -o /dev/null -w \"%{http_code} s3://$n\\n\" --max-time 8 \"https://$n.s3.amazonaws.com\"; done"),
        ("gcs", "for n in $(echo '{target}' | cut -d. -f1) $(echo '{target}' | cut -d. -f1)-assets; do curl -s -o /dev/null -w \"%{http_code} gs://$n\\n\" --max-time 8 \"https://storage.googleapis.com/$n\"; done"),
        ("azure", "for n in $(echo '{target}' | cut -d. -f1) $(echo '{target}' | cut -d. -f1)-files; do curl -s -o /dev/null -w \"%{http_code} az://$n\\n\" --max-time 8 \"https://$n.blob.core.windows.net/?comp=list\"; done"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:cloud_buckets.txt"]),
    A("Permission Audit", "Permission Audit", "{artifacts}/cloud/permissions.txt", discover=("buckets", "grep -E '^200' {artifacts}/cloud/buckets.txt 2>/dev/null | awk '{print $2}' | head -10"), cmds=[
        ("list", "cat {targets} 2>/dev/null | head -10"),
        ("s3_list", "cat {targets} 2>/dev/null | grep s3:// | head -5 | sed 's#s3://##' | while read b; do echo \"== $b\"; curl -s --max-time 10 \"https://$b.s3.amazonaws.com/?list-type=2\" | head -c 600; echo; done"),
        ("gcs_list", "cat {targets} 2>/dev/null | grep gs:// | head -5 | sed 's#gs://##' | while read b; do echo \"== $b\"; curl -s --max-time 10 \"https://storage.googleapis.com/storage/v1/b/$b/o?maxResults=10\" | head -c 600; echo; done"),
    ], post=["dedupe"], timeout=300, depth="active", provides=["artifact:cloud_permissions.txt"]),
    A("Provider Guess", "Provider Guess", "{artifacts}/cloud/provider.txt", [
        ("cname", "dig +short CNAME '{target}' 2>/dev/null | head -10"),
        ("headers", "curl -sI --max-time 15 'https://{target}' 2>/dev/null | grep -Ei 'server|x-amz|x-goog|x-ms|cf-ray' | head -20"),
        ("hints", "for d in www assets static cdn files media; do host \"$d.{domain}\" 2>/dev/null | grep -Ei 'amazonaws|cloudfront|google|azure|digitalocean'; done | head -20"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Name Fuzz", "Name Fuzz", "{artifacts}/cloud/name_fuzz.txt", discover=("variants", "python3 -c \"b='{target}'.split('.')[0]; s=['','-dev','-prod','-stage','-backup','-assets','-public','-private','-media','-files','-static','-cdn']; print('\\n'.join(b+x for x in s))\" 2>/dev/null | head -20"), cmds=[
        ("variants", "cat {targets} 2>/dev/null | head -20"),
        ("s3head", "cat {targets} 2>/dev/null | head -12 | while read n; do c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 \"https://$n.s3.amazonaws.com\"); [ \"$c\" != \"404\" ] && echo \"$c s3://$n\"; done"),
        ("gcshead", "cat {targets} 2>/dev/null | head -12 | while read n; do c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 \"https://storage.googleapis.com/$n\"); [ \"$c\" != \"404\" ] && echo \"$c gs://$n\"; done"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Policy Read", "Policy Read", "{artifacts}/cloud/policy.txt", discover=("bucket", "grep -E '^200' {artifacts}/cloud/buckets.txt 2>/dev/null | awk '{print $2}' | head -5"), cmds=[
        ("s3acl", "cat {targets} 2>/dev/null | grep s3:// | head -3 | sed 's#s3://##' | while read b; do curl -s --max-time 10 \"https://$b.s3.amazonaws.com/?acl\" | head -c 500; echo; done"),
        ("s3policy", "cat {targets} 2>/dev/null | grep s3:// | head -3 | sed 's#s3://##' | while read b; do curl -s --max-time 10 \"https://$b.s3.amazonaws.com/?policy\" | head -c 500; echo; done"),
        ("awscli", "cat {targets} 2>/dev/null | grep s3:// | head -3 | sed 's#s3://##' | while read b; do aws s3api get-bucket-acl --bucket \"$b\" 2>/dev/null | head -20; done"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Object Probe", "Object Probe", "{artifacts}/cloud/objects.txt", discover=("bucket", "grep -E '^200' {artifacts}/cloud/buckets.txt 2>/dev/null | awk '{print $2}' | head -3"), cmds=[
        ("common", "cat {targets} 2>/dev/null | grep s3:// | head -2 | sed 's#s3://##' | while read b; do for f in index.html robots.txt backup.zip .env config.json; do c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 \"https://$b.s3.amazonaws.com/$f\"); [ \"$c\" = \"200\" ] && echo \"$b/$f\"; done; done"),
        ("listing", "cat {targets} 2>/dev/null | head -3 | while read b; do echo \"$b\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Cloud Pivot", "Cloud Pivot", "{artifacts}/cloud/pivot.txt", [
        ("buckets", "cat {artifacts}/cloud/buckets.txt 2>/dev/null | head -20 || true"),
        ("hosts", "grep -E '^200' {artifacts}/cloud/buckets.txt 2>/dev/null | awk '{print $2}' | sed 's#.*://##' | head -20 || true"),
        ("resolve", "grep -E '^200' {artifacts}/cloud/buckets.txt 2>/dev/null | awk '{print $2}' | sed 's#.*://##' | head -5 | while read h; do dig +short \"$h\" 2>/dev/null | head -2; done"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Bucket Diff", "Bucket Diff", "{artifacts}/cloud/diff.txt", discover=("known", "cat {artifacts}/cloud/buckets.txt 2>/dev/null | awk '{print $2}' | sort -u | head -30"), cmds=[
        ("list", "cat {targets} 2>/dev/null | head -30"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("verify", "cat {targets} 2>/dev/null | head -5 | sed 's#.*://##' | while read b; do curl -s -o /dev/null -w \"%{http_code} $b\\n\" --max-time 6 \"https://$b.s3.amazonaws.com\"; done"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Cloud Summary", "Cloud Summary", "{artifacts}/cloud/summary.txt", [
        ("open", "grep -E '^200' {artifacts}/cloud/buckets.txt 2>/dev/null | head -20 || true"),
        ("denied", "grep -E '^403' {artifacts}/cloud/buckets.txt 2>/dev/null | head -20 || true"),
        ("providers", "grep -Eo 's3://|gs://|az://' {artifacts}/cloud/buckets.txt 2>/dev/null | sort | uniq -c"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Cloud Consolidate", "Cloud Consolidate", "{artifacts}/cloud/consolidated.txt", [
        ("merge", "find {artifacts}/cloud -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1200 || true"),
        ("buckets", "grep -E 's3://|gs://|az://' {artifacts}/cloud/*.txt 2>/dev/null | head -200 || true"),
        ("hosts", "find {artifacts}/cloud -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAP_RECON_USERNAME_DISCOVERY = {"id": "recon.username-discovery", "phase": "recon", "label": "USERNAME DISCOVERY", "summary": "Enumerate usernames across platforms and correlate profiles", "risk": "R1", "noise": "low", "mitre": ["T1589"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:usernames.txt"], "inputs": IN_USER}

ACTIONS_USERNAME_DISCOVERY = [
    A("Username Enum", "Username Enum", "{artifacts}/username/enum.txt", [
        ("sherlock", "sherlock '{username}' --timeout 8 --print-found 2>/dev/null | head -120 || true"),
        ("whatsmyname", "curl -s --max-time 25 'https://whatsmyname.app/?q={username}' 2>/dev/null | grep -Eo 'https?://[^\"<> ]+' | head -80 || true"),
        ("github", "curl -s --max-time 15 'https://api.github.com/users/{username}' 2>/dev/null | head -c 1500 || true"),
        ("gitlab", "curl -s --max-time 15 'https://gitlab.com/api/v4/users?username={username}' 2>/dev/null | head -c 1000 || true"),
    ], post=["dedupe"], timeout=600, depth="passive", provides=["artifact:usernames.txt"]),
    A("Profile Correlation", "Profile Correlation", "{artifacts}/username/profiles.txt", discover=("urls", "cat {artifacts}/username/enum.txt 2>/dev/null | grep -Eo 'https?://[^ ]+' | sort -u | head -20"), cmds=[
        ("urls", "cat {targets} 2>/dev/null | head -20"),
        ("titles", "cat {targets} 2>/dev/null | head -10 | while read u; do echo \"== $u\"; curl -s -m 8 \"$u\" 2>/dev/null | grep -Eo '<title>[^<]*' | head -2; done"),
        ("status", "cat {targets} 2>/dev/null | head -10 | while read u; do curl -s -o /dev/null -w \"%{http_code} $u\\n\" -m 8 \"$u\"; done"),
    ], post=["dedupe"], timeout=300, depth="active", provides=["artifact:profiles.txt"]),
    A("Platform Check", "Platform Check", "{artifacts}/username/platforms.txt", [
        ("direct", "for p in github.com twitter.com instagram.com linkedin.com reddit.com keybase.io; do curl -s -o /dev/null -w \"%{http_code} $p/{username}\\n\" -m 8 \"https://$p/{username}\"; done"),
        ("keys", "curl -s --max-time 15 'https://keys.openpgp.org/search?q={username}' 2>/dev/null | head -c 1000 || true"),
        ("npm", "curl -s --max-time 15 'https://registry.npmjs.org/~{username}' 2>/dev/null | head -c 800 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Email Pattern", "Email Pattern", "{artifacts}/username/email_patterns.txt", [
        ("patterns", "for d in {domain} example.com; do echo \"{username}@$d\"; echo \"{username}.admin@$d\"; echo \"admin@{username}\"; done"),
        ("variants", "echo '{username}' | sed 's/[._-]/ /g' | awk '{print $1\".\"$2\"@{domain}\"; print substr($1,1,1)$2\"@{domain}\"}'"),
        ("mx", "dig +short MX '{domain}' 2>/dev/null | head -5"),
    ], post=["extract_emails", "sort_unique"], timeout=120, tc="short", depth="passive"),
    A("Social Pivot", "Social Pivot", "{artifacts}/username/social.txt", [
        ("profiles", "cat {artifacts}/username/enum.txt 2>/dev/null | head -30 || true"),
        ("search", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=%22{username}%22' 2>/dev/null | grep -Eo 'https?://[^\"&<> ]+' | grep -v duckduckgo | head -40 || true"),
        ("mentions", "curl -s --max-time 20 'https://api.github.com/search/users?q={username}' 2>/dev/null | grep -Eo '\"html_url\": \"[^\"]+' | head -10 || true"),
    ], post=["dedupe"], timeout=240, depth="active"),
    A("Identity Diff", "Identity Diff", "{artifacts}/username/diff.txt", discover=("handles", "echo '{username}'; echo '{username}1'; echo '{username}_'; echo 'the{username}'"), cmds=[
        ("handles", "cat {targets} 2>/dev/null | head -10"),
        ("check", "cat {targets} 2>/dev/null | head -4 | while read u; do curl -s -o /dev/null -w \"%{http_code} github $u\\n\" -m 6 \"https://github.com/$u\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Username Summary", "Username Summary", "{artifacts}/username/summary.txt", [
        ("found", "cat {artifacts}/username/*.txt 2>/dev/null | grep -Eo 'https?://[^ ]+' | sort -u | head -40 || true"),
        ("platforms", "cat {artifacts}/username/*.txt 2>/dev/null | grep -Eo '(github|twitter|instagram|linkedin|reddit|gitlab|npm)' | sort | uniq -c"),
        ("emails", "cat {artifacts}/username/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -20 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Username Consolidate", "Username Consolidate", "{artifacts}/username/consolidated.txt", [
        ("merge", "find {artifacts}/username -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("urls", "find {artifacts}/username -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -200 || true"),
        ("handles", "find {artifacts}/username -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '@[a-z0-9_]{3,}' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Handle Variants", "Handle Variants", "{artifacts}/username/variants.txt", [
        ("variants", "echo '{username}'; echo '{username}_'; echo '{username}1'; echo 'real{username}'; echo '{username}hq'"),
        ("check", "for u in '{username}' '{username}_' '{username}1'; do curl -s -o /dev/null -w \"%{http_code} $u\\n\" -m 6 \"https://github.com/$u\"; done"),
        ("count", "printf '%s\\n' '{username}' '{username}_' '{username}1' | wc -l"),
    ], post=["sort_unique"], timeout=120, tc="short", depth="confirm"),
    A("Username External", "Username External", "{artifacts}/username/external.txt", [
        ("crtsh", "curl -s --max-time 20 'https://crt.sh/?q=%25.{username}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | head -80 || true"),
        ("wayback", "curl -s --max-time 20 'https://web.archive.org/cdx/search/cdx?url=*.{username}/*&output=text&fl=original&limit=60' 2>/dev/null | head -60 || true"),
        ("urlscan", "curl -s --max-time 20 'https://urlscan.io/api/v1/search/?q={username}' 2>/dev/null | head -c 2000 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
]

CAP_RECON_OSINT_PEOPLE = {"id": "recon.osint-people", "phase": "recon", "label": "OSINT PEOPLE", "summary": "People and identity OSINT with profile correlation", "risk": "R1", "noise": "low", "mitre": ["T1589"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:people.txt"], "inputs": IN_USER + IN_DOMAIN}

ACTIONS_OSINT_PEOPLE = [
    A("People Search", "People Search", "{artifacts}/people/search.txt", [
        ("theharvester", "theHarvester -d '{domain}' -b linkedin -l 100 2>/dev/null | head -150 || true"),
        ("github", "curl -s --max-time 20 'https://api.github.com/search/users?q=@{domain}' 2>/dev/null | grep -Eo '\"login\": \"[^\"]+' | head -40 || true"),
        ("pgp", "curl -s --max-time 20 'https://keys.openpgp.org/search?q=%40{domain}' 2>/dev/null | head -c 2000 || true"),
    ], post=["dedupe"], timeout=600, depth="passive", provides=["artifact:people.txt"]),
    A("Profile Correlation", "Profile Correlation", "{artifacts}/people/profiles.txt", discover=("handles", "theHarvester -d '{domain}' -b all -l 50 2>/dev/null | grep -Eo '[a-zA-Z]+' | sort -u | head -10"), cmds=[
        ("handles", "cat {targets} 2>/dev/null | head -10"),
        ("check", "cat {targets} 2>/dev/null | head -5 | while read u; do curl -s -o /dev/null -w \"%{http_code} github $u\\n\" -m 6 \"https://github.com/$u\"; done"),
        ("names", "cat {targets} 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Email Guess", "Email Guess", "{artifacts}/people/emails.txt", discover=("names", "theHarvester -d '{domain}' -b all -l 100 2>/dev/null | grep -Eo '[a-zA-Z]{2,}' | sort -u | head -10"), cmds=[
        ("firstlast", "cat {targets} 2>/dev/null | head -10 | while read n; do echo \"$n@{domain}\"; done"),
        ("patterns", "for p in first.last f.last firstl admin info; do echo \"$p@{domain}\"; done"),
        ("known", "cat {artifacts}/email/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -20 || true"),
    ], post=["extract_emails", "sort_unique"], timeout=300, depth="active"),
    A("Social Pivot", "Social Pivot", "{artifacts}/people/social.txt", [
        ("linkedin", "curl -s --max-time 20 'https://www.linkedin.com/company/{domain}' 2>/dev/null | grep -Eo 'linkedin\\.com/[a-z0-9/-]+' | head -20 || true"),
        ("twitter", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=site%3Atwitter.com+%22{domain}%22' 2>/dev/null | grep -Eo 'twitter\\.com/[A-Za-z0-9_]+' | head -20 || true"),
        ("github", "curl -s --max-time 20 'https://api.github.com/search/repositories?q={domain}' 2>/dev/null | grep -Eo '\"full_name\": \"[^\"]+' | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("Org Chart", "Org Chart", "{artifacts}/people/org.txt", [
        ("titles", "theHarvester -d '{domain}' -b linkedin -l 100 2>/dev/null | grep -Ei 'engineer|manager|director|admin|cto|ceo|analyst' | head -60 || true"),
        ("domains", "dig +short MX '{domain}' 2>/dev/null | head -5"),
        ("subs", "cat {artifacts}/subdomains/*.txt 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("People Diff", "People Diff", "{artifacts}/people/diff.txt", discover=("known", "cat {artifacts}/people/*.txt {artifacts}/email/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | sort -u | head -30"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -30"),
        ("localpart", "cat {targets} 2>/dev/null | cut -d@ -f1 | sort -u | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("People Summary", "People Summary", "{artifacts}/people/summary.txt", [
        ("emails", "cat {artifacts}/people/*.txt {artifacts}/email/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | sort -u | head -60 || true"),
        ("handles", "cat {artifacts}/people/*.txt 2>/dev/null | grep -Eo '@[A-Za-z0-9_]{3,}' | sort -u | head -40 || true"),
        ("count", "cat {artifacts}/people/*.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("People Consolidate", "People Consolidate", "{artifacts}/people/consolidated.txt", [
        ("merge", "find {artifacts}/people -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("emails", "find {artifacts}/people -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -200 || true"),
        ("urls", "find {artifacts}/people -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Breach Check", "Breach Check", "{artifacts}/people/breach.txt", [
        ("hibp", "for e in $(cat {artifacts}/people/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -5); do curl -s --max-time 10 \"https://haveibeenpwned.com/api/v3/breachedaccount/$e?truncateResponse=true\" 2>/dev/null | head -c 400; echo; done"),
        ("dehashed", "curl -s --max-time 15 'https://api.dehashed.com/search?query={domain}' 2>/dev/null | head -c 1500 || true"),
        ("count", "cat {artifacts}/people/*.txt 2>/dev/null | grep -cEo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+'"),
    ], post=["dedupe"], timeout=240, depth="passive"),
    A("People External", "People External", "{artifacts}/people/external.txt", [
        ("crtsh", "curl -s --max-time 20 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -40 || true"),
        ("wayback", "curl -s --max-time 20 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&limit=60' 2>/dev/null | head -60 || true"),
        ("search", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=%22%40{domain}%22' 2>/dev/null | grep -Eo 'https?://[^\"&<> ]+' | head -40 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
]

CAP_RECON_TECH_FINGERPRINT = {"id": "recon.tech-fingerprint", "phase": "recon", "label": "TECH FINGERPRINT", "summary": "Fingerprint web stack, CMS, servers and WAFs", "risk": "R1", "noise": "low", "mitre": ["T1592"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:tech.txt"], "inputs": IN_URL}

ACTIONS_TECH_FINGERPRINT = [
    A("Fingerprint", "Fingerprint", "{artifacts}/tech/fingerprint.txt", [
        ("whatweb", "whatweb -a 3 '{url}' 2>/dev/null | head -60 || true"),
        ("httpx", "httpx -u '{url}' -tech-detect -server -status-code -title -silent 2>/dev/null | head -20 || true"),
        ("headers", "curl -sI --max-time 15 '{url}' 2>/dev/null | grep -Ei 'server|x-powered|via|x-generator' | head -20"),
        ("meta", "curl -s --max-time 15 '{url}' 2>/dev/null | grep -Eio '<meta name=\"generator\"[^>]*' | head -5"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:tech.txt"]),
    A("WAF Detect", "WAF Detect", "{artifacts}/tech/waf.txt", [
        ("wafw00f", "wafw00f -a '{url}' 2>/dev/null | head -40 || true"),
        ("headers", "curl -sI --max-time 15 '{url}' 2>/dev/null | grep -Ei 'cf-ray|x-sucuri|akamai|x-cache|server' | head -20"),
        ("probe", "curl -s -o /dev/null -w '%{http_code}\\n' --max-time 15 '{url}/?x=<script>' 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active", provides=["artifact:waf.txt"]),
    A("CMS Detect", "CMS Detect", "{artifacts}/tech/cms.txt", [
        ("paths", "for p in wp-login.php administrator wp-admin joomla.xml feed wordpress; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" != \"404\" ] && echo \"$c $p\"; done"),
        ("generator", "curl -s --max-time 12 '{url}' 2>/dev/null | grep -Eio '(wp-content|wp-includes|drupal|joomla|typo3|magento)' | sort -u | head -10"),
        ("robots", "curl -s --max-time 12 '{url}/robots.txt' 2>/dev/null | head -30 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Version Detect", "Version Detect", "{artifacts}/tech/version.txt", [
        ("headers", "curl -sI --max-time 12 '{url}' 2>/dev/null | grep -Eio '(apache|nginx|iis|php|asp.net)[/ ][0-9.]+' | head -10"),
        ("meta", "curl -s --max-time 12 '{url}' 2>/dev/null | grep -Eio 'version[\"'= :]+[0-9.]+' | head -10"),
        ("nmap", "nmap -Pn -p 80,443 -sV --version-light '{url}' 2>/dev/null | grep -E '^[0-9]+/' | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Tech Pivot", "Tech Pivot", "{artifacts}/tech/pivot.txt", [
        ("cves", "cat {artifacts}/tech/fingerprint.txt 2>/dev/null | grep -Eio '(wordpress|drupal|joomla|jenkins|tomcat|spring|nginx|apache)[^ ]*' | head -10"),
        ("searchsploit", "cat {artifacts}/tech/fingerprint.txt 2>/dev/null | grep -Eio '(wordpress|drupal|joomla|jenkins|tomcat)' | head -2 | while read t; do searchsploit --json \"$t\" 2>/dev/null | head -c 1200; done"),
        ("paths", "for p in .git/HEAD swagger.json actuator phpinfo.php; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" = \"200\" ] && echo \"$c $p\"; done"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Server Header", "Server Header", "{artifacts}/tech/server.txt", [
        ("head", "curl -sI --max-time 12 '{url}' 2>/dev/null | head -30"),
        ("options", "curl -s -X OPTIONS -i --max-time 12 '{url}' 2>/dev/null | head -20"),
        ("tls", "echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | grep -E 'subject=|issuer=' | head -5 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Tech Diff", "Tech Diff", "{artifacts}/tech/diff.txt", discover=("techs", "cat {artifacts}/tech/*.txt 2>/dev/null | grep -Eio '(nginx|apache|iis|php|wordpress|drupal|jenkins|tomcat|spring|react|angular)' | sort -u | head -15"), cmds=[
        ("techs", "cat {targets} 2>/dev/null | head -15"),
        ("probe", "cat {targets} 2>/dev/null | head -6 | while read t; do echo \"$t\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Tech Summary", "Tech Summary", "{artifacts}/tech/summary.txt", [
        ("tech", "cat {artifacts}/tech/*.txt 2>/dev/null | grep -Eio '(nginx|apache|iis|php|wordpress|drupal|jenkins|tomcat|spring|react|angular|cloudflare|akamai)' | sort | uniq -c | head -20"),
        ("server", "curl -sI --max-time 12 '{url}' 2>/dev/null | grep -Ei '^server' | head -5"),
        ("waf", "cat {artifacts}/tech/waf.txt 2>/dev/null | head -10 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Tech Consolidate", "Tech Consolidate", "{artifacts}/tech/consolidated.txt", [
        ("merge", "find {artifacts}/tech -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("tech", "find {artifacts}/tech -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eio '(nginx|apache|php|wordpress|jenkins|tomcat|spring)' | sort -u | head -50 || true"),
        ("paths", "find {artifacts}/tech -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '^[0-9]{3} [^ ]+' | head -50 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Header Audit", "Header Audit", "{artifacts}/tech/headers.txt", [
        ("security", "curl -sI --max-time 12 '{url}' 2>/dev/null | grep -Ei 'strict-transport|x-frame|x-content-type|content-security|referrer-policy|permissions-policy' | head -20"),
        ("leaks", "curl -sI --max-time 12 '{url}' 2>/dev/null | grep -Ei 'x-powered-by|x-aspnet|x-generator|via' | head -10"),
        ("cache", "curl -sI --max-time 12 '{url}' 2>/dev/null | grep -Ei 'cache-control|expires|age' | head -10"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
]

CAP_RECON_WAF_CDN_DETECT = {"id": "recon.waf-cdn-detect", "phase": "recon", "label": "WAF CDN DETECT", "summary": "Detect WAF/CDN fronting and identify origin candidates", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:live.txt"], "provides": ["artifact:waf.json", "artifact:origins.txt"], "inputs": IN_URL}

ACTIONS_WAF_CDN_DETECT = [
    A("WAF Detect", "WAF Detect", "{artifacts}/waf/detect.txt", [
        ("wafw00f", "wafw00f -a '{url}' 2>/dev/null | head -40 || true"),
        ("nmap", "nmap -Pn -p 80,443 --script http-waf-detect,http-waf-fingerprint '{url}' 2>/dev/null | head -40 || true"),
        ("headers", "curl -sI --max-time 15 '{url}' 2>/dev/null | grep -Ei 'cf-ray|x-sucuri|akamai|x-cache|server|x-azure' | head -20"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:waf.json"]),
    A("CDN Check", "CDN Check", "{artifacts}/waf/cdn.txt", [
        ("ip", "dig +short A '{domain}' 2>/dev/null | head -10"),
        ("cdncheck", "dig +short A '{domain}' 2>/dev/null | head -5 | cdncheck -silent 2>/dev/null | head -20 || true"),
        ("asn", "whois $(dig +short A '{domain}' 2>/dev/null | head -1) 2>/dev/null | grep -Ei 'orgname|netname|descr' | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("Origin Hunt", "Origin Hunt", "{artifacts}/waf/origins.txt", [
        ("mx", "dig +short MX '{domain}' 2>/dev/null | awk '{print $NF}' | head -10"),
        ("mail_a", "dig +short MX '{domain}' 2>/dev/null | awk '{print $NF}' | head -5 | while read m; do dig +short A \"$m\" 2>/dev/null | sed \"s|^|$m\\t|\"; done"),
        ("dmarc", "dig +short TXT _dmarc.{domain} 2>/dev/null | head -5"),
        ("spf", "dig +short TXT '{domain}' 2>/dev/null | grep -i 'ip4:' | head -10"),
    ], post=["extract_ips", "sort_unique"], timeout=300, depth="passive", provides=["artifact:origins.txt"]),
    A("Header Probe", "Header Probe", "{artifacts}/waf/headers.txt", [
        ("origin", "curl -sI --max-time 12 -H 'Origin: https://probe.example' '{url}' 2>/dev/null | grep -Ei 'access-control|x-cache|age' | head -20"),
        ("forwarded", "curl -sI --max-time 12 -H 'X-Forwarded-For: 127.0.0.1' '{url}' 2>/dev/null | head -20"),
        ("host", "curl -sI --max-time 12 -H 'Host: {domain}' '{url}' 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=180, tc="short", depth="active"),
    A("Bypass Hint", "Bypass Hint", "{artifacts}/waf/bypass.txt", [
        ("methods", "for m in GET POST PUT OPTIONS TRACE; do echo -n \"$m \"; curl -s -o /dev/null -w '%{http_code}\\n' -X $m --max-time 8 '{url}'; done"),
        ("paths", "for p in /../ /%2e%2e/ //admin /admin/..;/; do echo -n \"$p \"; curl -s -o /dev/null -w '%{http_code}\\n' -m 8 '{url}$p'; done"),
        ("encoding", "curl -s -o /dev/null -w '%{http_code}\\n' -m 8 '{url}/?q=%3Cscript%3E' 2>/dev/null || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="active"),
    A("Edge Diff", "Edge Diff", "{artifacts}/waf/diff.txt", discover=("ips", "dig +short A '{domain}' 2>/dev/null | head -10"), cmds=[
        ("ips", "cat {targets} 2>/dev/null | head -10"),
        ("reverse", "cat {targets} 2>/dev/null | head -6 | while read i; do dig +short -x \"$i\" 2>/dev/null; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("WAF Summary", "WAF Summary", "{artifacts}/waf/summary.txt", [
        ("waf", "cat {artifacts}/waf/*.txt 2>/dev/null | grep -Ei 'cloudflare|akamai|sucuri|imperva|f5|incapsula|barracuda|fastly' | sort -u | head -20 || true"),
        ("origins", "cat {artifacts}/origins.txt 2>/dev/null | head -20 || true"),
        ("cdn", "cat {artifacts}/waf/cdn.txt 2>/dev/null | head -10 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("WAF Consolidate", "WAF Consolidate", "{artifacts}/waf/consolidated.txt", [
        ("merge", "find {artifacts}/waf -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -600 || true"),
        ("ips", "find {artifacts}/waf -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | head -100 || true"),
        ("hosts", "find {artifacts}/waf -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Origin Verify", "Origin Verify", "{artifacts}/waf/origin_verify.txt", discover=("origins", "cat {artifacts}/origins.txt 2>/dev/null | head -5"), cmds=[
        ("origins", "cat {targets} 2>/dev/null | head -5"),
        ("direct", "cat {targets} 2>/dev/null | head -3 | while read o; do echo \"== $o\"; curl -sI --max-time 10 -H 'Host: {domain}' \"http://$o\" 2>/dev/null | head -8; done"),
        ("tls", "cat {targets} 2>/dev/null | head -3 | while read o; do echo | openssl s_client -connect \"$o:443\" -servername '{domain}' 2>/dev/null | openssl x509 -noout -subject 2>/dev/null; done"),
    ], post=["dedupe"], timeout=240, depth="active"),
    A("CDN Range", "CDN Range", "{artifacts}/waf/ranges.txt", [
        ("ips", "dig +short A '{domain}' 2>/dev/null | head -10"),
        ("whois", "dig +short A '{domain}' 2>/dev/null | head -3 | while read i; do whois \"$i\" 2>/dev/null | grep -Ei 'netrange|cidr|orgname' | head -6; done"),
        ("asn", "dig +short A '{domain}' 2>/dev/null | head -2 | while read i; do curl -s --max-time 10 \"https://ipinfo.io/$i/json\" 2>/dev/null | grep -Eo '\"org\": ?\"[^\"]+' | head -3; done"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
]

CAP_RECON_ORIGIN_DISCOVERY = {"id": "recon.origin-discovery", "phase": "recon", "label": "ORIGIN DISCOVERY", "summary": "Hunt true origin behind CDN/WAF using DNS, mail and cert pivots", "risk": "R2", "noise": "medium", "mitre": ["T1590"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:origins.txt"], "inputs": IN_DOMAIN}

ACTIONS_ORIGIN_DISCOVERY = [
    A("DNS History", "DNS History", "{artifacts}/origin/history.txt", [
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"common_name\":\"[^\"]+' | head -60 || true"),
        ("wayback", "curl -s --max-time 25 'https://web.archive.org/cdx/search/cdx?url={domain}&output=text&fl=original&limit=100' 2>/dev/null | head -100 || true"),
        ("securitytrails", "curl -s --max-time 20 'https://api.securitytrails.com/v1/history/{domain}/dns/a' 2>/dev/null | head -c 3000 || true"),
    ], post=["extract_ips", "sort_unique"], timeout=600, depth="passive"),
    A("Mail Origin", "Mail Origin", "{artifacts}/origin/mail.txt", [
        ("mx", "dig +short MX '{domain}' 2>/dev/null | head -10"),
        ("mx_a", "dig +short MX '{domain}' 2>/dev/null | awk '{print $NF}' | head -5 | while read m; do echo \"$m\"; dig +short A \"$m\" 2>/dev/null; done"),
        ("spf", "dig +short TXT '{domain}' 2>/dev/null | grep -Eo 'ip4:[0-9.]+' | head -20"),
    ], post=["extract_ips", "sort_unique"], timeout=300, depth="passive", provides=["artifact:origins.txt"]),
    A("Cert Origin", "Cert Origin", "{artifacts}/origin/cert.txt", [
        ("san", "echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | head -20"),
        ("direct", "for p in 80 443 8080 8443; do timeout 3 bash -c \"</dev/tcp/{domain}/$p\" 2>/dev/null && echo \"open $p\"; done"),
        ("ips", "dig +short A '{domain}' 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Direct Connect", "Direct Connect", "{artifacts}/origin/direct.txt", discover=("candidates", "dig +short A '{domain}' 2>/dev/null | head -5"), cmds=[
        ("candidates", "cat {targets} 2>/dev/null | head -10"),
        ("probe", "cat {targets} 2>/dev/null | head -5 | while read i; do echo \"== $i\"; curl -sI --max-time 8 -H 'Host: {domain}' \"http://$i\" 2>/dev/null | head -6; done"),
        ("https", "cat {targets} 2>/dev/null | head -5 | while read i; do curl -skI --max-time 8 -H 'Host: {domain}' \"https://$i\" 2>/dev/null | head -4; done"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Origin Verify", "Origin Verify", "{artifacts}/origin/verify.txt", discover=("origins", "cat {artifacts}/origin/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -10"), cmds=[
        ("origins", "cat {targets} 2>/dev/null | head -10"),
        ("body", "cat {targets} 2>/dev/null | head -4 | while read i; do echo \"== $i\"; curl -s --max-time 8 -H 'Host: {domain}' \"http://$i\" 2>/dev/null | grep -Eio '<title>[^<]*' | head -2; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Subdomain Origin", "Subdomain Origin", "{artifacts}/origin/subdomains.txt", discover=("subs", "cat {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -40"), cmds=[
        ("subs", "cat {targets} 2>/dev/null | head -40"),
        ("resolve", "cat {targets} 2>/dev/null | head -20 | while read s; do dig +short A \"$s\" 2>/dev/null | sed \"s|^|$s\\t|\"; done"),
        ("direct", "cat {targets} 2>/dev/null | head -10 | while read s; do curl -sI --max-time 6 -H \"Host: $s\" http://{domain} 2>/dev/null | head -2; done"),
    ], post=["extract_ips", "sort_unique"], timeout=300, depth="active"),
    A("Origin Diff", "Origin Diff", "{artifacts}/origin/diff.txt", discover=("known", "cat {artifacts}/origin/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -30"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -30"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("cdncheck", "cat {targets} 2>/dev/null | head -10 | cdncheck -silent 2>/dev/null | head -20 || true"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Origin Summary", "Origin Summary", "{artifacts}/origin/summary.txt", [
        ("noncdn", "cat {artifacts}/origin/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -20"),
        ("mail", "dig +short MX '{domain}' 2>/dev/null | head -5"),
        ("spf", "dig +short TXT '{domain}' 2>/dev/null | grep -i 'ip4:' | head -10"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Origin Consolidate", "Origin Consolidate", "{artifacts}/origin/consolidated.txt", [
        ("merge", "find {artifacts}/origin -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("ips", "find {artifacts}/origin -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -100 || true"),
        ("hosts", "find {artifacts}/origin -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Origin Ports", "Origin Ports", "{artifacts}/origin/ports.txt", discover=("origins", "cat {artifacts}/origin/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -5"), cmds=[
        ("ports", "cat {targets} 2>/dev/null | head -3 | while read i; do for p in 80 443 8080 8443 22 21; do timeout 2 bash -c \"</dev/tcp/$i/$p\" 2>/dev/null && echo \"$i $p open\"; done; done"),
        ("nmap", "cat {targets} 2>/dev/null | head -2 | while read i; do nmap -Pn -n --top-ports 30 \"$i\" 2>/dev/null | grep -E '^[0-9]+/'; done | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
]

CAP_RECON_LIVE_HOST_PROBE = {"id": "recon.live-host-probe", "phase": "recon", "label": "LIVE HOST PROBE", "summary": "Probe candidate hosts for live HTTP services and build live contract", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "json", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:live.json", "artifact:live.txt"], "inputs": IN_DOMAIN}

ACTIONS_LIVE_HOST_PROBE = [
    A("Probe Live", "Probe Live", "{artifacts}/live/probe.json", discover=("subs", "cat {artifacts}/subdomains/*.txt {artifacts}/scope.txt 2>/dev/null | sort -u | head -500"), cmds=[
        ("httpx", "cat {targets} | httpx -silent -status-code -title -tech-detect -tls-grab -jarm -favicon -cdn -json -rate-limit 100 2>/dev/null | head -800 || true"),
        ("fallback", "cat {targets} | head -50 | while read h; do curl -sk -o /dev/null -w '%{http_code} https://%{host}\\n' -m 8 \"https://$h\" 2>/dev/null; done | grep -v '^000' | head -200 || true"),
        ("ports", "cat {targets} | head -50 | while read h; do for p in 80 443 8080 8443; do timeout 2 bash -c \"</dev/tcp/$h/$p\" 2>/dev/null && echo \"$h:$p\"; done; done | head -200"),
    ], post=["dedupe"], timeout=900, depth="active", provides=["artifact:live.json"]),
    A("Status Filter", "Status Filter", "{artifacts}/live/status.txt", discover=("probe", "cat {artifacts}/live/probe.json 2>/dev/null | head -500"), cmds=[
        ("codes", "cat {targets} 2>/dev/null | grep -Eo '\"status_code\":[0-9]+' | sort | uniq -c | head -20"),
        ("live", "cat {targets} 2>/dev/null | grep -Eo '\"url\":\"[^\"]+' | head -300 || true"),
        ("hosts", "cat {targets} 2>/dev/null | grep -Eo '\"host\":\"[^\"]+' | head -300 || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Title Capture", "Title Capture", "{artifacts}/live/titles.txt", discover=("urls", "cat {artifacts}/live/probe.json 2>/dev/null | grep -Eo '\"url\":\"[^\"]+' | cut -d'\"' -f4 | head -60"), cmds=[
        ("titles", "cat {targets} 2>/dev/null | head -40 | while read u; do t=$(curl -sk -m 8 \"$u\" 2>/dev/null | grep -Eo '<title>[^<]*' | head -1); [ -n \"$t\" ] && echo \"$u $t\"; done"),
        ("headers", "cat {targets} 2>/dev/null | head -20 | while read u; do curl -skI -m 6 \"$u\" 2>/dev/null | grep -Ei '^server' | head -1; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("TLS Grab", "TLS Grab", "{artifacts}/live/tls.txt", discover=("hosts", "cat {artifacts}/live/probe.json 2>/dev/null | grep -Eo '\"host\":\"[^\"]+' | cut -d'\"' -f4 | head -30"), cmds=[
        ("cert", "cat {targets} 2>/dev/null | head -15 | while read h; do echo \"== $h\"; echo | openssl s_client -connect \"$h:443\" -servername \"$h\" 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null; done"),
        ("san", "cat {targets} 2>/dev/null | head -15 | while read h; do echo | openssl s_client -connect \"$h:443\" -servername \"$h\" 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | head -3; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Live Contract", "Live Contract", "{artifacts}/live.txt", [
        ("urls", "cat {artifacts}/live/probe.json 2>/dev/null | grep -Eo '\"url\":\"[^\"]+' | cut -d'\"' -f4 | sort -u | head -1000 || true"),
        ("hosts", "cat {artifacts}/live/probe.json 2>/dev/null | grep -Eo '\"host\":\"[^\"]+' | cut -d'\"' -f4 | sort -u | head -1000 || true"),
        ("fallback", "cat {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -300 || true"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm", provides=["artifact:live.txt"]),
    A("Dead Hosts", "Dead Hosts", "{artifacts}/live/dead.txt", discover=("subs", "cat {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -200"), cmds=[
        ("check", "cat {targets} 2>/dev/null | head -100 | while read h; do timeout 2 bash -c \"</dev/tcp/$h/443\" 2>/dev/null || echo \"$h\"; done"),
        ("dns", "cat {targets} 2>/dev/null | head -50 | while read h; do dig +short A \"$h\" 2>/dev/null | head -1; done | sort -u | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Live Diff", "Live Diff", "{artifacts}/live/diff.txt", discover=("live", "cat {artifacts}/live.txt 2>/dev/null | head -100"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("bycode", "cat {artifacts}/live/probe.json 2>/dev/null | grep -Eo '\"status_code\":[0-9]+' | sort | uniq -c | head -20"),
        ("sample", "cat {targets} 2>/dev/null | head -40"),
    ], post=["sort_unique"], timeout=180, tc="short", depth="confirm"),
    A("Live Summary", "Live Summary", "{artifacts}/live/summary.txt", [
        ("count", "cat {artifacts}/live.txt 2>/dev/null | wc -l"),
        ("codes", "cat {artifacts}/live/probe.json 2>/dev/null | grep -Eo '\"status_code\":[0-9]+' | sort | uniq -c | head -20"),
        ("titles", "cat {artifacts}/live/titles.txt 2>/dev/null | head -30 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Live Consolidate", "Live Consolidate", "{artifacts}/live/consolidated.txt", [
        ("merge", "find {artifacts}/live -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1500 || true"),
        ("urls", "find {artifacts}/live -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -500 || true"),
        ("hosts", "find {artifacts}/live -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -300 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Header Fingerprint", "Header Fingerprint", "{artifacts}/live/headers.txt", discover=("urls", "cat {artifacts}/live.txt 2>/dev/null | head -20"), cmds=[
        ("headers", "cat {targets} 2>/dev/null | head -15 | while read u; do echo \"== $u\"; curl -skI -m 6 \"$u\" 2>/dev/null | head -8; done"),
        ("servers", "cat {targets} 2>/dev/null | head -15 | while read u; do curl -skI -m 6 \"$u\" 2>/dev/null | grep -Ei '^server|^x-powered'; done | sort | uniq -c | head -20"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=240, depth="active"),
]

CAP_RECON_PORT_DISCOVERY = {"id": "recon.port-discovery", "phase": "recon", "label": "PORT DISCOVERY", "summary": "Fast, full, UDP and IPv6 port discovery", "risk": "R2", "noise": "medium", "mitre": ["T1046"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:ports.txt"], "inputs": IN_TARGET}

ACTIONS_PORT_DISCOVERY = [
    A("Top Ports", "Top Ports", "{artifacts}/ports/top.txt", [
        ("nmap", "nmap -Pn -n --top-ports 1000 --min-rate 800 --max-retries 2 '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -300 || true"),
        ("naabu", "naabu -host '{target}' -top-ports 1000 -silent 2>/dev/null | head -300 || true"),
        ("nc", "for p in 21 22 23 25 53 80 110 143 443 445 3306 3389 5432 6379 8080 8443 9200; do timeout 2 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo \"open $p\"; done"),
    ], post=["dedupe"], timeout=900, depth="active", provides=["artifact:ports.txt"]),
    A("Full Sweep", "Full Sweep", "{artifacts}/ports/full.txt", [
        ("nmap", "nmap -Pn -n -p- --min-rate 1500 --max-retries 1 --defeat-rst-ratelimit '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -2000 || true"),
        ("masscan", "masscan -p0-65535 --rate 1500 '{target}' 2>/dev/null | grep -E 'open' | head -1000 || true"),
        ("naabu", "naabu -host '{target}' -p - -silent 2>/dev/null | head -1000 || true"),
    ], post=["dedupe"], timeout=1800, tc="long", depth="active", provides=["artifact:ports_full.txt"]),
    A("UDP Sweep", "UDP Sweep", "{artifacts}/ports/udp.txt", [
        ("nmap", "nmap -Pn -n -sU --top-ports 100 --min-rate 300 '{target}' 2>/dev/null | grep -E '^[0-9]+/udp' | head -200 || true"),
        ("snmp", "nmap -Pn -sU -p 161 --script snmp-info '{target}' 2>/dev/null | head -30 || true"),
        ("ntp", "nmap -Pn -sU -p 123 --script ntp-info '{target}' 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=900, depth="active", provides=["artifact:ports_udp.txt"]),
    A("IPv6 Sweep", "IPv6 Sweep", "{artifacts}/ports/ipv6.txt", [
        ("resolve6", "dig +short AAAA '{target}' 2>/dev/null | head -5"),
        ("nmap6", "nmap -6 -Pn -n --top-ports 200 '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -100 || true"),
        ("nc6", "for p in 22 80 443 8080; do timeout 2 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo \"open $p\"; done"),
    ], post=["dedupe"], timeout=900, depth="active"),
    A("Port Diff", "Port Diff", "{artifacts}/ports/diff.txt", discover=("known", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -50"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -50"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("verify", "cat {targets} 2>/dev/null | head -20 | while read p; do timeout 2 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo \"open $p\"; done"),
    ], post=["sort_unique"], timeout=300, depth="confirm"),
    A("Service Peek", "Service Peek", "{artifacts}/ports/services.txt", discover=("open", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -20"), cmds=[
        ("banners", "cat {targets} 2>/dev/null | head -12 | while read p; do echo \"== $p\"; timeout 5 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null | head -4; done"),
        ("nmap", "ports=$(cat {targets} 2>/dev/null | head -20 | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -sV --version-light -p \"$ports\" '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -40 || true"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Filtered Ports", "Filtered Ports", "{artifacts}/ports/filtered.txt", [
        ("nmap", "nmap -Pn -n --top-ports 200 --reason '{target}' 2>/dev/null | grep -Ei 'filtered|closed' | head -80 || true"),
        ("fin", "nmap -Pn -n -sF --top-ports 100 '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -40 || true"),
        ("ack", "nmap -Pn -n -sA -p 80,443,22 '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -20 || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Port Summary", "Port Summary", "{artifacts}/ports/summary.txt", [
        ("count", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -cE '^[0-9]+'"),
        ("common", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -n | uniq -c | sort -rn | head -30"),
        ("state", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo 'open|filtered|closed' | sort | uniq -c"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Port Consolidate", "Port Consolidate", "{artifacts}/ports/consolidated.txt", [
        ("merge", "find {artifacts}/ports -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -2000 || true"),
        ("ports", "find {artifacts}/ports -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -500 || true"),
        ("services", "find {artifacts}/ports -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[0-9]+/(tcp|udp) [a-z-]+' | head -200 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Banner Peek", "Banner Peek", "{artifacts}/ports/banners.txt", discover=("open", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -10"), cmds=[
        ("banners", "cat {targets} 2>/dev/null | head -10 | while read p; do echo \"== $p\"; timeout 5 bash -c \"exec 3<>/dev/tcp/{target}/$p; head -c 200 <&3\" 2>/dev/null; echo; done"),
        ("http", "cat {targets} 2>/dev/null | head -5 | while read p; do curl -sI -m 6 \"http://{target}:$p\" 2>/dev/null | head -3; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
]

CAP_RECON_SERVICE_FINGERPRINT = {"id": "recon.service-fingerprint", "phase": "recon", "label": "SERVICE FINGERPRINT", "summary": "Identify services, versions and CPE on discovered ports", "risk": "R2", "noise": "medium", "mitre": ["T1046"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:ports.txt"], "provides": ["artifact:service_fp.txt"], "inputs": IN_TARGET}

ACTIONS_SERVICE_FINGERPRINT = [
    A("Service Fingerprint", "Service Fingerprint", "{artifacts}/svc/fingerprint.txt", discover=("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -50"), cmds=[
        ("nmap", "ports=$(cat {targets} 2>/dev/null | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -sV --version-all -p \"$ports\" '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -200 || true"),
        ("scripts", "ports=$(cat {targets} 2>/dev/null | head -20 | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -p \"$ports\" --script banner,http-title,ssl-cert,ssh-hostkey '{target}' 2>/dev/null | head -200 || true"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:service_fp.txt"]),
    A("Version Fingerprint", "Version Fingerprint", "{artifacts}/svc/version.txt", discover=("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -30"), cmds=[
        ("nmap", "ports=$(cat {targets} 2>/dev/null | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -sV --version-intensity 7 -p \"$ports\" '{target}' 2>/dev/null | grep -Eo '[a-zA-Z_-]+ [0-9][0-9a-zA-Z._-]*' | head -100 || true"),
        ("product", "ports=$(cat {targets} 2>/dev/null | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -sV -p \"$ports\" '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -100 || true"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:version_fp.txt"]),
    A("Banner Match", "Banner Match", "{artifacts}/svc/banner.txt", discover=("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -15"), cmds=[
        ("raw", "cat {targets} 2>/dev/null | head -12 | while read p; do echo \"== $p\"; timeout 5 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null | head -3; done"),
        ("nmap", "ports=$(cat {targets} 2>/dev/null | head -15 | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -p \"$ports\" --script banner '{target}' 2>/dev/null | grep -Ei 'banner|product' | head -60 || true"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Script Probe", "Script Probe", "{artifacts}/svc/scripts.txt", discover=("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -20"), cmds=[
        ("nmap", "ports=$(cat {targets} 2>/dev/null | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -p \"$ports\" --script 'default and not brute' '{target}' 2>/dev/null | head -250 || true"),
        ("ssl", "cat {targets} 2>/dev/null | grep -E '^(443|8443)$' | head -2 | while read p; do nmap -Pn -p \"$p\" --script ssl-enum-ciphers '{target}' 2>/dev/null | head -40; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=1200, depth="active"),
    A("CPE Extract", "CPE Extract", "{artifacts}/svc/cpe.txt", discover=("fp", "cat {artifacts}/svc/*.txt 2>/dev/null | head -200"), cmds=[
        ("cpe", "cat {targets} 2>/dev/null | grep -Eo 'cpe:/[a-z]:[^ ]+' | sort -u | head -80"),
        ("product", "cat {targets} 2>/dev/null | grep -Eo '[0-9]+/(tcp|udp) +open +[a-zA-Z0-9._-]+' | head -60"),
        ("version", "cat {targets} 2>/dev/null | grep -Eo '[a-zA-Z0-9._-]+ [0-9]+\\.[0-9.]+' | head -60"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Service Diff", "Service Diff", "{artifacts}/svc/diff.txt", discover=("services", "cat {artifacts}/svc/*.txt 2>/dev/null | grep -Eo '^[0-9]+/(tcp|udp)' | sort -u | head -40"), cmds=[
        ("services", "cat {targets} 2>/dev/null | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -40"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Service Summary", "Service Summary", "{artifacts}/svc/summary.txt", [
        ("services", "cat {artifacts}/svc/*.txt 2>/dev/null | grep -Eo '^[0-9]+/(tcp|udp) +open +[a-zA-Z0-9._-]+' | head -60 || true"),
        ("versions", "cat {artifacts}/svc/version.txt 2>/dev/null | head -40 || true"),
        ("count", "cat {artifacts}/svc/fingerprint.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Service Consolidate", "Service Consolidate", "{artifacts}/svc/consolidated.txt", [
        ("merge", "find {artifacts}/svc -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1200 || true"),
        ("services", "find {artifacts}/svc -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '^[0-9]+/(tcp|udp) +open +[a-zA-Z0-9._-]+' | head -200 || true"),
        ("cpe", "find {artifacts}/svc -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'cpe:/[^ ]+' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("TLS Service", "TLS Service", "{artifacts}/svc/tls.txt", discover=("tlsports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^(443|8443|993|995|465|636)$' | head -5"), cmds=[
        ("ports", "cat {targets} 2>/dev/null | head -5"),
        ("cert", "cat {targets} 2>/dev/null | head -3 | while read p; do echo | openssl s_client -connect \"{target}:$p\" 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null; done"),
        ("versions", "cat {targets} 2>/dev/null | head -3 | while read p; do nmap -Pn -p \"$p\" --script ssl-enum-ciphers '{target}' 2>/dev/null | grep -E 'TLSv|SSLv' | head -10; done"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("HTTP Fingerprint", "HTTP Fingerprint", "{artifacts}/svc/http.txt", [
        ("http", "curl -sI --max-time 10 'http://{target}' 2>/dev/null | head -20 || true"),
        ("https", "curl -skI --max-time 10 'https://{target}' 2>/dev/null | head -20 || true"),
        ("whatweb", "whatweb --no-errors -a 1 'http://{target}' 2>/dev/null | head -10 || true"),
        ("httpx", "printf '%s\\n' 'http://{target}' 'https://{target}' | httpx -silent -status-code -title -tech-detect 2>/dev/null | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
]

CAP_RECON_BANNER_GRABBING = {"id": "recon.banner-grabbing", "phase": "recon", "label": "BANNER GRABBING", "summary": "Grab service banners, protocol greetings and versions", "risk": "R1", "noise": "low", "mitre": ["T1046"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:banners.txt"], "inputs": IN_TARGET}

ACTIONS_BANNER_GRABBING = [
    A("Banner Grab", "Banner Grab", "{artifacts}/banner/grab.txt", [
        ("tcp", "for p in 21 22 23 25 80 110 143 443 8080; do echo \"== $p\"; timeout 4 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null | head -3; done"),
        ("nmap", "nmap -Pn -n --top-ports 100 --script banner '{target}' 2>/dev/null | grep -Ei 'banner' | head -60 || true"),
        ("nc", "for p in 22 25 21; do echo \"== $p\"; timeout 5 bash -c \"printf '\\r\\n' | nc -w 4 {target} $p\" 2>/dev/null | head -3; done"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:banners.txt"]),
    A("Version Detect", "Version Detect", "{artifacts}/banner/version.txt", [
        ("nmap", "nmap -Pn -sV --version-light --top-ports 100 '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -80 || true"),
        ("http", "curl -sI --max-time 10 'http://{target}' 2>/dev/null | grep -Ei 'server|x-powered' | head -10"),
        ("https", "curl -skI --max-time 10 'https://{target}' 2>/dev/null | grep -Ei 'server|x-powered' | head -10"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:versions.txt"]),
    A("Protocol Probe", "Protocol Probe", "{artifacts}/banner/protocol.txt", [
        ("smtp", "timeout 6 bash -c \"printf 'EHLO x\\r\\nQUIT\\r\\n' | nc -w 5 {target} 25\" 2>/dev/null | head -8"),
        ("ftp", "timeout 6 bash -c \"printf 'USER anonymous\\r\\nPASS x\\r\\nQUIT\\r\\n' | nc -w 5 {target} 21\" 2>/dev/null | head -8"),
        ("ssh", "timeout 6 bash -c \"</dev/tcp/{target}/22\" 2>/dev/null | head -2; ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no '{target}' 2>&1 | head -3 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("TLS Banner", "TLS Banner", "{artifacts}/banner/tls.txt", [
        ("handshake", "echo | openssl s_client -connect {target}:443 -servername {target} 2>/dev/null | head -20"),
        ("cert", "echo | openssl s_client -connect {target}:443 -servername {target} 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null | head -10"),
        ("protocol", "echo | openssl s_client -connect {target}:443 -servername {target} 2>/dev/null | grep -E 'Protocol|Cipher' | head -5"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Banner Pivot", "Banner Pivot", "{artifacts}/banner/pivot.txt", discover=("banners", "cat {artifacts}/banner/*.txt 2>/dev/null | grep -Eio '[a-z]+[/ ][0-9.]+' | sort -u | head -20"), cmds=[
        ("versions", "cat {targets} 2>/dev/null | head -20"),
        ("searchsploit", "cat {targets} 2>/dev/null | head -3 | while read v; do searchsploit --json \"$v\" 2>/dev/null | head -c 800; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Banner Diff", "Banner Diff", "{artifacts}/banner/diff.txt", discover=("ports", "for p in 21 22 23 25 80 443 8080 8443; do timeout 2 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo $p; done"), cmds=[
        ("ports", "cat {targets} 2>/dev/null | head -20"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("banners", "cat {targets} 2>/dev/null | head -8 | while read p; do timeout 4 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null | head -2; done"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Banner Summary", "Banner Summary", "{artifacts}/banner/summary.txt", [
        ("servers", "cat {artifacts}/banner/*.txt 2>/dev/null | grep -Eio '(apache|nginx|openssh|postfix|exim|vsftpd|iis)[^ ]*' | sort | uniq -c | head -20"),
        ("versions", "cat {artifacts}/banner/version.txt 2>/dev/null | head -30 || true"),
        ("count", "cat {artifacts}/banner/grab.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Banner Consolidate", "Banner Consolidate", "{artifacts}/banner/consolidated.txt", [
        ("merge", "find {artifacts}/banner -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("versions", "find {artifacts}/banner -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eio '[a-z]+[/ ][0-9.]+' | head -200 || true"),
        ("ports", "find {artifacts}/banner -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '== [0-9]+' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Banner External", "Banner External", "{artifacts}/banner/external.txt", [
        ("shodan", "curl -s --max-time 20 'https://internetdb.shodan.io/{target}' 2>/dev/null | head -c 2000 || true"),
        ("censys", "curl -s --max-time 20 'https://search.censys.io/api/v2/hosts/{target}' 2>/dev/null | head -c 2000 || true"),
        ("ports", "dig +short A '{target}' 2>/dev/null | head -5"),
    ], post=["dedupe"], timeout=240, depth="passive"),
    A("Banner Map", "Banner Map", "{artifacts}/banner/map.txt", discover=("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -30"), cmds=[
        ("map", "cat {targets} 2>/dev/null | head -20 | while read p; do b=$(timeout 4 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null | head -1); [ -n \"$b\" ] && echo \"$p $b\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("nmap", "ports=$(cat {targets} 2>/dev/null | head -20 | paste -sd,); [ -n \"$ports\" ] && nmap -Pn -p \"$ports\" --script banner '{target}' 2>/dev/null | head -80 || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
]

CAP_RECON_NETWORK_MAPPING = {"id": "recon.network-mapping", "phase": "recon", "label": "NETWORK MAPPING", "summary": "Host discovery, subnet sweep and route mapping", "risk": "R2", "noise": "medium", "mitre": ["T1046", "T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:hosts.txt"], "inputs": IN_TARGET}

ACTIONS_NETWORK_MAPPING = [
    A("Host Discovery", "Host Discovery", "{artifacts}/net/discovery.txt", [
        ("nmap", "nmap -sn -PE -PS22,80,443 -PP '{target}' 2>/dev/null | grep -E 'Nmap scan report' | awk '{print $NF}' | tr -d '()' | head -300 || true"),
        ("ping", "for i in 1 2 3 4 5; do ping -c1 -W1 \"$(echo '{target}' | sed \"s/\\.[0-9]*$/.$i/\")\" 2>/dev/null | grep -E 'bytes from' | head -1; done"),
        ("arp", "arp -an 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | head -100 || true"),
    ], post=["extract_ips", "sort_unique"], timeout=900, depth="active", provides=["artifact:hosts.txt"]),
    A("Subnet Sweep", "Subnet Sweep", "{artifacts}/net/subnet.txt", discover=("cidr", "echo '{target}' | grep -q '/' && echo '{target}' || echo '{target}/24'"), cmds=[
        ("cidr", "cat {targets} 2>/dev/null | head -3"),
        ("nmap", "cat {targets} 2>/dev/null | head -1 | while read c; do nmap -sn -n \"$c\" 2>/dev/null | grep 'Nmap scan report' | awk '{print $NF}' | tr -d '()' | head -300; done"),
        ("fping", "cat {targets} 2>/dev/null | head -1 | while read c; do fping -a -q -g \"$c\" 2>/dev/null | head -200; done"),
    ], post=["extract_ips", "sort_unique"], timeout=1200, depth="active"),
    A("ARP Sweep", "ARP Sweep", "{artifacts}/net/arp.txt", [
        ("arp", "arp -an 2>/dev/null | head -200"),
        ("ipneigh", "ip neigh show 2>/dev/null | head -200"),
        ("nmap", "nmap -sn -PR '{target}' 2>/dev/null | grep 'Nmap scan report' | head -100 || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Route Trace", "Route Trace", "{artifacts}/net/route.txt", [
        ("traceroute", "traceroute -n -w 2 -m 12 '{target}' 2>/dev/null | head -20 || true"),
        ("mtr", "mtr -n -r -c 3 '{target}' 2>/dev/null | head -20 || true"),
        ("route", "ip route get '{target}' 2>/dev/null | head -5 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("Live Map", "Live Map", "{artifacts}/net/live_map.txt", discover=("hosts", "cat {artifacts}/net/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -100"), cmds=[
        ("hosts", "cat {targets} 2>/dev/null | head -100"),
        ("ports", "cat {targets} 2>/dev/null | head -40 | while read h; do for p in 22 80 443 445; do timeout 2 bash -c \"</dev/tcp/$h/$p\" 2>/dev/null && echo \"$h:$p\"; done; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Gateway Map", "Gateway Map", "{artifacts}/net/gateway.txt", [
        ("route", "ip route 2>/dev/null | head -30"),
        ("gw", "ip route 2>/dev/null | grep default | head -5"),
        ("iface", "ip -br a 2>/dev/null | head -20"),
    ], post=["dedupe"], timeout=120, tc="short", depth="passive"),
    A("Net Diff", "Net Diff", "{artifacts}/net/diff.txt", discover=("known", "cat {artifacts}/net/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -80"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -80"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("verify", "cat {targets} 2>/dev/null | head -20 | while read i; do ping -c1 -W1 \"$i\" 2>/dev/null | grep -q 'bytes from' && echo \"up $i\"; done"),
    ], post=["sort_unique"], timeout=300, depth="confirm"),
    A("Net Summary", "Net Summary", "{artifacts}/net/summary.txt", [
        ("count", "cat {artifacts}/net/*.txt 2>/dev/null | grep -cE '([0-9]{1,3}\\.){3}[0-9]{1,3}'"),
        ("gateway", "ip route 2>/dev/null | grep default | head -3"),
        ("subnets", "cat {artifacts}/net/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -20"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Net Consolidate", "Net Consolidate", "{artifacts}/net/consolidated.txt", [
        ("merge", "find {artifacts}/net -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1500 || true"),
        ("ips", "find {artifacts}/net -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -500 || true"),
        ("cidr", "find {artifacts}/net -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}' | head -100 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Reverse Net", "Reverse Net", "{artifacts}/net/reverse.txt", discover=("ips", "cat {artifacts}/net/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -20"), cmds=[
        ("ptr", "cat {targets} 2>/dev/null | head -15 | while read i; do dig +short -x \"$i\" 2>/dev/null; done"),
        ("whois", "cat {targets} 2>/dev/null | head -5 | while read i; do whois \"$i\" 2>/dev/null | grep -Ei 'netname|orgname' | head -3; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
]

CAP_RECON_URL_HARVESTING = {"id": "recon.url-harvesting", "phase": "recon", "label": "URL HARVESTING", "summary": "Crawl and harvest URLs, endpoints and forms", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:urls.txt"], "inputs": IN_URL + IN_DEPTH}

ACTIONS_URL_HARVESTING = [
    A("Crawl URLs", "Crawl URLs", "{artifacts}/urls/crawl.txt", [
        ("katana", "katana -u '{url}' -d {depth} -jc -kf all -silent 2>/dev/null | head -1000 || true"),
        ("hakrawler", "echo '{url}' | hakrawler -depth {depth} -plain 2>/dev/null | head -500 || true"),
        ("gospider", "gospider -s '{url}' -d {depth} -q 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -500 || true"),
    ], post=["dedupe"], timeout=1800, depth="active", provides=["artifact:urls.txt"]),
    A("Endpoint Extract", "Endpoint Extract", "{artifacts}/urls/endpoints.txt", discover=("urls", "cat {artifacts}/urls/*.txt 2>/dev/null | sort -u | head -100"), cmds=[
        ("filter", "cat {targets} 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -500"),
        ("paths", "cat {targets} 2>/dev/null | sed -E 's#https?://[^/]+##' | grep -E '^/' | sort -u | head -300"),
        ("ext", "cat {targets} 2>/dev/null | grep -Eo '\\.[a-z]{2,5}($|\\?)' | sort | uniq -c | head -30"),
    ], post=["dedupe"], timeout=600, depth="confirm", provides=["artifact:endpoints.txt"]),
    A("Form Extract", "Form Extract", "{artifacts}/urls/forms.txt", discover=("urls", "cat {artifacts}/urls/*.txt 2>/dev/null | sort -u | head -30"), cmds=[
        ("forms", "cat {targets} 2>/dev/null | head -20 | while read u; do echo \"== $u\"; curl -s -m 8 \"$u\" 2>/dev/null | grep -Eio '<form[^>]*|<input[^>]*name=\"[^\"]+' | head -6; done"),
        ("params", "cat {targets} 2>/dev/null | head -20 | while read u; do echo \"$u\" | grep -Eo '\\?[^ ]+'; done | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("JS URL Pull", "JS URL Pull", "{artifacts}/urls/js_urls.txt", discover=("pages", "cat {artifacts}/urls/*.txt 2>/dev/null | sort -u | head -30"), cmds=[
        ("js", "cat {targets} 2>/dev/null | head -20 | while read u; do curl -s -m 8 \"$u\" 2>/dev/null | grep -Eo 'src=\"[^\"]+\\.js[^\"]*\"' | cut -d'\"' -f2 | head -10; done | head -200"),
        ("katana", "cat {targets} 2>/dev/null | head -10 | katana -silent -jc -d 2 2>/dev/null | grep -E '\\.js' | head -100 || true"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=900, depth="active"),
    A("URL Dedupe", "URL Dedupe", "{artifacts}/urls/dedupe.txt", discover=("merge", "cat {artifacts}/urls/*.txt 2>/dev/null | sort -u | head -2000"), cmds=[
        ("normalize", "cat {targets} 2>/dev/null | sed -E 's#(\\?|&)(utm_[^&]+|fbclid=[^&]+)##g' | sort -u | head -1500"),
        ("unique", "cat {targets} 2>/dev/null | sort -u | wc -l"),
        ("hosts", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort -u | head -100"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Param URLs", "Param URLs", "{artifacts}/urls/param_urls.txt", discover=("merge", "cat {artifacts}/urls/*.txt 2>/dev/null | grep '?' | sort -u | head -500"), cmds=[
        ("params", "cat {targets} 2>/dev/null | head -500"),
        ("names", "cat {targets} 2>/dev/null | grep -Eo '[?&][a-zA-Z0-9_]+=' | cut -c2- | sort -u | head -200"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm", provides=["artifact:params.txt"]),
    A("URL Diff", "URL Diff", "{artifacts}/urls/diff.txt", discover=("known", "cat {artifacts}/urls/*.txt 2>/dev/null | sort -u | head -300"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("hosts", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort -u | head -60"),
        ("ext", "cat {targets} 2>/dev/null | grep -Eo '\\.[a-z]{2,5}($|\\?)' | sort | uniq -c | head -20"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("URL Summary", "URL Summary", "{artifacts}/urls/summary.txt", [
        ("count", "cat {artifacts}/urls/*.txt 2>/dev/null | wc -l"),
        ("hosts", "cat {artifacts}/urls/*.txt 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort | uniq -c | sort -rn | head -20"),
        ("params", "cat {artifacts}/urls/*.txt 2>/dev/null | grep -c '?'"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("URL Consolidate", "URL Consolidate", "{artifacts}/urls/consolidated.txt", [
        ("merge", "find {artifacts}/urls -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -3000 || true"),
        ("urls", "find {artifacts}/urls -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -1000 || true"),
        ("params", "find {artifacts}/urls -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[?&][a-zA-Z0-9_]+=' | head -300 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Wayback URLs", "Wayback URLs", "{artifacts}/urls/wayback.txt", [
        ("cdx", "curl -s --max-time 25 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=500' 2>/dev/null | head -500 || true"),
        ("gau", "gau --threads 5 --subs '{domain}' 2>/dev/null | head -500 || true"),
        ("waybackurls", "echo '{domain}' | waybackurls 2>/dev/null | head -300 || true"),
    ], post=["dedupe"], timeout=600, depth="passive"),
]

CAP_RECON_ARCHIVE_MINING = {"id": "recon.archive-mining", "phase": "recon", "label": "ARCHIVE MINING", "summary": "Mine archives, CDX and common crawl for historical surface", "risk": "R1", "noise": "low", "mitre": ["T1596"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:archive_urls.txt"], "inputs": IN_DOMAIN}

ACTIONS_ARCHIVE_MINING = [
    A("Archive URLs", "Archive URLs", "{artifacts}/archive/urls.txt", [
        ("cdx", "curl -s --max-time 30 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=1000' 2>/dev/null | head -1000 || true"),
        ("gau", "gau --threads 5 --subs '{domain}' 2>/dev/null | head -800 || true"),
        ("waymore", "waymore -i '{domain}' -mode U -oU {artifacts}/archive/waymore.txt 2>/dev/null | head -500 || true"),
        ("waybackurls", "echo '{domain}' | waybackurls 2>/dev/null | head -500 || true"),
    ], post=["dedupe"], timeout=1800, depth="passive", provides=["artifact:archive_urls.txt"]),
    A("Parameter Mine", "Parameter Mine", "{artifacts}/archive/params.txt", discover=("urls", "cat {artifacts}/archive/*.txt 2>/dev/null | grep '?' | head -500"), cmds=[
        ("params", "cat {targets} 2>/dev/null | grep -Eo '[?&][a-zA-Z0-9_]+=' | cut -c2- | sort -u | head -300"),
        ("urls", "cat {targets} 2>/dev/null | head -300"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm", provides=["artifact:params.txt"]),
    A("CDX Sweep", "CDX Sweep", "{artifacts}/archive/cdx.txt", [
        ("cdx_all", "curl -s --max-time 30 'https://web.archive.org/cdx/search/cdx?url=*.{domain}&matchType=domain&output=text&fl=timestamp,original,statuscode&collapse=urlkey&limit=1000' 2>/dev/null | head -1000 || true"),
        ("cdx_json", "curl -s --max-time 30 'https://web.archive.org/cdx/search/cdx?url={domain}&output=json&limit=200' 2>/dev/null | head -c 8000 || true"),
        ("hosts", "curl -s --max-time 30 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=500' 2>/dev/null | sed -E 's#https?://##;s#/.*##' | sort -u | head -200 || true"),
    ], post=["dedupe"], timeout=900, depth="passive"),
    A("Common Crawl", "Common Crawl", "{artifacts}/archive/commoncrawl.txt", [
        ("index", "curl -s --max-time 25 'https://index.commoncrawl.org/collinfo.json' 2>/dev/null | head -c 2000 || true"),
        ("query", "curl -s --max-time 30 'https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=*.{domain}&output=json&limit=200' 2>/dev/null | head -c 6000 || true"),
        ("hosts", "curl -s --max-time 30 'https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=*.{domain}&output=json&limit=200' 2>/dev/null | grep -Eo '\"url\": \"[^\"]+' | head -100 || true"),
    ], post=["dedupe"], timeout=900, depth="passive"),
    A("Archive Diff", "Archive Diff", "{artifacts}/archive/diff.txt", discover=("known", "cat {artifacts}/archive/*.txt 2>/dev/null | grep -Eo 'https?://[^ ]+' | sort -u | head -300"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("paths", "cat {targets} 2>/dev/null | sed -E 's#https?://[^/]+##' | sort -u | head -200"),
        ("hosts", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort -u | head -100"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Old Endpoints", "Old Endpoints", "{artifacts}/archive/old_endpoints.txt", discover=("urls", "cat {artifacts}/archive/urls.txt 2>/dev/null | head -300"), cmds=[
        ("ext", "cat {targets} 2>/dev/null | grep -E '\\.(bak|old|zip|tar|gz|sql|conf|env|swp|orig)(\\?|$)' | head -200"),
        ("admin", "cat {targets} 2>/dev/null | grep -Ei 'admin|debug|test|dev|stage|internal' | head -200"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Archive Hosts", "Archive Hosts", "{artifacts}/archive/hosts.txt", discover=("urls", "cat {artifacts}/archive/*.txt 2>/dev/null | head -1000"), cmds=[
        ("hosts", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/:]+).*#\\1#' | sort -u | head -300"),
        ("resolve", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/:]+).*#\\1#' | sort -u | head -40 | while read h; do dig +short A \"$h\" 2>/dev/null | sed \"s|^|$h\\t|\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Archive Summary", "Archive Summary", "{artifacts}/archive/summary.txt", [
        ("count", "cat {artifacts}/archive/*.txt 2>/dev/null | wc -l"),
        ("hosts", "cat {artifacts}/archive/*.txt 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort -u | head -30"),
        ("params", "cat {artifacts}/archive/*.txt 2>/dev/null | grep -c '?'"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Archive Consolidate", "Archive Consolidate", "{artifacts}/archive/consolidated.txt", [
        ("merge", "find {artifacts}/archive -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -3000 || true"),
        ("urls", "find {artifacts}/archive -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -1500 || true"),
        ("params", "find {artifacts}/archive -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[?&][a-zA-Z0-9_]+=' | head -300 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Archive External", "Archive External", "{artifacts}/archive/external.txt", [
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | head -100 || true"),
        ("urlscan", "curl -s --max-time 25 'https://urlscan.io/api/v1/search/?q=domain:{domain}' 2>/dev/null | grep -Eo '\"url\": \"[^\"]+' | head -60 || true"),
        ("otx", "curl -s --max-time 25 'https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list?limit=100' 2>/dev/null | grep -Eo '\"url\": \"[^\"]+' | head -60 || true"),
    ], post=["dedupe"], timeout=600, depth="passive"),
]

CAP_RECON_JS_ANALYSIS = {"id": "recon.js-analysis", "phase": "recon", "label": "JS ANALYSIS", "summary": "Harvest JS and extract endpoints, secrets and sourcemaps", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:js_urls.txt"], "inputs": IN_URL}

ACTIONS_JS_ANALYSIS = [
    A("JS URL Harvest", "JS URL Harvest", "{artifacts}/js/urls.txt", [
        ("katana", "katana -u '{url}' -jc -d 3 -silent 2>/dev/null | grep -E '\\.js' | head -500 || true"),
        ("html", "curl -s --max-time 15 '{url}' 2>/dev/null | grep -Eo 'src=\"[^\"]+\\.js[^\"]*\"' | cut -d'\"' -f2 | head -200"),
        ("gau", "gau --threads 5 --subs '{domain}' 2>/dev/null | grep '\\.js' | head -200 || true"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:js_urls.txt"]),
    A("Endpoint Extract", "Endpoint Extract", "{artifacts}/js/endpoints.txt", discover=("js", "cat {artifacts}/js/urls.txt 2>/dev/null | head -40"), cmds=[
        ("fetch", "cat {targets} 2>/dev/null | head -30 | while read u; do curl -s -m 10 \"$u\" 2>/dev/null; done > {artifacts}/js/all.js"),
        ("paths", "grep -Eo '(/api/[A-Za-z0-9_./-]+|/[a-z]+/[a-z0-9_-]+)' {artifacts}/js/all.js 2>/dev/null | sort -u | head -400"),
        ("urls", "grep -Eo 'https?://[^\"'\"'\"' ]+' {artifacts}/js/all.js 2>/dev/null | sort -u | head -200"),
    ], post=["dedupe"], timeout=900, depth="active", provides=["artifact:js_endpoints.txt"]),
    A("Secret Hunt", "Secret Hunt", "{artifacts}/js/secrets.txt", discover=("js", "cat {artifacts}/js/urls.txt 2>/dev/null | head -40"), cmds=[
        ("fetch", "cat {targets} 2>/dev/null | head -30 | while read u; do curl -s -m 10 \"$u\" 2>/dev/null; done | head -c 4000000"),
        ("patterns", "grep -Eo 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}' 2>/dev/null | head -100"),
        ("jwt", "grep -Eo 'eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}' 2>/dev/null | head -40"),
    ], post=["dedupe"], timeout=900, depth="active", provides=["artifact:secrets.txt"]),
    A("Sourcemap Pull", "Sourcemap Pull", "{artifacts}/js/sourcemaps.txt", discover=("js", "cat {artifacts}/js/urls.txt 2>/dev/null | head -20"), cmds=[
        ("maps", "cat {targets} 2>/dev/null | head -15 | while read u; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 \"$u.map\"); [ \"$c\" = \"200\" ] && echo \"$u.map\"; done"),
        ("source", "cat {targets} 2>/dev/null | head -10 | while read u; do curl -s -m 8 \"$u.map\" 2>/dev/null | grep -Eo '\"sources\":\\[[^]]+' | head -c 800; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("JS Pivot", "JS Pivot", "{artifacts}/js/pivot.txt", discover=("endpoints", "cat {artifacts}/js/endpoints.txt 2>/dev/null | head -40"), cmds=[
        ("api", "cat {targets} 2>/dev/null | grep -Ei '/api|/v[0-9]/' | head -60"),
        ("hosts", "cat {targets} 2>/dev/null | grep -Eo 'https?://[^/]+' | sort -u | head -30"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("JS Diff", "JS Diff", "{artifacts}/js/diff.txt", discover=("js", "cat {artifacts}/js/urls.txt 2>/dev/null | head -100"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("hosts", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort -u | head -40"),
        ("ext", "cat {targets} 2>/dev/null | grep -Eo '\\.(js|map|json)($|\\?)' | sort | uniq -c | head -20"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("JS Summary", "JS Summary", "{artifacts}/js/summary.txt", [
        ("count", "cat {artifacts}/js/urls.txt 2>/dev/null | wc -l"),
        ("secrets", "cat {artifacts}/js/secrets.txt 2>/dev/null | head -20 || true"),
        ("endpoints", "cat {artifacts}/js/endpoints.txt 2>/dev/null | head -30 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("JS Consolidate", "JS Consolidate", "{artifacts}/js/consolidated.txt", [
        ("merge", "find {artifacts}/js -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1500 || true"),
        ("endpoints", "find {artifacts}/js -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '/[A-Za-z0-9_./-]{3,}' | head -400 || true"),
        ("secrets", "find {artifacts}/js -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("DOM Sinks", "DOM Sinks", "{artifacts}/js/sinks.txt", discover=("js", "cat {artifacts}/js/urls.txt 2>/dev/null | head -20"), cmds=[
        ("fetch", "cat {targets} 2>/dev/null | head -15 | while read u; do curl -s -m 10 \"$u\" 2>/dev/null; done | head -c 2000000"),
        ("sinks", "grep -Eo 'innerHTML|outerHTML|document.write|eval\\(|setTimeout\\(|location.hash|postMessage' 2>/dev/null | sort | uniq -c | head -20"),
        ("sources", "grep -Eo 'location.search|location.href|document.referrer|window.name' 2>/dev/null | sort | uniq -c | head -20"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("JS Libraries", "JS Libraries", "{artifacts}/js/libs.txt", discover=("js", "cat {artifacts}/js/urls.txt 2>/dev/null | head -30"), cmds=[
        ("fetch", "cat {targets} 2>/dev/null | head -20 | while read u; do curl -s -m 8 \"$u\" 2>/dev/null | head -c 4000; done"),
        ("libs", "grep -Eio '(jquery|react|angular|vue|bootstrap|lodash|moment|axios)[ -/]?[0-9.]*' 2>/dev/null | sort -u | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
]

CAP_RECON_PARAMETER_DISCOVERY = {"id": "recon.parameter-discovery", "phase": "recon", "label": "PARAMETER DISCOVERY", "summary": "Discover hidden and reflected parameters on endpoints", "risk": "R1", "noise": "medium", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "json", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:urls.txt"], "provides": ["artifact:params.json"], "inputs": IN_URL}

ACTIONS_PARAMETER_DISCOVERY = [
    A("Parameter Discovery", "Parameter Discovery", "{artifacts}/params/discovery.json", [
        ("arjun", "arjun -u '{url}' -m GET,POST -t 20 -oJ {artifacts}/params/arjun.json 2>/dev/null | head -60 || true"),
        ("x8", "x8 -u '{url}' -w '{wordlist}' -o {artifacts}/params/x8.txt 2>/dev/null | head -60 || true"),
        ("paramspider", "paramspider -d '{domain}' 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=1800, depth="active", provides=["artifact:params.json"]),
    A("Reflection Check", "Reflection Check", "{artifacts}/params/reflection.txt", discover=("urls", "cat {artifacts}/urls/param_urls.txt 2>/dev/null | head -30"), cmds=[
        ("reflect", "cat {targets} 2>/dev/null | head -15 | while read u; do p=$(echo \"$u\" | grep -Eo '[?&][a-zA-Z0-9_]+=' | head -1 | tr -d '?&='); [ -n \"$p\" ] && echo \"$u $p\"; done"),
        ("probe", "cat {targets} 2>/dev/null | head -10 | while read u; do curl -s -m 8 \"$u\" 2>/dev/null | grep -Eo 'reflect[0-9]*' | head -2; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Hidden Params", "Hidden Params", "{artifacts}/params/hidden.txt", discover=("urls", "cat {artifacts}/urls/endpoints.txt 2>/dev/null | head -20"), cmds=[
        ("fuzz", "cat {targets} 2>/dev/null | head -10 | while read u; do for p in debug test admin id page file url; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 6 \"$u?$p=1\"); echo \"$c $u?$p=1\"; done; done"),
        ("names", "for p in debug test admin id page file url redirect next callback; do echo $p; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Arjun Scan", "Arjun Scan", "{artifacts}/params/arjun.txt", [
        ("arjun", "arjun -u '{url}' -m GET -t 15 2>/dev/null | head -80 || true"),
        ("arjun_post", "arjun -u '{url}' -m POST -t 15 2>/dev/null | head -80 || true"),
        ("headers", "arjun -u '{url}' --headers -t 10 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=1200, depth="active"),
    A("Param Pivot", "Param Pivot", "{artifacts}/params/pivot.txt", discover=("params", "cat {artifacts}/params/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9_]{2,20}' | sort -u | head -30"), cmds=[
        ("names", "cat {targets} 2>/dev/null | head -30"),
        ("test", "cat {targets} 2>/dev/null | head -10 | while read p; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 6 '{url}?$p=1'); echo \"$c $p\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Param Diff", "Param Diff", "{artifacts}/params/diff.txt", discover=("known", "cat {artifacts}/params/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9_]{2,20}' | sort -u | head -60"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -60"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Param Summary", "Param Summary", "{artifacts}/params/summary.txt", [
        ("names", "cat {artifacts}/params/*.txt 2>/dev/null | grep -Eo '[a-zA-Z0-9_]{2,20}' | sort | uniq -c | sort -rn | head -30"),
        ("count", "cat {artifacts}/params/*.txt 2>/dev/null | wc -l"),
        ("urls", "cat {artifacts}/urls/param_urls.txt 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Param Consolidate", "Param Consolidate", "{artifacts}/params/consolidated.txt", [
        ("merge", "find {artifacts}/params -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1000 || true"),
        ("names", "find {artifacts}/params -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-zA-Z0-9_]{2,20}' | sort -u | head -200 || true"),
        ("urls", "find {artifacts}/params -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Param External", "Param External", "{artifacts}/params/external.txt", [
        ("gau", "gau --threads 5 --subs '{domain}' 2>/dev/null | grep '?' | head -200 || true"),
        ("wayback", "curl -s --max-time 25 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=300' 2>/dev/null | grep '?' | head -200 || true"),
        ("names", "gau --threads 5 --subs '{domain}' 2>/dev/null | grep -Eo '[?&][a-zA-Z0-9_]+=' | head -100 || true"),
    ], post=["dedupe"], timeout=600, depth="passive"),
    A("Param Map", "Param Map", "{artifacts}/params/map.txt", discover=("urls", "cat {artifacts}/urls/param_urls.txt 2>/dev/null | head -40"), cmds=[
        ("map", "cat {targets} 2>/dev/null | head -40 | while read u; do echo \"$u\"; echo \"$u\" | grep -Eo '[?&][a-zA-Z0-9_]+=' | head -5; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("hosts", "cat {targets} 2>/dev/null | sed -E 's#https?://([^/]+).*#\\1#' | sort -u | head -20"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
]

CAP_RECON_API_DISCOVERY = {"id": "recon.api-discovery", "phase": "recon", "label": "API DISCOVERY", "summary": "Find API paths, specs, GraphQL and gRPC surfaces", "risk": "R1", "noise": "medium", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:live.txt"], "provides": ["artifact:api.txt"], "inputs": IN_URL}

ACTIONS_API_DISCOVERY = [
    A("API Paths", "API Paths", "{artifacts}/api/paths.txt", [
        ("ffuf", "ffuf -u '{url}/FUZZ' -w '{wordlist}' -mc 200,201,401,403,405 -ac -t 40 -of json -o {artifacts}/api/ffuf.json 2>/dev/null | head -20 || true"),
        ("common", "for p in api api/v1 api/v2 rest graphql swagger openapi.json v2/api-docs; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" != \"404\" ] && echo \"$c $p\"; done"),
        ("methods", "for m in GET POST PUT; do echo -n \"$m \"; curl -s -o /dev/null -w '%{http_code}\\n' -X $m -m 8 '{url}/api'; done"),
    ], post=["dedupe"], timeout=900, depth="active", provides=["artifact:api.txt"]),
    A("Swagger Hunt", "Swagger Hunt", "{artifacts}/api/swagger.txt", [
        ("paths", "for p in swagger.json swagger/v1/swagger.json openapi.json openapi.yaml api-docs v2/api-docs v3/api-docs .well-known/openapi.json; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" = \"200\" ] && echo \"$c $p\"; done"),
        ("content", "for p in swagger.json openapi.json v2/api-docs; do curl -s -m 8 '{url}/$p' 2>/dev/null | head -c 2000; done"),
        ("title", "curl -s -m 8 '{url}/swagger.json' 2>/dev/null | grep -Eo '\"title\": \"[^\"]+' | head -5"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("GraphQL Probe", "GraphQL Probe", "{artifacts}/api/graphql.txt", [
        ("endpoint", "for p in graphql graphiql api/graphql v1/graphql; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" != \"404\" ] && echo \"$c $p\"; done"),
        ("introspect", "curl -s -m 10 -X POST -H 'Content-Type: application/json' -d '{\"query\":\"{__schema{types{name}}}\"}' '{url}/graphql' 2>/dev/null | head -c 1500"),
        ("get", "curl -s -m 8 '{url}/graphql?query=%7B__typename%7D' 2>/dev/null | head -c 500"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("OpenAPI Pull", "OpenAPI Pull", "{artifacts}/api/openapi.txt", [
        ("spec", "for p in openapi.json openapi.yaml swagger.json api-docs; do curl -s -m 10 '{url}/$p' 2>/dev/null | head -c 3000; done"),
        ("paths", "for p in openapi.json swagger.json; do curl -s -m 10 '{url}/$p' 2>/dev/null | grep -Eo '\"/[a-zA-Z0-9_/{}.-]+\"' | head -100; done"),
        ("version", "curl -s -m 8 '{url}/openapi.json' 2>/dev/null | grep -Eo '\"openapi\": ?\"[^\"]+' | head -3"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("API Pivot", "API Pivot", "{artifacts}/api/pivot.txt", discover=("paths", "cat {artifacts}/api/paths.txt 2>/dev/null | head -30"), cmds=[
        ("paths", "cat {targets} 2>/dev/null | head -30"),
        ("probe", "cat {targets} 2>/dev/null | head -10 | while read p; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 6 '{url}/$p'); echo \"$c $p\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("API Diff", "API Diff", "{artifacts}/api/diff.txt", discover=("known", "cat {artifacts}/api/*.txt 2>/dev/null | grep -Eo '/[a-zA-Z0-9_/-]{2,}' | sort -u | head -60"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -60"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("API Summary", "API Summary", "{artifacts}/api/summary.txt", [
        ("found", "cat {artifacts}/api/*.txt 2>/dev/null | grep -Eo '^[0-9]{3} [^ ]+' | head -40 || true"),
        ("specs", "cat {artifacts}/api/*.txt 2>/dev/null | grep -Ei 'swagger|openapi|graphql' | head -20 || true"),
        ("count", "cat {artifacts}/api/*.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("API Consolidate", "API Consolidate", "{artifacts}/api/consolidated.txt", [
        ("merge", "find {artifacts}/api -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1000 || true"),
        ("paths", "find {artifacts}/api -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '/[a-zA-Z0-9_/-]{2,}' | head -300 || true"),
        ("urls", "find {artifacts}/api -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("API External", "API External", "{artifacts}/api/external.txt", [
        ("gau", "gau --threads 5 --subs '{domain}' 2>/dev/null | grep -Ei '/api/|/v[0-9]/|graphql' | head -150 || true"),
        ("wayback", "curl -s --max-time 25 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=300' 2>/dev/null | grep -Ei '/api/|graphql' | head -100 || true"),
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo 'api\\.[a-z0-9.-]+' | head -20 || true"),
    ], post=["dedupe"], timeout=600, depth="passive"),
    A("Spec Validate", "Spec Validate", "{artifacts}/api/spec_validate.txt", discover=("specs", "for p in swagger.json openapi.json v2/api-docs; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 6 '{url}/$p'); [ \"$c\" = \"200\" ] && echo \"$p\"; done"), cmds=[
        ("specs", "cat {targets} 2>/dev/null | head -10"),
        ("json", "cat {targets} 2>/dev/null | head -3 | while read p; do curl -s -m 8 '{url}/$p' 2>/dev/null | python3 -m json.tool 2>/dev/null | head -20; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=240, depth="active"),
]

CAP_RECON_CONTENT_DISCOVERY = {"id": "recon.content-discovery", "phase": "recon", "label": "CONTENT DISCOVERY", "summary": "Discover directories, files, backups and VCS metadata", "risk": "R2", "noise": "medium", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "json", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:live.txt"], "provides": ["artifact:content.json"], "inputs": IN_URL}

ACTIONS_CONTENT_DISCOVERY = [
    A("Directory Discovery", "Directory Discovery", "{artifacts}/content/dirs.json", [
        ("ffuf", "ffuf -u '{url}/FUZZ' -w '{wordlist}' -mc all -fc 404 -ac -acc -e .php,.bak,.old,.zip,.json,.xml,.env,.txt -of json -o {artifacts}/content/dirs.json -t 40 -rate 120 2>/dev/null | head -20 || true"),
        ("feroxbuster", "feroxbuster -u '{url}' -w '{wordlist}' -d 2 -C 404 --json -o {artifacts}/content/ferox.json 2>/dev/null | head -20 || true"),
        ("gobuster", "gobuster dir -u '{url}' -w '{wordlist}' -q -t 30 2>/dev/null | head -80 || true"),
    ], post=["dedupe"], timeout=1800, depth="active", provides=["artifact:content.json"]),
    A("File Discovery", "File Discovery", "{artifacts}/content/files.txt", [
        ("ext", "for f in robots.txt sitemap.xml .htaccess .env config.php backup.zip db.sql index.php.bak composer.json package.json; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$f'); [ \"$c\" = \"200\" ] && echo \"$c $f\"; done"),
        ("listing", "for d in uploads files backup backups assets static; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$d/'); [ \"$c\" = \"200\" ] && echo \"$c $d/\"; done"),
        ("content", "curl -s -m 8 '{url}/robots.txt' 2>/dev/null | head -40"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Backup Hunt", "Backup Hunt", "{artifacts}/content/backups.txt", [
        ("suffix", "for f in index index.php app config db backup site www; do for s in .bak .old .orig .zip .tar.gz .sql .swp ~; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 5 '{url}/$f$s'); [ \"$c\" = \"200\" ] && echo \"$c $f$s\"; done; done"),
        ("dirs", "for d in backup backups old _backup db dumps; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 6 '{url}/$d/'); [ \"$c\" != \"404\" ] && echo \"$c $d/\"; done"),
        ("count", "for f in backup.zip db.sql; do curl -s -o /dev/null -w '%{http_code} %{size_download} '$f'\\n' -m 8 '{url}/$f'; done"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("VCS Hunt", "VCS Hunt", "{artifacts}/content/vcs.txt", [
        ("git", "for p in .git/HEAD .git/config .git/index .svn/entries .hg/requires; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" = \"200\" ] && echo \"$c $p\"; done"),
        ("head", "curl -s -m 8 '{url}/.git/HEAD' 2>/dev/null | head -3"),
        ("config", "curl -s -m 8 '{url}/.git/config' 2>/dev/null | head -20"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Content Diff", "Content Diff", "{artifacts}/content/diff.txt", discover=("found", "cat {artifacts}/content/*.txt 2>/dev/null | grep -Eo '^[0-9]{3} [^ ]+' | head -80"), cmds=[
        ("found", "cat {targets} 2>/dev/null | head -80"),
        ("sizes", "cat {targets} 2>/dev/null | head -20 | while read c p; do curl -s -o /dev/null -w \"%{size_download} $p\\n\" -m 6 '{url}/$p'; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Admin Paths", "Admin Paths", "{artifacts}/content/admin.txt", [
        ("paths", "for p in admin administrator admin.php admin/login wp-admin manager console panel dashboard login; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 6 '{url}/$p'); [ \"$c\" != \"404\" ] && echo \"$c $p\"; done"),
        ("titles", "for p in admin login dashboard; do echo \"== $p\"; curl -s -m 6 '{url}/$p' 2>/dev/null | grep -Eio '<title>[^<]*' | head -2; done"),
        ("redirect", "for p in admin console; do curl -s -o /dev/null -w '%{http_code} %{redirect_url} '$p'\\n' -m 6 '{url}/$p'; done"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Content Summary", "Content Summary", "{artifacts}/content/summary.txt", [
        ("codes", "cat {artifacts}/content/*.txt 2>/dev/null | grep -Eo '^[0-9]{3}' | sort | uniq -c | head -10"),
        ("paths", "cat {artifacts}/content/*.txt 2>/dev/null | grep -Eo '^[0-9]{3} [^ ]+' | head -60 || true"),
        ("sensitive", "cat {artifacts}/content/*.txt 2>/dev/null | grep -Ei 'env|backup|sql|git|admin|config' | head -40 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Content Consolidate", "Content Consolidate", "{artifacts}/content/consolidated.txt", [
        ("merge", "find {artifacts}/content -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1200 || true"),
        ("paths", "find {artifacts}/content -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '^[0-9]{3} [^ ]+' | head -400 || true"),
        ("urls", "find {artifacts}/content -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -200 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Soft404 Check", "Soft404 Check", "{artifacts}/content/soft404.txt", [
        ("random", "for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code} %{size_download}\\n' -m 6 '{url}/random$RANDOM$i'; done"),
        ("baseline", "curl -s -o /dev/null -w '%{http_code} %{size_download}\\n' -m 6 '{url}/nonexistent-xyz-123'"),
        ("headers", "curl -sI -m 6 '{url}/nonexistent-xyz-123' 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Extension Fuzz", "Extension Fuzz", "{artifacts}/content/extensions.txt", discover=("bases", "cat {artifacts}/content/files.txt 2>/dev/null | grep -Eo '[^ ]+$' | head -10"), cmds=[
        ("bases", "cat {targets} 2>/dev/null | head -10"),
        ("exts", "cat {targets} 2>/dev/null | head -5 | while read f; do for e in .bak .old .zip .txt .php~ .swp; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 5 '{url}/$f$e'); [ \"$c\" = \"200\" ] && echo \"$c $f$e\"; done; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
]

CAP_RECON_VHOST = {"id": "recon.vhost", "phase": "recon", "label": "VHOST DISCOVERY", "summary": "Brute virtual hosts via Host header and SNI", "risk": "R2", "noise": "medium", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "json", "timeout": 1200, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:live.txt"], "provides": ["artifact:vhosts.json"], "inputs": IN_URL}

ACTIONS_VHOST = [
    A("VHost Fuzz", "VHost Fuzz", "{artifacts}/vhost/fuzz.json", [
        ("baseline", "curl -s -o /dev/null -w '%{size_download}\\n' -m 8 '{url}'"),
        ("ffuf", "ffuf -u '{url}' -H 'Host: FUZZ.{domain}' -w '{wordlist}' -mc all -ac -of json -o {artifacts}/vhost/fuzz.json -t 40 2>/dev/null | head -20 || true"),
        ("gobuster", "gobuster vhost -u '{url}' -w '{wordlist}' -q --append-domain 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:vhosts.json"]),
    A("SNI Fuzz", "SNI Fuzz", "{artifacts}/vhost/sni.txt", discover=("names", "head -20 '{wordlist}'"), cmds=[
        ("sni", "cat {targets} 2>/dev/null | head -15 | while read v; do echo | openssl s_client -connect {domain}:443 -servername \"$v.{domain}\" 2>/dev/null | grep -E 'subject=' | head -1; done"),
        ("names", "cat {targets} 2>/dev/null | head -20"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Host Header", "Host Header", "{artifacts}/vhost/hostheader.txt", [
        ("baseline", "curl -s -o /dev/null -w '%{http_code} %{size_download}\\n' -m 8 '{url}'"),
        ("spoof", "for h in localhost 127.0.0.1 '{domain}'; do curl -s -o /dev/null -w \"%{http_code} %{size_download} $h\\n\" -H \"Host: $h\" -m 8 '{url}'; done"),
        ("forwarded", "curl -sI -m 8 -H 'X-Forwarded-Host: internal' '{url}' 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Default Exclude", "Default Exclude", "{artifacts}/vhost/baseline.txt", [
        ("default", "curl -s -m 8 '{url}' 2>/dev/null | md5sum"),
        ("size", "curl -s -o /dev/null -w '%{size_download}\\n' -m 8 '{url}'"),
        ("title", "curl -s -m 8 '{url}' 2>/dev/null | grep -Eio '<title>[^<]*' | head -2"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("VHost Verify", "VHost Verify", "{artifacts}/vhost/verify.txt", discover=("found", "cat {artifacts}/vhost/*.txt 2>/dev/null | grep -Eo '[a-z0-9._-]+\\.' | sort -u | head -20"), cmds=[
        ("found", "cat {targets} 2>/dev/null | head -20"),
        ("probe", "cat {targets} 2>/dev/null | head -10 | while read v; do c=$(curl -s -o /dev/null -w '%{http_code} %{size_download}' -H \"Host: $v{domain}\" -m 6 '{url}'); echo \"$c $v\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("VHost Diff", "VHost Diff", "{artifacts}/vhost/diff.txt", discover=("known", "cat {artifacts}/vhost/*.txt 2>/dev/null | head -40"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -40"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("VHost Summary", "VHost Summary", "{artifacts}/vhost/summary.txt", [
        ("sizes", "cat {artifacts}/vhost/*.txt 2>/dev/null | grep -Eo '[0-9]+ [a-z0-9._-]+' | sort -n | head -30"),
        ("count", "cat {artifacts}/vhost/*.txt 2>/dev/null | wc -l"),
        ("baseline", "cat {artifacts}/vhost/baseline.txt 2>/dev/null | head -3 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("VHost Consolidate", "VHost Consolidate", "{artifacts}/vhost/consolidated.txt", [
        ("merge", "find {artifacts}/vhost -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("hosts", "find {artifacts}/vhost -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-z0-9._-]+\\.' | head -200 || true"),
        ("sizes", "find {artifacts}/vhost -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[0-9]{2,} [a-z0-9._-]+' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("VHost Resolve", "VHost Resolve", "{artifacts}/vhost/resolve.txt", discover=("names", "head -20 '{wordlist}'"), cmds=[
        ("dns", "cat {targets} 2>/dev/null | head -15 | while read v; do dig +short A \"$v.{domain}\" 2>/dev/null | sed \"s|^|$v\\t|\"; done"),
        ("cname", "cat {targets} 2>/dev/null | head -10 | while read v; do dig +short CNAME \"$v.{domain}\" 2>/dev/null | sed \"s|^|$v\\t|\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("VHost External", "VHost External", "{artifacts}/vhost/external.txt", [
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | head -150 || true"),
        ("shodan", "curl -s --max-time 20 'https://internetdb.shodan.io/{domain}' 2>/dev/null | head -c 1500 || true"),
        ("urlscan", "curl -s --max-time 20 'https://urlscan.io/api/v1/search/?q=domain:{domain}' 2>/dev/null | grep -Eo '\"domain\": \"[^\"]+' | head -40 || true"),
    ], post=["lowercase", "extract_hosts", "sort_unique"], timeout=600, depth="passive"),
]

CAP_RECON_GIT_EXPOSURE = {"id": "recon.git-exposure", "phase": "recon", "label": "GIT EXPOSURE", "summary": "Detect exposed git repos, dump them and scan history", "risk": "R2", "noise": "medium", "mitre": ["T1552"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:git_exposure.txt"], "inputs": IN_URL}

ACTIONS_GIT_EXPOSURE = [
    A("Git Leak", "Git Leak", "{artifacts}/git/leak.txt", [
        ("head", "for p in .git/HEAD .git/config .git/description .git/index; do c=$(curl -s -o /dev/null -w '%{http_code}' -m 8 '{url}/$p'); [ \"$c\" = \"200\" ] && echo \"$c $p\"; done"),
        ("content", "curl -s -m 8 '{url}/.git/HEAD' 2>/dev/null | head -3"),
        ("refs", "curl -s -m 8 '{url}/.git/refs/heads/master' 2>/dev/null | head -3; curl -s -m 8 '{url}/.git/refs/heads/main' 2>/dev/null | head -3"),
    ], post=["dedupe"], timeout=300, depth="active", provides=["artifact:git_exposure.txt"]),
    A("Repo Dump", "Repo Dump", "{artifacts}/git/dump.txt", [
        ("dumper", "git-dumper '{url}/.git' {artifacts}/git/dump 2>&1 | tail -20 || true"),
        ("list", "find {artifacts}/git/dump -type f 2>/dev/null | head -100 || true"),
        ("log", "git -C {artifacts}/git/dump log --oneline -20 2>/dev/null || true"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:git_dump.txt"]),
    A("Git Config", "Git Config", "{artifacts}/git/config.txt", [
        ("config", "curl -s -m 8 '{url}/.git/config' 2>/dev/null | head -40"),
        ("urls", "curl -s -m 8 '{url}/.git/config' 2>/dev/null | grep -Eo 'url = [^ ]+' | head -10"),
        ("remote", "curl -s -m 8 '{url}/.git/packed-refs' 2>/dev/null | head -20"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Git History", "Git History", "{artifacts}/git/history.txt", [
        ("log", "git -C {artifacts}/git/dump log --all --oneline --stat 2>/dev/null | head -100 || true"),
        ("authors", "git -C {artifacts}/git/dump log --all --format='%an %ae' 2>/dev/null | sort -u | head -40 || true"),
        ("deleted", "git -C {artifacts}/git/dump log --all --diff-filter=D --name-only --format='' 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=600, depth="confirm"),
    A("Git Pivot", "Git Pivot", "{artifacts}/git/pivot.txt", [
        ("authors", "git -C {artifacts}/git/dump log --all --format='%ae' 2>/dev/null | sort -u | head -20 || true"),
        ("remotes", "git -C {artifacts}/git/dump remote -v 2>/dev/null | head -10 || true"),
        ("files", "find {artifacts}/git/dump -type f 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Git Secrets", "Git Secrets", "{artifacts}/git/secrets.txt", [
        ("trufflehog", "trufflehog filesystem {artifacts}/git/dump --json 2>/dev/null | head -c 6000 || true"),
        ("grep", "grep -rEio '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|password[\"'\"'\"'= :]+[^ \"'\"'\"']{6,})' {artifacts}/git/dump 2>/dev/null | head -80 || true"),
        ("env", "find {artifacts}/git/dump -name '*.env*' -o -name '*.yml' -o -name '*.json' 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Git Diff", "Git Diff", "{artifacts}/git/diff.txt", discover=("files", "find {artifacts}/git/dump -type f 2>/dev/null | head -100"), cmds=[
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("ext", "cat {targets} 2>/dev/null | grep -Eo '\\.[a-z]{2,5}$' | sort | uniq -c | head -20"),
        ("size", "du -sh {artifacts}/git/dump 2>/dev/null || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Git Summary", "Git Summary", "{artifacts}/git/summary.txt", [
        ("commits", "git -C {artifacts}/git/dump rev-list --count HEAD 2>/dev/null || true"),
        ("branch", "git -C {artifacts}/git/dump branch -a 2>/dev/null | head -10 || true"),
        ("files", "find {artifacts}/git/dump -type f 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Git Consolidate", "Git Consolidate", "{artifacts}/git/consolidated.txt", [
        ("merge", "find {artifacts}/git -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1200 || true"),
        ("urls", "find {artifacts}/git -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -200 || true"),
        ("emails", "find {artifacts}/git -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Repo Verify", "Repo Verify", "{artifacts}/git/verify.txt", [
        ("head", "curl -s -o /dev/null -w '%{http_code}\\n' -m 8 '{url}/.git/HEAD'"),
        ("objects", "curl -s -o /dev/null -w '%{http_code}\\n' -m 8 '{url}/.git/objects/info/packs'"),
        ("packed", "curl -s -m 8 '{url}/.git/packed-refs' 2>/dev/null | head -5"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Git External", "Git External", "{artifacts}/git/external.txt", [
        ("github", "curl -s --max-time 20 'https://api.github.com/search/repositories?q={domain}' 2>/dev/null | grep -Eo '\"clone_url\": \"[^\"]+' | head -20 || true"),
        ("crtsh", "curl -s --max-time 20 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo 'git\\.[a-z0-9.-]+' | head -10 || true"),
        ("search", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=site%3Agithub.com+%22{domain}%22' 2>/dev/null | grep -Eo 'github\\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
]

CAP_RECON_CODE_LEAKAGE = {"id": "recon.code-leakage", "phase": "recon", "label": "CODE LEAKAGE", "summary": "Scan for leaked secrets, configs and code exposure", "risk": "R1", "noise": "low", "mitre": ["T1552"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:secrets.txt"], "inputs": IN_TARGET}

ACTIONS_CODE_LEAKAGE = [
    A("Secret Scan", "Secret Scan", "{artifacts}/leak/secrets.txt", [
        ("trufflehog", "trufflehog filesystem '{target}' --json 2>/dev/null | head -c 8000 || true"),
        ("gitleaks", "gitleaks detect --source '{target}' --report-format json --report-path {artifacts}/leak/gitleaks.json 2>/dev/null | head -40 || true"),
        ("grep", "grep -rEio '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})' '{target}' 2>/dev/null | head -80 || true"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:secrets.txt"]),
    A("Git History", "Git History", "{artifacts}/leak/git.txt", [
        ("log", "git -C '{target}' log --all --oneline --stat 2>/dev/null | head -80 || true"),
        ("secrets", "git -C '{target}' log --all -p 2>/dev/null | grep -Eio '(AKIA[0-9A-Z]{16}|password[=: ][^ ]{6,}|gh[pousr]_[A-Za-z0-9]{20,})' | head -60 || true"),
        ("authors", "git -C '{target}' log --all --format='%ae' 2>/dev/null | sort -u | head -20 || true"),
    ], post=["dedupe"], timeout=900, depth="active"),
    A("Config Leak", "Config Leak", "{artifacts}/leak/config.txt", [
        ("files", "find '{target}' -maxdepth 3 \\( -name '.env*' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' -o -name '*.conf' -o -name '*.ini' \\) 2>/dev/null | head -60"),
        ("content", "find '{target}' -maxdepth 3 -name '.env*' 2>/dev/null | head -5 | while read f; do echo \"== $f\"; head -20 \"$f\"; done"),
        ("creds", "grep -rEio '(password|passwd|secret|token|api_key)[\"'\"'\"'= :]+[^ \"'\"'\"']{6,}' '{target}' 2>/dev/null | head -60"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Dork Sweep", "Dork Sweep", "{artifacts}/leak/dorks.txt", [
        ("github", "curl -s --max-time 20 'https://api.github.com/search/code?q={domain}' 2>/dev/null | head -c 2000 || true"),
        ("search", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=%22{domain}%22+password+OR+token+OR+api_key' 2>/dev/null | grep -Eo 'https?://[^\"&<> ]+' | grep -v duckduckgo | head -30 || true"),
        ("paste", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=site%3Apastebin.com+%22{domain}%22' 2>/dev/null | grep -Eo 'pastebin\\.com/[A-Za-z0-9]+' | head -10 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
    A("Leak Pivot", "Leak Pivot", "{artifacts}/leak/pivot.txt", discover=("secrets", "cat {artifacts}/leak/*.txt 2>/dev/null | grep -Eo '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+)' | sort -u | head -20"), cmds=[
        ("secrets", "cat {targets} 2>/dev/null | head -20"),
        ("types", "cat {targets} 2>/dev/null | grep -Eo '^(AKIA|gh|sk_live|eyJ)' | sort | uniq -c"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Leak Diff", "Leak Diff", "{artifacts}/leak/diff.txt", discover=("known", "cat {artifacts}/leak/*.txt 2>/dev/null | head -60"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -60"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Leak Summary", "Leak Summary", "{artifacts}/leak/summary.txt", [
        ("secrets", "cat {artifacts}/leak/secrets.txt 2>/dev/null | head -30 || true"),
        ("files", "cat {artifacts}/leak/config.txt 2>/dev/null | grep -Eo '^== [^ ]+' | head -20 || true"),
        ("count", "cat {artifacts}/leak/*.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Leak Consolidate", "Leak Consolidate", "{artifacts}/leak/consolidated.txt", [
        ("merge", "find {artifacts}/leak -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1200 || true"),
        ("secrets", "find {artifacts}/leak -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}' | head -100 || true"),
        ("emails", "find {artifacts}/leak -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Env Files", "Env Files", "{artifacts}/leak/env.txt", [
        ("find", "find '{target}' -maxdepth 4 -name '.env*' 2>/dev/null | head -30"),
        ("keys", "find '{target}' -maxdepth 4 -name '.env*' 2>/dev/null | head -5 | while read f; do grep -Eio '^[A-Z_]+=' \"$f\" | head -20; done"),
        ("count", "find '{target}' -maxdepth 4 -name '.env*' 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Leak External", "Leak External", "{artifacts}/leak/external.txt", [
        ("github", "curl -s --max-time 20 'https://api.github.com/search/repositories?q={domain}' 2>/dev/null | grep -Eo '\"full_name\": \"[^\"]+' | head -20 || true"),
        ("crtsh", "curl -s --max-time 20 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.-]+\\.[a-z]{2,}\"' | head -40 || true"),
        ("urlscan", "curl -s --max-time 20 'https://urlscan.io/api/v1/search/?q=domain:{domain}' 2>/dev/null | head -c 2000 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
]

CAP_RECON_METADATA_EXTRACTION = {"id": "recon.metadata-extraction", "phase": "recon", "label": "METADATA EXTRACTION", "summary": "Extract metadata from documents, images and PDFs", "risk": "R1", "noise": "low", "mitre": ["T1592"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 900, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:metadata.txt"], "inputs": IN_TARGET}

ACTIONS_METADATA_EXTRACTION = [
    A("Extract Metadata", "Extract Metadata", "{artifacts}/meta/extract.txt", [
        ("exiftool", "exiftool '{target}' 2>/dev/null | head -60 || true"),
        ("file", "file '{target}' 2>/dev/null | head -5"),
        ("strings", "strings -n 8 '{target}' 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=300, depth="passive", provides=["artifact:metadata.txt"]),
    A("Document Recon", "Document Recon", "{artifacts}/meta/documents.txt", discover=("docs", "find '{target}' -maxdepth 3 \\( -iname '*.pdf' -o -iname '*.doc*' -o -iname '*.xls*' -o -iname '*.ppt*' \\) 2>/dev/null | head -30"), cmds=[
        ("docs", "cat {targets} 2>/dev/null | head -30"),
        ("meta", "cat {targets} 2>/dev/null | head -10 | while read f; do echo \"== $f\"; exiftool \"$f\" 2>/dev/null | grep -Ei 'author|creator|company|producer|title|modified' | head -8; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:doc_metadata.txt"]),
    A("Image Metadata", "Image Metadata", "{artifacts}/meta/images.txt", discover=("imgs", "find '{target}' -maxdepth 3 \\( -iname '*.jpg' -o -iname '*.png' -o -iname '*.tif*' -o -iname '*.gif' \\) 2>/dev/null | head -30"), cmds=[
        ("imgs", "cat {targets} 2>/dev/null | head -20"),
        ("gps", "cat {targets} 2>/dev/null | head -10 | while read f; do exiftool -GPSLatitude -GPSLongitude \"$f\" 2>/dev/null | head -4; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("PDF Metadata", "PDF Metadata", "{artifacts}/meta/pdf.txt", discover=("pdfs", "find '{target}' -maxdepth 3 -iname '*.pdf' 2>/dev/null | head -20"), cmds=[
        ("pdfs", "cat {targets} 2>/dev/null | head -20"),
        ("info", "cat {targets} 2>/dev/null | head -8 | while read f; do echo \"== $f\"; pdfinfo \"$f\" 2>/dev/null | head -10; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Metadata Pivot", "Metadata Pivot", "{artifacts}/meta/pivot.txt", discover=("meta", "cat {artifacts}/meta/*.txt 2>/dev/null | grep -Eio '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+|[a-z]+/[a-z]+' | head -20"), cmds=[
        ("meta", "cat {targets} 2>/dev/null | head -20"),
        ("users", "cat {artifacts}/meta/*.txt 2>/dev/null | grep -Ei 'author|creator|username' | head -20 || true"),
        ("paths", "cat {artifacts}/meta/*.txt 2>/dev/null | grep -Eo '/[a-zA-Z0-9_./-]{4,}' | head -20 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Meta Diff", "Meta Diff", "{artifacts}/meta/diff.txt", discover=("known", "cat {artifacts}/meta/*.txt 2>/dev/null | head -40"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -40"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Meta Summary", "Meta Summary", "{artifacts}/meta/summary.txt", [
        ("authors", "cat {artifacts}/meta/*.txt 2>/dev/null | grep -Ei 'author|creator|company' | sort -u | head -20"),
        ("software", "cat {artifacts}/meta/*.txt 2>/dev/null | grep -Ei 'producer|software|application' | head -20"),
        ("count", "cat {artifacts}/meta/*.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Meta Consolidate", "Meta Consolidate", "{artifacts}/meta/consolidated.txt", [
        ("merge", "find {artifacts}/meta -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -900 || true"),
        ("emails", "find {artifacts}/meta -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+' | head -60 || true"),
        ("paths", "find {artifacts}/meta -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '/[a-zA-Z0-9_./-]{4,}' | head -60 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Office Meta", "Office Meta", "{artifacts}/meta/office.txt", discover=("office", "find '{target}' -maxdepth 3 \\( -iname '*.docx' -o -iname '*.xlsx' -o -iname '*.pptx' \\) 2>/dev/null | head -15"), cmds=[
        ("office", "cat {targets} 2>/dev/null | head -15"),
        ("unzip", "cat {targets} 2>/dev/null | head -5 | while read f; do unzip -p \"$f\" docProps/core.xml 2>/dev/null | head -c 600; echo; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Meta External", "Meta External", "{artifacts}/meta/external.txt", [
        ("crtsh", "curl -s --max-time 20 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.-]+\\.[a-z]{2,}\"' | head -40 || true"),
        ("wayback", "curl -s --max-time 20 'https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&limit=60' 2>/dev/null | grep -Ei '\\.(pdf|doc|docx|xls|xlsx|ppt|pptx)' | head -40 || true"),
        ("docs", "curl -s --max-time 20 'https://duckduckgo.com/html/?q=site%3A{domain}+filetype%3Apdf' 2>/dev/null | grep -Eo 'https?://[^\"&<> ]+\\.pdf' | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="passive"),
]

CAP_RECON_SCREENSHOT = {"id": "recon.screenshot", "phase": "recon", "label": "SCREENSHOT CAPTURE", "summary": "Capture visual evidence of live hosts and dedupe by hash", "risk": "R1", "noise": "low", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1800, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:live.txt"], "provides": ["artifact:shots.txt"], "inputs": IN_URL}

ACTIONS_SCREENSHOT = [
    A("Screenshot All", "Screenshot All", "{artifacts}/shots/all.txt", discover=("urls", "cat {artifacts}/live.txt 2>/dev/null | head -50"), cmds=[
        ("gowitness", "mkdir -p {artifacts}/shots/img && gowitness scan file -f {targets} -P {artifacts}/shots/img 2>/dev/null | tail -20 || true"),
        ("list", "find {artifacts}/shots/img -type f 2>/dev/null | head -100"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=1800, depth="active", provides=["artifact:shots.txt"]),
    A("Headless Capture", "Headless Capture", "{artifacts}/shots/headless.txt", discover=("urls", "cat {artifacts}/live.txt 2>/dev/null | head -20"), cmds=[
        ("capture", "cat {targets} 2>/dev/null | head -10 | while read u; do n=$(echo \"$u\" | md5sum | cut -c1-8); timeout 25 chromium --headless --no-sandbox --disable-gpu --screenshot={artifacts}/shots/img/$n.png --window-size=1280,800 \"$u\" 2>/dev/null; done"),
        ("files", "find {artifacts}/shots/img -name '*.png' 2>/dev/null | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=1200, depth="active"),
    A("Title Capture", "Title Capture", "{artifacts}/shots/titles.txt", discover=("urls", "cat {artifacts}/live.txt 2>/dev/null | head -40"), cmds=[
        ("titles", "cat {targets} 2>/dev/null | head -30 | while read u; do t=$(curl -sk -m 8 \"$u\" 2>/dev/null | grep -Eio '<title>[^<]*' | head -1); [ -n \"$t\" ] && echo \"$u $t\"; done"),
        ("codes", "cat {targets} 2>/dev/null | head -20 | while read u; do curl -sk -o /dev/null -w \"%{http_code} $u\\n\" -m 6 \"$u\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Visual Diff", "Visual Diff", "{artifacts}/shots/diff.txt", discover=("hashes", "find {artifacts}/shots/img -type f 2>/dev/null | head -50"), cmds=[
        ("hashes", "cat {targets} 2>/dev/null | head -50 | while read f; do md5sum \"$f\" 2>/dev/null; done"),
        ("dupes", "cat {targets} 2>/dev/null | head -50 | while read f; do md5sum \"$f\" 2>/dev/null; done | awk '{print $1}' | sort | uniq -d | head -20"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Screenshot Index", "Screenshot Index", "{artifacts}/shots/index.txt", [
        ("files", "find {artifacts}/shots/img -type f 2>/dev/null | head -200"),
        ("sizes", "find {artifacts}/shots/img -type f -exec ls -la {} + 2>/dev/null | awk '{print $5, $9}' | head -100"),
        ("count", "find {artifacts}/shots/img -type f 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Error Pages", "Error Pages", "{artifacts}/shots/errors.txt", discover=("urls", "cat {artifacts}/live.txt 2>/dev/null | head -30"), cmds=[
        ("codes", "cat {targets} 2>/dev/null | head -20 | while read u; do c=$(curl -sk -o /dev/null -w '%{http_code}' -m 6 \"$u\"); [ \"$c\" -ge 500 ] 2>/dev/null && echo \"$c $u\"; done"),
        ("stack", "cat {targets} 2>/dev/null | head -10 | while read u; do curl -sk -m 8 \"$u\" 2>/dev/null | grep -Eio '(stack trace|exception|fatal error)' | head -1; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Login Panels", "Login Panels", "{artifacts}/shots/logins.txt", discover=("urls", "cat {artifacts}/live.txt 2>/dev/null | head -40"), cmds=[
        ("forms", "cat {targets} 2>/dev/null | head -25 | while read u; do curl -sk -m 8 \"$u\" 2>/dev/null | grep -Eio '<input[^>]+type=\"password\"' | head -1 | sed \"s|^|$u |\"; done"),
        ("titles", "cat {targets} 2>/dev/null | head -25 | while read u; do curl -sk -m 8 \"$u\" 2>/dev/null | grep -Eio '<title>[^<]*(login|sign in|admin)[^<]*' | head -1 | sed \"s|^|$u |\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Shot Summary", "Shot Summary", "{artifacts}/shots/summary.txt", [
        ("count", "find {artifacts}/shots/img -type f 2>/dev/null | wc -l"),
        ("titles", "cat {artifacts}/shots/titles.txt 2>/dev/null | head -20 || true"),
        ("logins", "cat {artifacts}/shots/logins.txt 2>/dev/null | head -10 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Shot Consolidate", "Shot Consolidate", "{artifacts}/shots/consolidated.txt", [
        ("merge", "find {artifacts}/shots -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -900 || true"),
        ("urls", "find {artifacts}/shots -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -300 || true"),
        ("files", "find {artifacts}/shots/img -type f 2>/dev/null | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Shot External", "Shot External", "{artifacts}/shots/external.txt", [
        ("urlscan", "curl -s --max-time 20 'https://urlscan.io/api/v1/search/?q=domain:{domain}' 2>/dev/null | grep -Eo '\"screenshot\": \"[^\"]+' | head -20 || true"),
        ("crtsh", "curl -s --max-time 20 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.-]+\\.[a-z]{2,}\"' | head -40 || true"),
        ("hosts", "cat {artifacts}/live.txt 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
]

CAP_RECON_TAKEOVER = {"id": "recon.takeover", "phase": "recon", "label": "TAKEOVER", "summary": "Detect and verify dangling CNAME takeover candidates", "risk": "R2", "noise": "medium", "mitre": ["T1584"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:scope.txt", "artifact:subs.txt"], "provides": ["artifact:takeover.txt"], "inputs": IN_DOMAIN}

ACTIONS_TAKEOVER = [
    A("Takeover Check", "Takeover Check", "{artifacts}/takeover/check.txt", discover=("subs", "cat {artifacts}/subs.txt {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -200"), cmds=[
        ("nuclei", "nuclei -l {targets} -t http/takeovers/ -silent -nc 2>/dev/null | head -80 || true"),
        ("subjack", "subjack -w {targets} -t 30 -timeout 20 -ssl -v 2>/dev/null | head -60 || true"),
        ("dangling", "cat {targets} 2>/dev/null | head -100 | while read h; do c=$(dig +short CNAME \"$h\" 2>/dev/null | head -1); [ -n \"$c\" ] && ! host \"$c\" >/dev/null 2>&1 && echo \"DANGLING $h $c\"; done"),
    ], post=["dedupe"], timeout=1200, depth="active", provides=["artifact:takeover.txt"]),
    A("CNAME Verify", "CNAME Verify", "{artifacts}/takeover/cname.txt", discover=("subs", "cat {artifacts}/subs.txt {artifacts}/subdomains/*.txt 2>/dev/null | sort -u | head -150"), cmds=[
        ("cname", "cat {targets} 2>/dev/null | head -100 | while read h; do c=$(dig +short CNAME \"$h\" 2>/dev/null | head -1); [ -n \"$c\" ] && echo \"$h $c\"; done"),
        ("resolve", "cat {targets} 2>/dev/null | head -60 | while read h; do dig +short A \"$h\" 2>/dev/null | head -1 | sed \"s|^|$h |\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:cname.txt"]),
    A("Provider Match", "Provider Match", "{artifacts}/takeover/provider.txt", discover=("cnames", "cat {artifacts}/takeover/cname.txt 2>/dev/null | awk '{print $2}' | head -40"), cmds=[
        ("match", "cat {targets} 2>/dev/null | head -40 | grep -Ei 'github|heroku|s3|cloudfront|azure|fastly|netlify|surge|bitbucket|trafficmanager|wordpress|readme|statuspage|zendesk'"),
        ("nx", "cat {targets} 2>/dev/null | head -20 | while read c; do host \"$c\" >/dev/null 2>&1 || echo \"NX $c\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("Fingerprint Check", "Fingerprint Check", "{artifacts}/takeover/fingerprint.txt", discover=("subs", "cat {artifacts}/takeover/check.txt 2>/dev/null | grep -Eo '^[a-z0-9.-]+' | head -20"), cmds=[
        ("body", "cat {targets} 2>/dev/null | head -15 | while read h; do echo \"== $h\"; curl -sk -m 8 \"http://$h\" 2>/dev/null | grep -Eio '(no such app|not found|there isn.t a github pages site|heroku|repository not found)' | head -2; done"),
        ("code", "cat {targets} 2>/dev/null | head -15 | while read h; do curl -sk -o /dev/null -w \"%{http_code} $h\\n\" -m 6 \"http://$h\"; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Takeover Pivot", "Takeover Pivot", "{artifacts}/takeover/pivot.txt", discover=("candidates", "cat {artifacts}/takeover/*.txt 2>/dev/null | grep -Eio '^[a-z0-9.-]+\\.[a-z]{2,}' | sort -u | head -20"), cmds=[
        ("candidates", "cat {targets} 2>/dev/null | head -20"),
        ("cname", "cat {targets} 2>/dev/null | head -10 | while read h; do dig +short CNAME \"$h\" 2>/dev/null; done"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Takeover Diff", "Takeover Diff", "{artifacts}/takeover/diff.txt", discover=("known", "cat {artifacts}/takeover/*.txt 2>/dev/null | head -40"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -40"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Takeover Summary", "Takeover Summary", "{artifacts}/takeover/summary.txt", [
        ("dangling", "cat {artifacts}/takeover/*.txt 2>/dev/null | grep -Ei 'dangling|nx' | head -30 || true"),
        ("providers", "cat {artifacts}/takeover/provider.txt 2>/dev/null | head -20 || true"),
        ("count", "cat {artifacts}/takeover/*.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Takeover Consolidate", "Takeover Consolidate", "{artifacts}/takeover/consolidated.txt", [
        ("merge", "find {artifacts}/takeover -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -900 || true"),
        ("hosts", "find {artifacts}/takeover -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -200 || true"),
        ("cnames", "find {artifacts}/takeover -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '[a-z0-9._-]+\\.(github|herokuapp|s3|cloudfront|azurewebsites|netlify)\\.(com|net|io)' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("NS Check", "NS Check", "{artifacts}/takeover/ns.txt", [
        ("ns", "dig +short NS '{domain}' 2>/dev/null | head -10"),
        ("soa", "dig +short SOA '{domain}' 2>/dev/null | head -3"),
        ("wildcard", "dig +short A random$(date +%s).{domain} 2>/dev/null | head -3"),
    ], post=["dedupe"], timeout=180, tc="short", depth="passive"),
    A("Takeover External", "Takeover External", "{artifacts}/takeover/external.txt", [
        ("crtsh", "curl -s --max-time 25 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | grep -Eo '\"[a-z0-9.*_-]+\\.[a-z]{2,}\"' | tr -d '\"' | head -150 || true"),
        ("dns", "cat {artifacts}/takeover/cname.txt 2>/dev/null | awk '{print $2}' | head -40 || true"),
        ("nx", "cat {artifacts}/takeover/cname.txt 2>/dev/null | awk '{print $2}' | head -20 | while read c; do host \"$c\" >/dev/null 2>&1 || echo \"NX $c\"; done"),
    ], post=["dedupe"], timeout=300, depth="passive"),
]

CAP_RECON_SNMP_SMB_LDAP = {"id": "recon.snmp-smb-ldap", "phase": "recon", "label": "SNMP SMB LDAP", "summary": "Enumerate SNMP, SMB, LDAP and null sessions", "risk": "R2", "noise": "medium", "mitre": ["T1046"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:netenum.txt"], "inputs": IN_TARGET}

ACTIONS_SNMP_SMB_LDAP = [
    A("SNMP Enum", "SNMP Enum", "{artifacts}/netenum/snmp.txt", [
        ("walk", "snmpwalk -v2c -c public -On '{target}' 2>/dev/null | head -150 || true"),
        ("sysdescr", "snmpwalk -v2c -c public '{target}' 1.3.6.1.2.1.1 2>/dev/null | head -40 || true"),
        ("nmap", "nmap -Pn -sU -p 161 --script snmp-info,snmp-sysdescr '{target}' 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:netenum.txt"]),
    A("SMB Enum", "SMB Enum", "{artifacts}/netenum/smb.txt", [
        ("enum4linux", "enum4linux-ng -A '{target}' -oJ {artifacts}/netenum/enum4.json 2>/dev/null | head -100 || true"),
        ("smbclient", "smbclient -L '//{target}' -N 2>/dev/null | head -40 || true"),
        ("nmap", "nmap -Pn -p 139,445 --script smb-os-discovery,smb-security-mode '{target}' 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:smb.txt"]),
    A("LDAP Enum", "LDAP Enum", "{artifacts}/netenum/ldap.txt", [
        ("rootdse", "ldapsearch -x -H 'ldap://{target}' -s base -b '' 2>/dev/null | head -60 || true"),
        ("naming", "ldapsearch -x -H 'ldap://{target}' -s base -b '' namingContexts 2>/dev/null | head -20 || true"),
        ("nmap", "nmap -Pn -p 389,636 --script ldap-rootdse '{target}' 2>/dev/null | head -60 || true"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:ldap.txt"]),
    A("Share List", "Share List", "{artifacts}/netenum/shares.txt", [
        ("smbclient", "smbclient -L '//{target}' -N 2>/dev/null | grep -Ei 'disk|share' | head -30 || true"),
        ("smbmap", "smbmap -H '{target}' 2>/dev/null | head -40 || true"),
        ("nxc", "nxc smb '{target}' -u '' -p '' --shares 2>/dev/null | head -40 || true"),
    ], post=["dedupe"], timeout=600, depth="active"),
    A("Null Session", "Null Session", "{artifacts}/netenum/null.txt", [
        ("smb", "smbclient -L '//{target}' -N 2>&1 | head -20"),
        ("rpc", "rpcclient -U '' -N '{target}' -c 'srvinfo' 2>/dev/null | head -20 || true"),
        ("nxc", "nxc smb '{target}' -u '' -p '' 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Net Enum Diff", "Net Enum Diff", "{artifacts}/netenum/diff.txt", discover=("known", "cat {artifacts}/netenum/*.txt 2>/dev/null | head -60"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -60"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Net Enum Summary", "Net Enum Summary", "{artifacts}/netenum/summary.txt", [
        ("users", "cat {artifacts}/netenum/*.txt 2>/dev/null | grep -Ei 'user:|username' | head -30 || true"),
        ("shares", "cat {artifacts}/netenum/shares.txt 2>/dev/null | head -20 || true"),
        ("os", "cat {artifacts}/netenum/*.txt 2>/dev/null | grep -Ei 'os|domain' | head -20 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Net Enum Consolidate", "Net Enum Consolidate", "{artifacts}/netenum/consolidated.txt", [
        ("merge", "find {artifacts}/netenum -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1200 || true"),
        ("users", "find {artifacts}/netenum -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eio '[a-z0-9._-]+:[0-9]{3,}' | head -100 || true"),
        ("shares", "find {artifacts}/netenum -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Ei '^\\s*[a-z0-9_$]+ ' | head -60 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("NFS Check", "NFS Check", "{artifacts}/netenum/nfs.txt", [
        ("showmount", "showmount -e '{target}' 2>/dev/null | head -30 || true"),
        ("nmap", "nmap -Pn -p 111,2049 --script nfs-ls,nfs-showmount '{target}' 2>/dev/null | head -50 || true"),
        ("rpcinfo", "rpcinfo -p '{target}' 2>/dev/null | head -30 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("WinRM Check", "WinRM Check", "{artifacts}/netenum/winrm.txt", [
        ("ports", "for p in 5985 5986; do timeout 3 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo \"open $p\"; done"),
        ("http", "curl -s -o /dev/null -w '%{http_code}\\n' -m 8 'http://{target}:5985/wsman' 2>/dev/null || true"),
        ("nmap", "nmap -Pn -p 5985,5986 --script http-title '{target}' 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=180, tc="short", depth="active"),
]

CAP_RECON_IOT_EXPOSURE = {"id": "recon.iot-exposure", "phase": "recon", "label": "IOT EXPOSURE", "summary": "Detect exposed IoT devices, panels and camera services", "risk": "R2", "noise": "medium", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": True, "parser": "lines", "timeout": 1200, "opsec_safe": False, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:iot.txt"], "inputs": IN_TARGET}

ACTIONS_IOT_EXPOSURE = [
    A("IOT Scan", "IOT Scan", "{artifacts}/iot/scan.txt", [
        ("ports", "nmap -Pn -n -p 23,80,443,554,1883,8080,8443,8883,9000,37777 --open '{target}' 2>/dev/null | grep -E '^[0-9]+/' | head -40 || true"),
        ("nc", "for p in 23 80 443 554 1883 8080 37777; do timeout 2 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo \"open $p\"; done"),
        ("http", "for p in 80 8080 443; do curl -sk -o /dev/null -w \"%{http_code} $p\\n\" -m 6 \"http://{target}:$p\" 2>/dev/null; done"),
    ], post=["dedupe"], timeout=600, depth="active", provides=["artifact:iot.txt"]),
    A("Banner Enum", "Banner Enum", "{artifacts}/iot/banners.txt", discover=("ports", "for p in 23 80 8080 554 1883; do timeout 2 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null && echo $p; done"), cmds=[
        ("banners", "cat {targets} 2>/dev/null | head -10 | while read p; do echo \"== $p\"; timeout 5 bash -c \"</dev/tcp/{target}/$p\" 2>/dev/null | head -3; done"),
        ("telnet", "timeout 6 bash -c \"</dev/tcp/{target}/23\" 2>/dev/null | head -5"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Panel Hunt", "Panel Hunt", "{artifacts}/iot/panels.txt", [
        ("paths", "for p in index.html login.html admin.html cgi-bin/luci setup status; do c=$(curl -sk -o /dev/null -w '%{http_code}' -m 6 'http://{target}/$p'); [ \"$c\" != \"404\" ] && echo \"$c $p\"; done"),
        ("title", "curl -sk -m 8 'http://{target}' 2>/dev/null | grep -Eio '<title>[^<]*' | head -2"),
        ("server", "curl -skI -m 8 'http://{target}' 2>/dev/null | grep -Ei 'server|realm' | head -5"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("Camera Probe", "Camera Probe", "{artifacts}/iot/cameras.txt", [
        ("rtsp", "timeout 4 bash -c \"</dev/tcp/{target}/554\" 2>/dev/null && echo 'rtsp open'"),
        ("paths", "for p in onvif/device_service axis-cgi/mjpg/video.cgi cgi-bin/mjpg/video.cgi ISAPI/System/deviceInfo; do c=$(curl -sk -o /dev/null -w '%{http_code}' -m 6 'http://{target}/$p'); [ \"$c\" != \"404\" ] && echo \"$c $p\"; done"),
        ("nmap", "nmap -Pn -p 554 --script rtsp-url-brute '{target}' 2>/dev/null | head -20 || true"),
    ], post=["dedupe"], timeout=300, depth="active"),
    A("IOT Pivot", "IOT Pivot", "{artifacts}/iot/pivot.txt", discover=("hosts", "cat {artifacts}/iot/*.txt 2>/dev/null | grep -Eio '^[a-z0-9.-]+\\.[a-z]{2,}' | head -20"), cmds=[
        ("hosts", "cat {targets} 2>/dev/null | head -20"),
        ("cve", "cat {artifacts}/iot/banners.txt 2>/dev/null | grep -Eio '(hikvision|dahua|axis|tplink|netgear|mikrotik|ubiquiti|cisco)' | sort -u | head -10"),
        ("searchsploit", "cat {artifacts}/iot/banners.txt 2>/dev/null | grep -Eio '(hikvision|dahua|mikrotik)' | head -2 | while read t; do searchsploit --json \"$t\" 2>/dev/null | head -c 1000; done"),
    ], post=["dedupe"], timeout=300, depth="confirm"),
    A("IOT Diff", "IOT Diff", "{artifacts}/iot/diff.txt", discover=("known", "cat {artifacts}/iot/*.txt 2>/dev/null | head -40"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -40"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -40"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("IOT Summary", "IOT Summary", "{artifacts}/iot/summary.txt", [
        ("ports", "cat {artifacts}/iot/scan.txt 2>/dev/null | head -30 || true"),
        ("vendors", "cat {artifacts}/iot/*.txt 2>/dev/null | grep -Eio '(hikvision|dahua|axis|tplink|netgear|mikrotik|ubiquiti)' | sort | uniq -c"),
        ("count", "cat {artifacts}/iot/*.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("IOT Consolidate", "IOT Consolidate", "{artifacts}/iot/consolidated.txt", [
        ("merge", "find {artifacts}/iot -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("ports", "find {artifacts}/iot -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '^[0-9]+/(tcp|udp)' | head -100 || true"),
        ("paths", "find {artifacts}/iot -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '^[0-9]{3} [^ ]+' | head -100 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("MQTT Probe", "MQTT Probe", "{artifacts}/iot/mqtt.txt", [
        ("port", "timeout 3 bash -c \"</dev/tcp/{target}/1883\" 2>/dev/null && echo 'mqtt open'"),
        ("subscribe", "timeout 8 bash -c \"printf '\\x10\\x0c\\x00\\x04MQTT\\x04\\x02\\x00\\x3c\\x00\\x00' | nc -w 5 {target} 1883\" 2>/dev/null | head -c 60 | xxd | head -4"),
        ("tls", "timeout 3 bash -c \"</dev/tcp/{target}/8883\" 2>/dev/null && echo 'mqtts open'"),
    ], post=["dedupe"], timeout=180, tc="short", depth="active"),
    A("IOT External", "IOT External", "{artifacts}/iot/external.txt", [
        ("shodan", "curl -s --max-time 20 'https://internetdb.shodan.io/{target}' 2>/dev/null | head -c 2000 || true"),
        ("ports", "dig +short A '{target}' 2>/dev/null | head -5"),
        ("census", "curl -s --max-time 20 'https://search.censys.io/api/v2/hosts/{target}' 2>/dev/null | head -c 2000 || true"),
    ], post=["dedupe"], timeout=240, depth="passive"),
]

CAP_RECON_ATTACK_SURFACE_GRAPH = {"id": "recon.attack-surface-graph", "phase": "recon", "label": "ATTACK SURFACE GRAPH", "summary": "Build a graph from all recon artifacts with nodes and edges", "risk": "R0", "noise": "silent", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": False, "parser": "json", "timeout": 300, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:attack_surface_graph.json"], "inputs": IN_DOMAIN}

ACTIONS_ATTACK_SURFACE_GRAPH = [
    A("Build Graph", "Build Graph", "{artifacts}/graph/graph.json", [
        ("nodes", "cat {artifacts}/scope.txt {artifacts}/subs.txt {artifacts}/subdomains/*.txt {artifacts}/live.txt {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,}|([0-9]{1,3}\\.){3}[0-9]{1,3})' | sort -u | head -2000"),
        ("edges", "cat {artifacts}/subdomains/*.txt {artifacts}/live.txt 2>/dev/null | head -1000"),
        ("json", "python3 -c \"import json,os,re,sys\nroot=os.environ.get('E84N_RUN_DIR','.')\nprint(json.dumps({'nodes':[],'edges':[]}))\" 2>/dev/null || true"),
    ], post=["dedupe"], timeout=300, tc="short", depth="passive", provides=["artifact:attack_surface_graph.json"]),
    A("Node Extract", "Node Extract", "{artifacts}/graph/nodes.txt", [
        ("hosts", "cat {artifacts}/scope.txt {artifacts}/subs.txt {artifacts}/subdomains/*.txt {artifacts}/live.txt 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | sort -u | head -1000"),
        ("ips", "cat {artifacts}/dns/*.txt {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort -u | head -500"),
        ("urls", "cat {artifacts}/urls/*.txt {artifacts}/live.txt 2>/dev/null | grep -Eo 'https?://[^ ]+' | sort -u | head -500"),
    ], post=["dedupe"], timeout=300, tc="short", depth="confirm"),
    A("Edge Extract", "Edge Extract", "{artifacts}/graph/edges.txt", [
        ("host_ip", "cat {artifacts}/dns/*.txt 2>/dev/null | grep -E '([a-z0-9._-]+\\.[a-z]{2,}).*([0-9]{1,3}\\.){3}[0-9]{1,3}' | head -300"),
        ("host_port", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -E '^[0-9]+/(tcp|udp)' | head -300"),
        ("host_url", "cat {artifacts}/live.txt 2>/dev/null | head -300"),
    ], post=["dedupe"], timeout=300, tc="short", depth="confirm"),
    A("Graph Stats", "Graph Stats", "{artifacts}/graph/stats.txt", [
        ("hosts", "cat {artifacts}/graph/nodes.txt 2>/dev/null | wc -l"),
        ("ips", "cat {artifacts}/graph/nodes.txt 2>/dev/null | grep -cE '^[0-9]'"),
        ("edges", "cat {artifacts}/graph/edges.txt 2>/dev/null | wc -l"),
        ("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -cE '^[0-9]+/'"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Graph Export", "Graph Export", "{artifacts}/graph/export.json", [
        ("nodes", "cat {artifacts}/graph/nodes.txt 2>/dev/null | head -500"),
        ("edges", "cat {artifacts}/graph/edges.txt 2>/dev/null | head -500"),
        ("meta", "date -u +%Y-%m-%dT%H:%M:%SZ"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("High Value", "High Value", "{artifacts}/graph/high_value.txt", [
        ("admin", "cat {artifacts}/content/*.txt {artifacts}/vhost/*.txt 2>/dev/null | grep -Ei 'admin|login|console|manager' | head -60"),
        ("exposed", "cat {artifacts}/git/*.txt {artifacts}/cloud/*.txt 2>/dev/null | grep -Ei '200|open' | head -60"),
        ("takeover", "cat {artifacts}/takeover/*.txt 2>/dev/null | head -40"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Graph Summary", "Graph Summary", "{artifacts}/graph/summary.txt", [
        ("stats", "cat {artifacts}/graph/stats.txt 2>/dev/null | head -10 || true"),
        ("high", "cat {artifacts}/graph/high_value.txt 2>/dev/null | head -30 || true"),
        ("count", "cat {artifacts}/graph/nodes.txt 2>/dev/null | wc -l"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Graph Consolidate", "Graph Consolidate", "{artifacts}/graph/consolidated.txt", [
        ("merge", "find {artifacts}/graph -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1500 || true"),
        ("nodes", "find {artifacts}/graph -type f -name 'nodes.txt' -exec cat {} + 2>/dev/null | head -800 || true"),
        ("edges", "find {artifacts}/graph -type f -name 'edges.txt' -exec cat {} + 2>/dev/null | head -800 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Service Map", "Service Map", "{artifacts}/graph/service_map.txt", [
        ("services", "cat {artifacts}/svc/*.txt 2>/dev/null | grep -E '^[0-9]+/' | head -200"),
        ("tech", "cat {artifacts}/tech/*.txt 2>/dev/null | head -100"),
        ("ports", "cat {artifacts}/ports/*.txt 2>/dev/null | grep -Eo '^[0-9]+' | sort -un | head -100"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Risk Ranking", "Risk Ranking", "{artifacts}/graph/risk.txt", [
        ("takeover", "cat {artifacts}/takeover/check.txt 2>/dev/null | head -30"),
        ("secrets", "cat {artifacts}/leak/secrets.txt 2>/dev/null | head -30"),
        ("exposed", "cat {artifacts}/cloud/permissions.txt 2>/dev/null | head -30"),
        ("admin", "cat {artifacts}/content/admin.txt 2>/dev/null | head -30"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
]

CAP_RECON_REPORT = {"id": "recon.report", "phase": "recon", "label": "RECON REPORT", "summary": "Render a markdown recon report with coverage and top findings", "risk": "R0", "noise": "silent", "mitre": ["T1595"], "platforms": ["linux"], "privileges": ["none"], "network": False, "parser": "lines", "timeout": 300, "opsec_safe": True, "schema": 3, "requires_artifacts": ["artifact:scope.txt"], "provides": ["artifact:report.md"], "inputs": IN_DOMAIN}

ACTIONS_REPORT = [
    A("Render Report", "Render Report", "{artifacts}/report/report.md", [
        ("header", "printf '# Recon Report\\n\\nTarget: %s\\nGenerated: %s\\n\\n' '{domain}' \"$(date -u)\""),
        ("scope", "printf '## Scope\\n\\n'; cat {artifacts}/scope.txt 2>/dev/null | head -40"),
        ("subs", "printf '\\n## Subdomains\\n\\n'; cat {artifacts}/subs.txt 2>/dev/null | head -100"),
        ("live", "printf '\\n## Live Hosts\\n\\n'; cat {artifacts}/live.txt 2>/dev/null | head -80"),
        ("findings", "printf '\\n## Findings\\n\\n'; cat {artifacts}/takeover/check.txt {artifacts}/cloud/permissions.txt 2>/dev/null | head -80"),
    ], post=["dedupe"], timeout=300, tc="short", depth="confirm", provides=["artifact:report.md"]),
    A("Summary Build", "Summary Build", "{artifacts}/report/summary.txt", [
        ("counts", "printf 'subdomains=%s live=%s ports=%s urls=%s\\n' \"$(wc -l < {artifacts}/subs.txt 2>/dev/null)\" \"$(wc -l < {artifacts}/live.txt 2>/dev/null)\" \"$(cat {artifacts}/ports/*.txt 2>/dev/null | grep -cE '^[0-9]+/')\" \"$(cat {artifacts}/urls/*.txt 2>/dev/null | wc -l)\""),
        ("top", "cat {artifacts}/graph/high_value.txt 2>/dev/null | head -30"),
        ("tech", "cat {artifacts}/tech/*.txt 2>/dev/null | grep -Eio '(nginx|apache|wordpress|jenkins|tomcat|cloudflare)' | sort | uniq -c | head -20"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Top Findings", "Top Findings", "{artifacts}/report/top_findings.txt", [
        ("takeover", "cat {artifacts}/takeover/summary.txt 2>/dev/null | head -30"),
        ("secrets", "cat {artifacts}/leak/secrets.txt 2>/dev/null | head -20"),
        ("exposed", "cat {artifacts}/cloud/summary.txt 2>/dev/null | head -20"),
        ("admin", "cat {artifacts}/content/admin.txt 2>/dev/null | head -20"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Coverage Map", "Coverage Map", "{artifacts}/report/coverage.txt", [
        ("dirs", "find {artifacts} -maxdepth 1 -type d 2>/dev/null | head -60"),
        ("files", "find {artifacts} -type f -name '*.txt' 2>/dev/null | wc -l"),
        ("empty", "find {artifacts} -type f -name '*.txt' -empty 2>/dev/null | head -40"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Report Export", "Report Export", "{artifacts}/report/report.json", [
        ("meta", "printf '{\"target\":\"%s\",\"generated\":\"%s\"}\\n' '{domain}' \"$(date -u)\""),
        ("subs", "cat {artifacts}/subs.txt 2>/dev/null | head -100"),
        ("live", "cat {artifacts}/live.txt 2>/dev/null | head -100"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Report Diff", "Report Diff", "{artifacts}/report/diff.txt", discover=("known", "cat {artifacts}/report/*.txt 2>/dev/null | head -60"), cmds=[
        ("known", "cat {targets} 2>/dev/null | head -60"),
        ("count", "wc -l {targets} 2>/dev/null || true"),
        ("unique", "sort -u {targets} 2>/dev/null | head -60"),
    ], post=["sort_unique"], timeout=240, depth="confirm"),
    A("Report Stats", "Report Stats", "{artifacts}/report/stats.txt", [
        ("caps", "find {artifacts} -maxdepth 1 -type d 2>/dev/null | wc -l"),
        ("outputs", "find {artifacts} -type f -name '*.txt' 2>/dev/null | wc -l"),
        ("bytes", "du -sh {artifacts} 2>/dev/null | awk '{print $1}'"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Report Consolidate", "Report Consolidate", "{artifacts}/report/consolidated.txt", [
        ("merge", "find {artifacts}/report -type f -name '*.txt' ! -name 'consolidated*' -exec cat {} + 2>/dev/null | head -1500 || true"),
        ("hosts", "find {artifacts}/report -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo '([a-z0-9._-]+\\.[a-z]{2,})' | head -300 || true"),
        ("urls", "find {artifacts}/report -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eo 'https?://[^ ]+' | head -200 || true"),
    ], post=["dedupe"], timeout=240, depth="confirm"),
    A("Next Steps", "Next Steps", "{artifacts}/report/next_steps.txt", [
        ("takeover", "cat {artifacts}/takeover/check.txt 2>/dev/null | grep -Ei 'dangling|vulnerable' | head -10"),
        ("admin", "cat {artifacts}/content/admin.txt 2>/dev/null | head -10"),
        ("api", "cat {artifacts}/api/summary.txt 2>/dev/null | head -10"),
        ("params", "cat {artifacts}/params/summary.txt 2>/dev/null | head -10"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
    A("Report Markdown", "Report Markdown", "{artifacts}/report/report_full.md", [
        ("head", "printf '# Recon Report: %s\\n\\n' '{domain}'"),
        ("body", "cat {artifacts}/report/summary.txt {artifacts}/report/top_findings.txt 2>/dev/null | head -200"),
        ("tail", "printf '\\n## Coverage\\n\\n'; cat {artifacts}/report/coverage.txt 2>/dev/null | head -60"),
    ], post=["dedupe"], timeout=180, tc="short", depth="confirm"),
]

CAPABILITIES = [
    (CAP_RECON_SCOPE_INTAKE, ACTIONS_SCOPE_INTAKE),
    (CAP_RECON_SUBDOMAIN_DISCOVERY, ACTIONS_SUBDOMAIN_DISCOVERY),
    (CAP_RECON_DNS_MAPPING, ACTIONS_DNS_MAPPING),
    (CAP_RECON_EMAIL_HARVESTING, ACTIONS_EMAIL_HARVESTING),
    (CAP_RECON_WHOIS_INTELLIGENCE, ACTIONS_WHOIS_INTELLIGENCE),
    (CAP_RECON_CERTIFICATE_INTEL, ACTIONS_CERTIFICATE_INTEL),
    (CAP_RECON_ASN_MAPPING, ACTIONS_ASN_MAPPING),
    (CAP_RECON_IP_INTELLIGENCE, ACTIONS_IP_INTELLIGENCE),
    (CAP_RECON_CLOUD_STORAGE, ACTIONS_CLOUD_STORAGE),
    (CAP_RECON_USERNAME_DISCOVERY, ACTIONS_USERNAME_DISCOVERY),
    (CAP_RECON_OSINT_PEOPLE, ACTIONS_OSINT_PEOPLE),
    (CAP_RECON_TECH_FINGERPRINT, ACTIONS_TECH_FINGERPRINT),
    (CAP_RECON_WAF_CDN_DETECT, ACTIONS_WAF_CDN_DETECT),
    (CAP_RECON_ORIGIN_DISCOVERY, ACTIONS_ORIGIN_DISCOVERY),
    (CAP_RECON_LIVE_HOST_PROBE, ACTIONS_LIVE_HOST_PROBE),
    (CAP_RECON_PORT_DISCOVERY, ACTIONS_PORT_DISCOVERY),
    (CAP_RECON_SERVICE_FINGERPRINT, ACTIONS_SERVICE_FINGERPRINT),
    (CAP_RECON_BANNER_GRABBING, ACTIONS_BANNER_GRABBING),
    (CAP_RECON_NETWORK_MAPPING, ACTIONS_NETWORK_MAPPING),
    (CAP_RECON_URL_HARVESTING, ACTIONS_URL_HARVESTING),
    (CAP_RECON_ARCHIVE_MINING, ACTIONS_ARCHIVE_MINING),
    (CAP_RECON_JS_ANALYSIS, ACTIONS_JS_ANALYSIS),
    (CAP_RECON_PARAMETER_DISCOVERY, ACTIONS_PARAMETER_DISCOVERY),
    (CAP_RECON_API_DISCOVERY, ACTIONS_API_DISCOVERY),
    (CAP_RECON_CONTENT_DISCOVERY, ACTIONS_CONTENT_DISCOVERY),
    (CAP_RECON_VHOST, ACTIONS_VHOST),
    (CAP_RECON_GIT_EXPOSURE, ACTIONS_GIT_EXPOSURE),
    (CAP_RECON_CODE_LEAKAGE, ACTIONS_CODE_LEAKAGE),
    (CAP_RECON_METADATA_EXTRACTION, ACTIONS_METADATA_EXTRACTION),
    (CAP_RECON_SCREENSHOT, ACTIONS_SCREENSHOT),
    (CAP_RECON_TAKEOVER, ACTIONS_TAKEOVER),
    (CAP_RECON_SNMP_SMB_LDAP, ACTIONS_SNMP_SMB_LDAP),
    (CAP_RECON_IOT_EXPOSURE, ACTIONS_IOT_EXPOSURE),
    (CAP_RECON_ATTACK_SURFACE_GRAPH, ACTIONS_ATTACK_SURFACE_GRAPH),
    (CAP_RECON_REPORT, ACTIONS_REPORT),
]


def find_capability(cid):
    for cap, acts in CAPABILITIES:
        if cap["id"] == cid:
            return cap, acts
    return None, None


def find_action(acts, name):
    want = norm(name)
    for a in acts:
        if a["name"] == name:
            return a
    for a in acts:
        if norm(a["name"]) == want:
            return a
    for a in acts:
        if slug(a["name"]) == slug(name):
            return a
    for a in acts:
        if want in norm(a["name"]) or norm(a["name"]) in want:
            return a
    return None


def _provider_bins():
    bins = set()
    junk = {"", "a", "for", "do", "done", "if", "then", "fi", "echo", "cat", "printf", "test", "true", "false", "read", "while"}
    for _, acts in CAPABILITIES:
        for a in acts:
            items = list(a.get("cmds") or [])
            d = a.get("discover")
            if d:
                items = [d] + items
            for _, cmd in items:
                cmd = str(cmd).strip()
                if not cmd:
                    continue
                token = cmd.split()[0]
                token = token.split("=", 0)[0]
                if token.startswith("$(") or token.startswith("`") or token in junk:
                    continue
                if token in {"env", "timeout", "sudo"}:
                    parts = cmd.split()
                    token = parts[1] if len(parts) > 1 else token
                token = token.strip()
                if not token or any(ch in token for ch in "=$(){}|;&`"):
                    continue
                bins.add(token)
    return sorted(bins)


def build_manifest():
    caps = []
    for cap, acts in CAPABILITIES:
        entry = dict(cap)
        entry["operations"] = []
        for a in acts:
            op = dict(a)
            op.pop("cmds", None)
            op.pop("discover", None)
            args = ["--run", "--capability", cap["id"], "--action", a["name"], "--target", "{target}"]
            # include declared inputs for contract/dispatch clarity
            for inp in (op.get("inputs") or []):
                k = inp.get("key")
                if not k or k == "target":
                    continue
                args.extend([f"--{k}", "{" + k + "}"])
            op["args"] = args
            entry["operations"].append(op)
        caps.append(entry)
    return {
        "schema": 3,
        "phase": {"id": "recon", "name": "Reconnaissance", "order": 1},
        "capabilities": caps,
        "providers": [{"name": p, "binary": p} for p in _provider_bins()],
    }


def main(argv):
    args = parse_args(argv)
    if args.get("manifest") == "true":
        print(json.dumps(build_manifest(), indent=2))
        return 0
    if args.get("run") != "true":
        print("usage: recon.py --manifest | --run --capability ID --action NAME --target VALUE")
        return 2
    cid = args.get("capability", "")
    aname = args.get("action", "")
    cap, acts = find_capability(cid)
    if not cap:
        eprint(f"unknown capability: {cid}")
        return 2
    action = find_action(acts, aname)
    if not action:
        eprint(f"unknown action: {aname}")
        return 2
    target = args.get("target") or args.get("domain") or args.get("url") or args.get("ip") or args.get("username") or ""
    inputs = {k: v for k, v in args.items() if k not in ("run", "manifest", "capability", "action", "help")}
    if args.get("outdir") and not os.environ.get("E84N_RUN_DIR"):
        os.environ["E84N_RUN_DIR"] = str(args.get("outdir"))
    ctx = Ctx(cap, action, target, inputs)
    return ctx.execute()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))