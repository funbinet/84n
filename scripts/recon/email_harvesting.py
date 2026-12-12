#!/usr/bin/env python3
# Capability: recon.email-harvesting
# Actions: source_harvest, all_source, targeted
import sys, os, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

ARTIFACTS = Path(os.getenv("ARTIFACTS_DIR", "/data/artifacts"))
OUT_DIR = ARTIFACTS / "recon_email-harvesting"
OUT_DIR.mkdir(parents=True, exist_ok=True)
DOMAIN = os.getenv("TARGET", "")

def run_provider(name: str, cmd: list[str], outfile: Path, timeout: int = 300) -> tuple[str, bool]:
    print(f"[{name}] running: {' '.join(cmd)}")
    fail_file = outfile.with_suffix(outfile.suffix + ".provider_failures")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        with outfile.open("a") as f:
            if result.stdout:
                f.write(result.stdout)
                if not result.stdout.endswith("\n"):
                    f.write("\n")
        if result.returncode == 0:
            print(f"[{name}] OK")
            return (name, True)
        print(f"[{name}] FAILED (exit {result.returncode})", file=sys.stderr)
        with fail_file.open("a") as f:
            f.write(name + "\n")
        return (name, False)
    except Exception as e:
        print(f"[{name}] EXCEPTION: {e}")
        with fail_file.open("a") as f:
            f.write(name + "\n")
        return (name, False)

def dedupe_file(path: Path):
    if not path.exists():
        return
    lines = [l.strip() for l in path.read_text().splitlines() if l.strip()]
    # keep likely email/interesting lines
    path.write_text("\n".join(sorted(set(lines))) + ("\n" if lines else ""))

def source_harvest(domain: str) -> int:
    outfile = OUT_DIR / "source_harvest.txt"
    outfile.write_text("")
    (outfile.with_suffix(outfile.suffix + ".provider_failures")).write_text("")
    providers = [
        ("theharvester_duckduckgo", ["theharvester", "-d", domain, "-b", "duckduckgo", "-l", "200"]),
        ("theharvester_crtsh", ["theharvester", "-d", domain, "-b", "crtsh", "-l", "200"]),
        ("theharvester_yahoo", ["theharvester", "-d", domain, "-b", "yahoo", "-l", "200"]),
        ("theharvester_baidu", ["theharvester", "-d", domain, "-b", "baidu", "-l", "200"]),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda p: run_provider(p[0], p[1], outfile), providers))
    success = any(ok for _, ok in results)
    dedupe_file(outfile)
    (ARTIFACTS / "emails.txt").write_text(outfile.read_text() if outfile.exists() else "")
    print(outfile.read_text(), end="")
    return 0 if success else 1

def all_source(domain: str) -> int:
    outfile = OUT_DIR / "all_source.txt"
    outfile.write_text("")
    (outfile.with_suffix(outfile.suffix + ".provider_failures")).write_text("")
    name, ok = run_provider("theharvester_all", ["theharvester", "-d", domain, "-b", "all", "-l", "200"], outfile, timeout=600)
    dedupe_file(outfile)
    (ARTIFACTS / "emails.txt").write_text(outfile.read_text() if outfile.exists() else "")
    print(outfile.read_text(), end="")
    return 0 if ok else 1

def targeted(domain: str, limit: str = "500") -> int:
    outfile = OUT_DIR / "targeted.txt"
    outfile.write_text("")
    (outfile.with_suffix(outfile.suffix + ".provider_failures")).write_text("")
    providers = [
        ("theharvester_linkedin", ["theharvester", "-d", domain, "-b", "linkedin", "-l", limit]),
        ("theharvester_github", ["theharvester", "-d", domain, "-b", "github-code", "-l", limit]),
        ("theharvester_otx", ["theharvester", "-d", domain, "-b", "otx", "-l", limit]),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda p: run_provider(p[0], p[1], outfile), providers))
    success = any(ok for _, ok in results)
    dedupe_file(outfile)
    (ARTIFACTS / "emails.txt").write_text(outfile.read_text() if outfile.exists() else "")
    print(outfile.read_text(), end="")
    return 0 if success else 1

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} {{source_harvest|all_source|targeted}} [domain] [limit]", file=sys.stderr)
        sys.exit(1)
    action = sys.argv[1]
    domain = sys.argv[2] if len(sys.argv) > 2 else (ARTIFACTS.joinpath("scope.txt").read_text().splitlines()[0].strip() if (ARTIFACTS/"scope.txt").exists() else DOMAIN)
    if action == "source_harvest":
        sys.exit(source_harvest(domain))
    elif action == "all_source":
        sys.exit(all_source(domain))
    elif action == "targeted":
        limit = sys.argv[3] if len(sys.argv) > 3 else "500"
        sys.exit(targeted(domain, limit))
    else:
        print(f"Unknown action: {action}", file=sys.stderr)
        sys.exit(1)
