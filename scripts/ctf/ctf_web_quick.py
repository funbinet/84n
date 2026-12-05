#!/usr/bin/env python3
import argparse, subprocess, sys

def run(name, cmd, timeout):
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout)
        return name, ('ok' if p.returncode==0 else 'fail'), p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return name,'missing_tool',127,'',f'missing: {cmd[0]}'
    except subprocess.TimeoutExpired as e:
        return name,'timeout',124,(e.stdout or ''),(e.stderr or '')+'\nTIMEOUT'

ap=argparse.ArgumentParser()
ap.add_argument('url')
a=ap.parse_args()
u=a.url.rstrip('/')
steps=[
    ('curl-headers', ['curl','-sS','-I','-m','15', u], 20),
    ('robots', ['curl','-sS','-m','15', u+'/robots.txt'], 20),
    ('common-files', ['bash','-lc', f"for p in /.git/HEAD /.env /flag.txt /admin /login; do code=$(curl -s -o /dev/null -w '%{{http_code}}' -m 10 {u}$p); echo $code $p; done"], 60),
    ('whatweb', ['whatweb','--color=never', u], 60),
]
results=[run(n,c,t) for n,c,t in steps]
print('# CTF WEB QUICK SWEEP')
print(f'Target: {u}')
for name,status,code,out,err in results:
    print(f'\n## {name} [{status}] exit={code}')
    txt=(out or '').strip()
    if txt: print(txt[:12000])
    if err and status!='ok': print((err.strip()[:2000]))
sys.exit(0 if any(r[1]=='ok' for r in results) else 1)
