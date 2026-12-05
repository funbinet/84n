#!/usr/bin/env python3
import argparse, json, os, subprocess, sys, time
from pathlib import Path

def run(name, cmd, timeout):
    t0=time.time()
    try:
        p=subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return name, 'ok' if p.returncode==0 else 'fail', p.returncode, int((time.time()-t0)*1000), (p.stdout or ''), (p.stderr or '')
    except FileNotFoundError:
        return name, 'missing_tool', 127, int((time.time()-t0)*1000), '', f'missing: {cmd[0]}'
    except subprocess.TimeoutExpired as e:
        return name, 'timeout', 124, int((time.time()-t0)*1000), (e.stdout or ''), (e.stderr or '') + '\nTIMEOUT'

ap=argparse.ArgumentParser()
ap.add_argument('target')
ap.add_argument('--out', default='')
a=ap.parse_args()
target=a.target
steps=[
    ('file', ['file', target], 15),
    ('strings', ['strings', '-n', '6', target], 30),
    ('exiftool', ['exiftool', target], 30),
    ('binwalk', ['binwalk', target], 60),
]
results=[]
for n,cmd,to in steps:
    results.append(run(n,cmd,to))
# flag grep
rg = ['rg','-n','-o','[A-Za-z0-9_\\-]{2,32}\\{[^}]{3,120}\\}', target]
results.append(run('flag-grep', rg, 30))
print('# CTF FILE TRIAGE')
print(f'Target: {target}')
for name,status,code,dur,out,err in results:
    print(f'\n## {name} [{status}] exit={code} dur={dur}ms')
    if out.strip(): print(out.strip()[:8000])
    if err.strip(): print(err.strip()[:2000])
if a.out:
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps([{'name':r[0],'status':r[1],'exit':r[2],'duration_ms':r[3]} for r in results], indent=2))
# success if any step ok
sys.exit(0 if any(r[1]=='ok' for r in results) else 1)
