#!/usr/bin/env python3
import argparse, subprocess, sys, os
from pathlib import Path

def run(name, cmd, timeout):
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout)
        return name, ('ok' if p.returncode==0 else 'fail'), p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return name,'missing_tool',127,'',f'missing: {cmd[0]}'
    except subprocess.TimeoutExpired as e:
        return name,'timeout',124,(e.stdout or ''),(e.stderr or '')+'\nTIMEOUT'

ap=argparse.ArgumentParser()
ap.add_argument('scan_dir')
ap.add_argument('--flag-format', default='')
a=ap.parse_args()
d=a.scan_dir
pat=a.flag_format.strip() or r'[A-Za-z0-9_\-]{2,32}\{[^}]{3,120}\}'
steps=[
    ('flag-shape', ['rg','-n','-o', pat, d], 120),
    ('grep-flag', ['grep','-RInEo', pat, d], 120),
]
# optional common prefix
if a.flag_format.strip():
    steps.insert(0, ('flag-prefix', ['rg','-n', a.flag_format.strip(), d], 120))

results=[run(n,c,t) for n,c,t in steps]
print('# CTF FLAG HUNT')
print(f'Directory: {d}')
if a.flag_format.strip(): print(f'Flag format: {a.flag_format}')
found=[]
for name,status,code,out,err in results:
    print(f'\n## {name} [{status}] exit={code}')
    txt=(out or '').strip()
    if txt:
        print(txt[:12000])
        for line in txt.splitlines():
            line=line.strip()
            if line and line not in found: found.append(line)
    if err and status!='ok': print((err.strip()[:2000]))
print(f'\n## summary')
print(f'candidates={len(found)}')
sys.exit(0 if found or any(r[1]=='ok' for r in results) else 1)

def sh_quote(s):
    return "'" + s.replace("'","'\\''") + "'"
