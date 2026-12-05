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
ap.add_argument('file')
a=ap.parse_args()
f=a.file
steps=[
    ('file', ['file', f], 20),
    ('checksec', ['checksec', '--file='+f], 30),
    ('readelf', ['readelf', '-h', f], 30),
    ('strings', ['strings', '-n', '6', f], 60),
    ('ldd', ['ldd', f], 20),
    ('ropgadget', ['ROPgadget', '--binary', f], 60),
]
results=[run(n,c,t) for n,c,t in steps]
print('# CTF BINARY TRIAGE')
print(f'File: {f}')
for name,status,code,out,err in results:
    print(f'\n## {name} [{status}] exit={code}')
    txt=(out or '').strip()
    if txt: print(txt[:12000])
    if err and status!='ok': print((err.strip()[:2000]))
sys.exit(0 if any(r[1]=='ok' for r in results) else 1)
