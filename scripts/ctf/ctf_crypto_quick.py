#!/usr/bin/env python3
import argparse, base64, binascii, subprocess, sys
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
ap.add_argument('file')
a=ap.parse_args()
p=Path(a.file)
data=p.read_bytes() if p.exists() else b''
text=data.decode(errors='ignore').strip()
print('# CTF CRYPTO QUICK TRIAGE')
print(f'File: {a.file}')
print(f'Size: {len(data)} bytes')
# local decodes
print('\n## base64-decode [local]')
try:
    dec=base64.b64decode(text, validate=False)
    print(dec[:4000].decode(errors='replace'))
except Exception as e:
    print(f'error: {e}')
print('\n## hex-decode [local]')
try:
    hx=''.join(text.split())
    dec=binascii.unhexlify(hx)
    print(dec[:4000].decode(errors='replace'))
except Exception as e:
    print(f'error: {e}')
# tool based
for name,cmd,to in [('file',['file',a.file],20),('strings',['strings','-n','6',a.file],30)]:
    n,status,code,out,err=run(name,cmd,to)
    print(f'\n## {name} [{status}] exit={code}')
    if out.strip(): print(out[:8000])
    if err and status!='ok': print(err[:2000])
