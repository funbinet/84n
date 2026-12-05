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

ap=argparse.ArgumentParser(); ap.add_argument('target'); a=ap.parse_args()
t=a.target
steps=[
 ('smb-shares',['smbclient','-L',f'//{t}','-N'],30),
 ('enum4linux',['enum4linux-ng','-A',t],120),
 ('rpc-null',['rpcclient','-U','','-N','-c','srvinfo',t],30),
]
results=[run(n,c,tmo) for n,c,tmo in steps]
print('# CTF AD QUICK CHECK'); print(f'Target: {t}')
for name,status,code,out,err in results:
    print(f'\n## {name} [{status}] exit={code}')
    if out.strip(): print(out[:12000])
    if err and status!='ok': print(err[:2000])
sys.exit(0 if any(r[1]=='ok' for r in results) else 1)
