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

ap=argparse.ArgumentParser(); ap.add_argument('pcap'); a=ap.parse_args()
f=a.pcap
steps=[
 ('capinfos',['capinfos',f],30),
 ('tshark-proto',['tshark','-r',f,'-q','-z','io,phs'],60),
 ('tshark-conv',['tshark','-r',f,'-q','-z','conv,tcp'],60),
 ('http-objects',['tshark','-r',f,'-Y','http.request || http.response'],60),
 ('strings-flag',['bash','-lc',f"strings -n 6 {f!s} | grep -Eo '[A-Za-z0-9_\\-]{{2,32}}\\{{[^}}]{{3,120}}\\}}' | head -50"],60),
]
results=[run(n,c,t) for n,c,t in steps]
print('# CTF PCAP TRIAGE'); print(f'File: {f}')
for name,status,code,out,err in results:
    print(f'\n## {name} [{status}] exit={code}')
    if out.strip(): print(out[:12000])
    if err and status!='ok': print(err[:2000])
sys.exit(0 if any(r[1]=='ok' for r in results) else 1)
