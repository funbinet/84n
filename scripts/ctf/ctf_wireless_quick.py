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

ap=argparse.ArgumentParser(); ap.add_argument('--capture-file','',default=''); ap.add_argument('--interface','',default='wlan0'); a=ap.parse_args()
steps=[]
if a.capture_file:
    steps.append(('capinfos',['capinfos',a.capture_file],30))
    steps.append(('aircrack-info',['aircrack-ng',a.capture_file],60))
steps.append(('iwconfig',['iwconfig'],20))
steps.append(('airmon-check',['airmon-ng','check'],20))
results=[run(n,c,t) for n,c,t in steps]
print('# CTF WIRELESS QUICK CHECK')
if a.capture_file: print(f'Capture: {a.capture_file}')
print(f'Interface: {a.interface}')
for name,status,code,out,err in results:
    print(f'\n## {name} [{status}] exit={code}')
    if out.strip(): print(out[:12000])
    if err and status!='ok': print(err[:2000])
sys.exit(0 if any(r[1]=='ok' for r in results) else 1)
