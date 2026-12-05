#!/usr/bin/env python3
import argparse, json, os, shlex, subprocess, sys, time
from pathlib import Path

def run_step(name, cmd, timeout, cwd=None):
    started=time.time()
    try:
        p=subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        dur=int((time.time()-started)*1000)
        return {
            'name':name,'status':'ok' if p.returncode==0 else 'fail','exit_code':p.returncode,
            'duration_ms':dur,'stdout':p.stdout[-20000:],'stderr':p.stderr[-8000:],'cmd':cmd
        }
    except FileNotFoundError:
        return {'name':name,'status':'missing_tool','exit_code':127,'duration_ms':int((time.time()-started)*1000),'stdout':'','stderr':f'missing: {cmd[0]}','cmd':cmd}
    except subprocess.TimeoutExpired as e:
        out=(e.stdout or '') if isinstance(e.stdout,str) else ''
        err=(e.stderr or '') if isinstance(e.stderr,str) else ''
        return {'name':name,'status':'timeout','exit_code':124,'duration_ms':int((time.time()-started)*1000),'stdout':out[-20000:],'stderr':(err+'\nTIMEOUT').strip()[-8000:],'cmd':cmd}
    except Exception as e:
        return {'name':name,'status':'error','exit_code':1,'duration_ms':int((time.time()-started)*1000),'stdout':'','stderr':str(e),'cmd':cmd}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--plan', required=True, help='JSON file with steps: [{name,cmd,timeout}]')
    ap.add_argument('--out', default='')
    args=ap.parse_args()
    plan=json.loads(Path(args.plan).read_text())
    steps=plan.get('steps',[])
    results=[]
    for s in steps:
        cmd=s['cmd'] if isinstance(s['cmd'], list) else shlex.split(s['cmd'])
        results.append(run_step(s.get('name','step'), cmd, int(s.get('timeout',60))))
    ok=sum(1 for r in results if r['status']=='ok')
    report={'ok':ok,'total':len(results),'steps':results}
    text=[]; text.append(f"CTF CHAIN REPORT {ok}/{len(results)} steps ok")
    for r in results:
        text.append(f"[{r['status'].upper()}] {r['name']} (exit={r['exit_code']} dur={r['duration_ms']}ms)")
        if r['stderr'].strip(): text.append(f"  stderr: {r['stderr'].strip().splitlines()[-1]}")
    print('\n'.join(text))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2))
    # exit nonzero only if all failed
    if results and ok==0:
        sys.exit(1)

if __name__=='__main__':
    main()
