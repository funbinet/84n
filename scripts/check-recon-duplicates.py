import re,sys
text=open('engine/catalog/capabilities.toml').read()
blocks=re.split(r'(?=^\[\[capability\]\])', text, flags=re.M)
seen=set(); dups=[]
for b in blocks:
    if not b.startswith('[[capability]]'): continue
    if not re.search(r"^phase = 'recon'", b, re.M): continue
    cid=re.search(r"^id = '([^']+)'", b, re.M).group(1)
    cur_bin=None
    parts=re.split(r'(?=^\[\[capability\.provider\.operation\]\])', b, flags=re.M)
    for p in parts:
        if not p.startswith('[[capability.provider.operation]]'):
            for line in p.splitlines():
                if line.strip().startswith("binary = '"):
                    m=re.match(r"\s*binary = '([^']+)'", line)
                    if m: cur_bin=m.group(1)
            continue
        name=re.search(r"^name = '([^']+)'", p, re.M); name=name.group(1) if name else '?'
        args=re.search(r"^args = (\[.*\])", p, re.M); args=args.group(1) if args else ''
        runner=re.search(r"^runner = '([^']+)'", p, re.M); runner=runner.group(1) if runner else 'argv'
        script=re.search(r"^script = \"(.*)\"", p, re.M); script=script.group(1) if script else ''
        key=(cid,runner,cur_bin,args,script)
        if key in seen: dups.append((cid,cur_bin,name))
        seen.add(key)
if dups:
    print('DUPS:',dups[:10]); sys.exit(1)
print('no duplicate recon command pairs')
