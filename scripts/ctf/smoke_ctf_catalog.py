#!/usr/bin/env python3
import re, sys
from pathlib import Path
text=Path('engine/catalog/capabilities.toml').read_text()
blocks=re.split(r'(?=^\[\[capability\]\])', text, flags=re.M)
ctf=[]
for b in blocks:
    if re.search(r"^phase\s*=\s*'ctf'", b, re.M): ctf.append(b)
errors=[]
for b in ctf:
    cid=re.search(r"^id\s*=\s*'([^']+)'", b, re.M)
    cid=cid.group(1) if cid else '<unknown>'
    if "shell_escape = false" not in b and "shell_escape = true" not in b:
        errors.append(f'{cid}: missing shell_escape')
    # operations
    provs=re.split(r'(?=^\[\[capability\.provider\]\])', b, flags=re.M)
    seen=set()
    for pb in provs:
        binm=re.search(r"^binary\s*=\s*'([^']+)'", pb, re.M)
        if not binm: continue
        binary=binm.group(1)
        ops=re.split(r'(?=^\[\[capability\.provider\.operation\]\])', pb, flags=re.M)
        for ob in ops:
            nm=re.search(r"^name\s*=\s*'([^']+)'", ob, re.M)
            if not nm: continue
            name=nm.group(1)
            key=(binary,name)
            if key in seen: errors.append(f'{cid}: duplicate action {binary}/{name}')
            seen.add(key)
            argsm=re.search(r"^args\s*=\s*\[", ob, re.M)
            if not argsm: errors.append(f'{cid}:{name}: missing args')
            tm=re.search(r"^timeout\s*=\s*(\d+)", ob, re.M)
            if not tm: errors.append(f'{cid}:{name}: missing timeout')
            else:
                t=int(tm.group(1))
                if t<=0 or t>3600: errors.append(f'{cid}:{name}: suspicious timeout {t}')
            om=re.search(r"^output\s*=\s*'([^']+)'", ob, re.M)
            if not om: errors.append(f'{cid}:{name}: missing output')
print(f'CTF capabilities: {len(ctf)}')
print(f'Errors: {len(errors)}')
for e in errors[:100]: print('-', e)
sys.exit(1 if errors else 0)
