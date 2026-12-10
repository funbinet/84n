import re, sys
text=open('engine/catalog/capabilities.toml').read()
blocks=re.split(r'(?=^\[\[capability\]\])', text, flags=re.M)
seen_ids=set()
dups=[]
missing=[]
bad_runner=[]
bad_schema=[]
for b in blocks:
    if not b.startswith('[[capability]]'): continue
    cid_m=re.search(r"^id = '([^']+)'", b, re.M)
    if not cid_m: continue
    cid=cid_m.group(1)
    if cid in seen_ids: dups.append(cid)
    seen_ids.add(cid)
    if not re.search(r"^phase = 'recon'", b, re.M): continue
    sm=re.search(r"^schema = (\d+)", b, re.M)
    if not sm or int(sm.group(1)) < 3: bad_schema.append(cid)
    parts=re.split(r'(?=^\[\[capability\.provider\.operation\]\])', b, flags=re.M)
    for p in parts:
        if not p.startswith('[[capability.provider.operation]]'): continue
        name_m=re.search(r"^name = '([^']+)'", p, re.M); name=name_m.group(1) if name_m else '?'
        if not re.search(r"^out_file\s*=", p, re.M): missing.append((cid,name))
        sr=re.search(r"^success_regex\s*=\s*'(.*)'", p, re.M)
        if not sr or not sr.group(1).strip(): missing.append((cid,name+':missing_success_regex'))
        runner_m=re.search(r"^runner\s*=\s*'([^']+)'", p, re.M)
        runner=runner_m.group(1) if runner_m else 'argv'
        if runner not in ('argv','script'): bad_runner.append((cid,name,runner))
if dups:
    print('DUP CAP IDS:', dups); sys.exit(1)
if missing:
    print('MISSING OUT_FILE/SUCCESS_REGEX:', missing[:20]); sys.exit(1)
if bad_runner:
    print('BAD RUNNER:', bad_runner); sys.exit(1)
if bad_schema:
    print('BAD SCHEMA:', bad_schema[:10]); sys.exit(1)
# blueprint-required recon capability IDs (v1.5.0)
required = {
 'recon.scope-intake','recon.subdomain-discovery','recon.dns-mapping','recon.email-harvesting','recon.whois-intelligence','recon.certificate-intel','recon.asn-mapping','recon.live-host-probe','recon.port-discovery','recon.service-fingerprint','recon.tech-fingerprint','recon.waf-cdn-detect','recon.content-discovery','recon.url-harvesting','recon.parameter-discovery','recon.js-analysis','recon.screenshot','recon.takeover','recon.cloud-storage','recon.git-exposure','recon.api-discovery','recon.vhost','recon.snmp-smb-ldap','recon.osint-people','recon.attack-surface-graph','recon.report'
}
missing_ids = sorted(required - seen_ids)
if missing_ids:
    print('MISSING REQUIRED RECON CAPABILITIES:', missing_ids); sys.exit(1)
print('recon catalog check OK')
