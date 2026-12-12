#!/usr/bin/env python3
# Capability: recon.attack-surface-graph
# Actions: build_graph
import json, os, sys
from pathlib import Path

ARTIFACTS = Path(os.getenv('ARTIFACTS_DIR', '/data/artifacts'))
OUT_DIR = ARTIFACTS / 'recon_attack-surface-graph'
OUT_DIR.mkdir(parents=True, exist_ok=True)

def read_lines(name):
    p = ARTIFACTS / name
    if not p.exists():
        return []
    return [l.strip() for l in p.read_text(errors='ignore').splitlines() if l.strip() and not l.startswith('empty_reason:')]

def build_graph():
    nodes = []
    edges = []
    seen = set()
    def add_node(nid, ntype, label=None):
        if not nid or nid in seen:
            return
        seen.add(nid)
        nodes.append({'id': nid, 'type': ntype, 'label': label or nid})
    def add_edge(src, dst, rel):
        if src and dst:
            edges.append({'source': src, 'target': dst, 'type': rel})

    scope = read_lines('scope.txt')
    for s in scope:
        add_node(f'domain:{s}', 'domain', s)
    for sub in read_lines('subs.txt'):
        add_node(f'sub:{sub}', 'subdomain', sub)
        for s in scope:
            add_edge(f'domain:{s}', f'sub:{sub}', 'has_subdomain')
    for line in read_lines('ports.txt'):
        parts = line.replace('/', ' ').split()
        host = parts[0] if parts else ''
        port = next((p for p in parts[1:] if p.isdigit()), None)
        if host and port:
            hid = f'host:{host}'
            pid = f'port:{host}:{port}'
            add_node(hid, 'host', host)
            add_node(pid, 'port', f'{host}:{port}')
            add_edge(hid, pid, 'exposes')
    for url in read_lines('urls.txt')[:500]:
        uid = f'url:{url}'
        add_node(uid, 'url', url)
        host = url.split('/')[2] if '://' in url else url.split('/')[0]
        add_node(f'host:{host}', 'host', host)
        add_edge(f'host:{host}', uid, 'serves')

    graph = {'nodes': nodes, 'edges': edges, 'stats': {'nodes': len(nodes), 'edges': len(edges)}}
    out = OUT_DIR / 'graph.json'
    out.write_text(json.dumps(graph, indent=2))
    (ARTIFACTS / 'attack_surface_graph.json').write_text(json.dumps(graph, indent=2))
    print(json.dumps(graph['stats']))
    return 0

if __name__ == '__main__':
    action = sys.argv[1] if len(sys.argv) > 1 else 'build_graph'
    if action == 'build_graph':
        sys.exit(build_graph())
    print(f'Unknown action: {action}', file=sys.stderr)
    sys.exit(1)
