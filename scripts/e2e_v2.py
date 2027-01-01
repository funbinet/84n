#!/usr/bin/env python3
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ["E2E_BASE_URL"].rstrip("/")
STATE_FILE = os.environ.get("E2E_STATE_FILE", "/tmp/84n-e2e-state.json")
PHASE = os.environ.get("E2E_PHASE", "main")
FAILED = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILED.append(name)


def request(method, path, body=None, token=None, headers=None, raw=False):
    url = BASE + path
    data = None
    hdrs = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            text = r.read().decode(errors="replace")
            if raw:
                return r.status, text
            try:
                return r.status, json.loads(text) if text else None
            except Exception:
                return r.status, text
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        if raw:
            return e.code, text
        try:
            return e.code, json.loads(text) if text else None
        except Exception:
            return e.code, text


def login(email, password):
    st, j = request("POST", "/api/v2/auth/login", {"email": email, "password": password})
    check(f"login {email}", st == 200 and "access_token" in (j or {}), f"status={st} body={j}")
    return j


def ws_status(path):
    host = BASE.split("://", 1)[1]
    hostname, port = host.split(":")
    port = int(port)
    sock = socket.create_connection((hostname, port), timeout=5)
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(req.encode())
    sock.settimeout(3)
    data = b""
    try:
        while b"\r\n" not in data:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
    except Exception:
        pass
    sock.close()
    line = data.split(b"\r\n", 1)[0].decode(errors="replace")
    parts = line.split()
    try:
        return int(parts[1])
    except Exception:
        return 0


def wait_terminal(token, run_id, timeout=25):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        st, j = request("GET", f"/api/v2/runs/{run_id}", token=token)
        if st == 200:
            last = j
            status = str(j.get("status", ""))
            if status not in ("running", "queued", "planning"):
                return j
        time.sleep(0.4)
    return last


def main_phase():
    st, j = request("GET", "/healthz")
    check("healthz", st == 200 and j.get("status") == "ok", f"{st} {j}")
    st, j = request("GET", "/readyz")
    check("readyz", st == 200 and j.get("status") == "ready", f"{st} {j}")

    st, j = request("GET", "/api/v2/me")
    check("me unauthenticated 401", st == 401, f"{st} {j}")
    st, _ = request("POST", "/api/v2/auth/login", {"email": "owner@e2e.local", "password": "wrong"})
    check("login wrong password 401", st == 401, f"{st}")

    owner = login("owner@e2e.local", "e2e-owner-pass")
    otok = owner["access_token"]
    st, j = request("GET", "/api/v2/me", token=otok)
    check("me authenticated", st == 200 and j.get("role") == "owner" and j.get("tenant_id") == "tnt_default", f"{st} {j}")

    # Refresh rotation and logout lifecycle on separate sessions.
    s1 = login("owner@e2e.local", "e2e-owner-pass")
    st, j = request("POST", "/api/v2/auth/refresh", {"refresh_token": s1["refresh_token"]})
    check("refresh works", st == 200 and "access_token" in (j or {}), f"{st} {j}")
    s2 = login("owner@e2e.local", "e2e-owner-pass")
    st, _ = request("POST", "/api/v2/auth/logout", {"refresh_token": s2["refresh_token"]}, token=s2["access_token"])
    check("logout works", st == 200, f"{st}")
    st, _ = request("POST", "/api/v2/auth/refresh", {"refresh_token": s2["refresh_token"]})
    check("refresh after logout 401", st == 401, f"{st}")

    # Users and tenants.
    st, op = request("POST", "/api/v2/users", {"email": "operator@e2e.local", "password": "operator-pass", "role": "operator"}, token=otok)
    check("create operator", st == 201 and op.get("role") == "operator", f"{st} {op}")
    st, vw = request("POST", "/api/v2/users", {"email": "viewer@e2e.local", "password": "viewer-pass", "role": "viewer"}, token=otok)
    check("create viewer", st == 201 and vw.get("role") == "viewer", f"{st} {vw}")
    st, tenant_b = request("POST", "/api/v2/tenants", {"name": "Tenant B", "slug": "tenant-b"}, token=otok)
    check("create tenant B", st == 201 and tenant_b.get("id"), f"{st} {tenant_b}")
    tb_id = tenant_b["id"]
    st, ub = request("POST", "/api/v2/users", {"email": "b-owner@e2e.local", "password": "b-owner-pass", "role": "owner", "tenant_id": tb_id}, token=otok)
    check("create tenant B owner", st == 201 and ub.get("tenant_id") == tb_id, f"{st} {ub}")

    operator = login("operator@e2e.local", "operator-pass")
    optok = operator["access_token"]
    viewer = login("viewer@e2e.local", "viewer-pass")
    vtok = viewer["access_token"]
    b_owner = login("b-owner@e2e.local", "b-owner-pass")
    btok = b_owner["access_token"]

    # RBAC.
    st, _ = request("GET", "/api/v2/targets", token=vtok)
    check("viewer can read targets", st == 200, f"{st}")
    st, _ = request("POST", "/api/v2/targets", {"name": "ViewerTarget"}, token=vtok)
    check("viewer cannot create target 403", st == 403, f"{st}")
    st, _ = request("POST", "/api/v2/runs", {"capability_id": "recon.scope-intake", "operation_index": 0, "inputs": {"target": "127.0.0.1"}}, token=vtok)
    check("viewer cannot start run 403", st == 403, f"{st}")
    st, _ = request("POST", "/api/v2/egress-profiles", {"name": "viewer-e", "mode": "direct"}, token=otok)
    check("owner can create egress profile", st == 201, f"{st}")
    st, _ = request("POST", "/api/v2/egress-profiles", {"name": "op-e", "mode": "direct"}, token=optok)
    check("operator cannot create egress profile 403", st == 403, f"{st}")
    st, _ = request("PATCH", "/api/v1/settings", {"probe": True}, token=vtok)
    check("viewer cannot patch v1 settings 403", st == 403, f"{st}")

    # Target and graph.
    st, target = request("POST", "/api/v2/targets", {"name": "Target A", "scope": {"domains": ["a.example"]}}, token=otok)
    check("owner creates target", st == 201 and target.get("id"), f"{st} {target}")
    tid = target["id"]
    st, node1 = request("POST", f"/api/v2/targets/{tid}/graph/nodes", {"kind": "host", "key": "www.a.example", "label": "www", "attrs": {"ip": "10.0.0.1"}}, token=otok)
    check("add host node", st == 201 and node1.get("id"), f"{st} {node1}")
    st, node2 = request("POST", f"/api/v2/targets/{tid}/graph/nodes", {"kind": "port", "key": "www.a.example:443", "label": "443", "attrs": {"proto": "tcp"}}, token=otok)
    check("add port node", st == 201 and node2.get("id"), f"{st} {node2}")
    st, edge = request("POST", f"/api/v2/targets/{tid}/graph/edges", {"from_type": "host", "from_id": node1["id"], "to_type": "port", "to_id": node2["id"], "kind": "has_port", "weight": 1.0, "evidence_ref": "artifact:test"}, token=otok)
    check("add edge", st == 201 and edge.get("id"), f"{st} {edge}")
    st, graph = request("GET", f"/api/v2/targets/{tid}/graph", token=otok)
    check("graph read", st == 200 and len(graph.get("nodes", [])) == 2 and len(graph.get("edges", [])) == 1, f"{st} {graph}")
    st, dossier = request("GET", f"/api/v2/targets/{tid}/dossier", token=otok)
    check("dossier read", st == 200 and dossier.get("target", {}).get("id") == tid, f"{st} {dossier}")

    # Tenant isolation on target.
    st, lst = request("GET", "/api/v2/targets", token=btok)
    check("tenant B list empty", st == 200 and len(lst) == 0, f"{st} {lst}")
    st, _ = request("GET", f"/api/v2/targets/{tid}", token=btok)
    check("tenant B target read denied", st in (403, 404), f"{st}")
    st, _ = request("GET", f"/api/v2/targets/{tid}/graph", token=btok)
    check("tenant B graph read denied", st in (403, 404), f"{st}")
    st, _ = request("GET", f"/api/v2/targets/{tid}/dossier", token=btok)
    check("tenant B dossier read denied", st in (403, 404), f"{st}")

    # Orchestrator.
    st, plan = request("POST", "/api/v2/orchestrator/plan", {"target_id": tid}, token=otok)
    check("orchestrator plan", st == 200 and plan.get("state", {}).get("phase") == "INIT", f"{st} {plan}")
    st, s = request("POST", "/api/v2/orchestrator/start", {"target_id": tid}, token=otok)
    check("orchestrator start INIT->RECON_PASSIVE", st == 200 and s.get("phase") == "RECON_PASSIVE", f"{st} {s}")
    st, _ = request("POST", "/api/v2/orchestrator/start", {"target_id": tid, "phase": "EXPLOIT"}, token=otok)
    check("illegal transition rejected", st == 400, f"{st}")
    st, s = request("POST", "/api/v2/orchestrator/start", {"target_id": tid}, token=otok)
    check("orchestrator start ->RECON_ACTIVE", st == 200 and s.get("phase") == "RECON_ACTIVE", f"{st} {s}")
    st, stj = request("GET", f"/api/v2/orchestrator/status?target_id={tid}", token=otok)
    check("orchestrator status", st == 200 and stj.get("phase") == "RECON_ACTIVE", f"{st} {stj}")

    st, target2 = request("POST", "/api/v2/targets", {"name": "Target Fail", "scope": {}}, token=otok)
    tid2 = target2["id"]
    request("POST", "/api/v2/orchestrator/plan", {"target_id": tid2}, token=otok)
    request("POST", "/api/v2/orchestrator/start", {"target_id": tid2}, token=otok)
    delays = []
    for _ in range(5):
        st, fo = request("POST", "/api/v2/orchestrator/fail", {"target_id": tid2, "reason": "test failure"}, token=otok)
        delays.append(fo.get("delay_seconds"))
    st, fo = request("POST", "/api/v2/orchestrator/fail", {"target_id": tid2, "reason": "still failing"}, token=otok)
    check("backoff schedule 5,10,20,40,64 then parked", delays == [5, 10, 20, 40, 64] and fo.get("parked") is True and fo.get("state", {}).get("phase") == "PARKED", f"delays={delays} last={fo}")

    st, ps = request("POST", "/api/v2/orchestrator/pause", {"target_id": tid, "reason": "e2e pause"}, token=otok)
    check("orchestrator pause", st == 200 and ps.get("phase") == "PARKED", f"{st} {ps}")
    st, rs = request("POST", "/api/v2/orchestrator/resume", {"target_id": tid}, token=otok)
    check("orchestrator resume", st == 200 and rs.get("phase") == "RECON_ACTIVE" and rs.get("egress_rotations", 0) >= 1, f"{st} {rs}")
    st, ks = request("POST", "/api/v2/orchestrator/killswitch", {"target_id": tid}, token=otok)
    check("orchestrator killswitch", st == 200 and ks.get("phase") == "PARKED" and ks.get("egress_rotations", 0) >= 2, f"{st} {ks}")
    st, rs = request("POST", "/api/v2/orchestrator/resume", {"target_id": tid}, token=otok)
    check("orch resume after killswitch", st == 200 and rs.get("phase") == "RECON_ACTIVE", f"{st} {rs}")

    # Egress profiles and audit.
    for name, mode, cfg in [
        ("e2e-direct", "direct", ""),
        ("e2e-tor", "tor", ""),
        ("e2e-http", "http_proxy", "http://127.0.0.1:8080"),
        ("e2e-socks", "socks5_rotating", "socks5://127.0.0.1:9050"),
        ("e2e-vpn", "vpn_hop", "wg://placeholder"),
    ]:
        st, r = request("POST", "/api/v2/egress-profiles", {"name": name, "mode": mode, "config": cfg}, token=otok)
        check(f"create egress {mode}", st == 201 and r.get("has_config") == (bool(cfg)), f"{st} {r}")
    st, ep = request("GET", "/api/v2/egress-profiles", token=otok)
    check("list egress profiles", st == 200 and len(ep) >= 5, f"{st} {ep}")

    # Run and artifacts (local capability).
    st, run = request("POST", "/api/v2/runs", {"capability_id": "recon.scope-intake", "operation_index": 0, "inputs": {"target": "127.0.0.1", "domain": "a.example"}, "target_id": tid}, token=otok)
    check("start scoped run", st == 202 and run.get("run_id"), f"{st} {run}")
    run_id = run["run_id"]
    final = wait_terminal(otok, run_id)
    check("run terminal and successful", final and final.get("status") in ("ok", "findings-present") and final.get("tenant_id") == "tnt_default" and final.get("target_id") == tid, f"{final}")
    st, arts = request("GET", "/api/v2/artifacts", token=otok)
    check("artifacts registered", st == 200 and len(arts) >= 1, f"{st} {arts}")
    if arts:
        a0 = arts[0]
        check("artifact namespaced path", "/tnt_default/" in a0.get("path", "") and tid in a0.get("path", ""), f"{a0}")
        st, _ = request("GET", f"/api/v2/artifacts/{a0['id']}", token=btok)
        check("tenant B artifact read denied", st in (403, 404), f"{st}")
    st, r2 = request("GET", f"/api/v2/runs/{run_id}", token=otok)
    check("run read includes parsed", st == 200 and r2.get("parsed") is not None, f"{st}")
    st, rl = request("GET", "/api/v2/runs", token=otok)
    check("tenant run list contains run", st == 200 and any(x.get("id") == run_id for x in rl), f"{st}")
    st, rlb = request("GET", "/api/v2/runs", token=btok)
    check("tenant B run list isolated", st == 200 and not any(x.get("id") == run_id for x in rlb), f"{st}")
    st, _ = request("GET", f"/api/v2/runs/{run_id}", token=btok)
    check("tenant B run read denied", st in (403, 404), f"{st}")
    # second target same capability for collision-free namespacing
    st, run2 = request("POST", "/api/v2/runs", {"capability_id": "recon.scope-intake", "operation_index": 0, "inputs": {"target": "127.0.0.2", "domain": "b.example"}, "target_id": tid2}, token=otok)
    run2_id = (run2 or {}).get("run_id", "")
    if run2_id:
        wait_terminal(otok, run2_id)
    st, arts2 = request("GET", "/api/v2/artifacts", token=otok)
    paths = [a.get("path", "") for a in (arts2 or [])]
    check("artifact paths differ across targets", any(tid in p for p in paths) and any(tid2 in p for p in paths), f"{paths}")

    # Audit.
    st, au = request("GET", "/api/v2/audit?limit=20", token=otok)
    check("audit list", st == 200 and isinstance(au, list) and len(au) > 0, f"{st}")
    st, av = request("GET", "/api/v2/audit/verify", token=otok)
    check("audit verify valid", st == 200 and av.get("valid") is True, f"{st} {av}")
    st, avb = request("GET", "/api/v2/audit/verify", token=btok)
    check("tenant B audit verify valid", st == 200 and avb.get("valid") is True, f"{st} {avb}")
    st, aub = request("GET", "/api/v2/audit?limit=100", token=btok)
    check("tenant B audit excludes A target", st == 200 and not any(x.get("target_id") == tid for x in aub), f"{st}")

    # v1 compatibility and WS auth.
    st, _ = request("GET", "/api/v1/phases")
    check("v1 phases unauthenticated 401", st == 401, f"{st}")
    st, ph = request("GET", "/api/v1/phases", token=vtok)
    check("v1 phases viewer ok", st == 200 and isinstance(ph, list), f"{st}")
    st, _ = request("GET", "/api/v1/runs", token=btok)
    check("v1 runs tenant B filtered", st == 200, f"{st}")
    st = ws_status(f"/api/v1/ws/runs/{run_id}")
    check("ws run unauth 401", st == 401, f"{st}")
    st = ws_status(f"/api/v1/ws/terminal")
    check("ws terminal unauth 401", st == 401, f"{st}")
    st = ws_status(f"/api/v1/ws/terminal?token={optok}")
    check("ws terminal operator 403", st == 403, f"{st}")
    st = ws_status(f"/api/v1/ws/terminal?token={btok}")
    check("ws terminal non-default owner ok or owner gate", st in (101, 403), f"{st}")
    st = ws_status(f"/api/v1/ws/terminal?token={otok}")
    check("ws terminal owner 101", st == 101, f"{st}")

    with open(STATE_FILE, "w") as f:
        json.dump({"target_id": tid, "run_id": run_id, "owner_email": "owner@e2e.local", "owner_password": "e2e-owner-pass"}, f)
    print("MAIN_PHASE_DONE")
    if FAILED:
        print("FAILURES: " + ", ".join(FAILED))
        return 1
    return 0


def restart_phase():
    with open(STATE_FILE) as f:
        st_data = json.load(f)
    owner = login(st_data["owner_email"], st_data["owner_password"])
    tok = owner["access_token"]
    st, t = request("GET", f"/api/v2/targets/{st_data['target_id']}", token=tok)
    check("target persists after restart", st == 200 and t.get("id") == st_data["target_id"], f"{st} {t}")
    st, s = request("GET", f"/api/v2/orchestrator/status?target_id={st_data['target_id']}", token=tok)
    check("orchestrator persists after restart", st == 200 and s.get("phase") == "RECON_ACTIVE", f"{st} {s}")
    st, run = request("GET", f"/api/v2/runs/{st_data['run_id']}", token=tok)
    check("run persists after restart", st == 200 and run.get("run_id") == st_data["run_id"], f"{st} {run}")
    st, av = request("GET", "/api/v2/audit/verify", token=tok)
    check("audit chain persists after restart", st == 200 and av.get("valid") is True, f"{st} {av}")
    if FAILED:
        print("FAILURES: " + ", ".join(FAILED))
        return 1
    return 0


if __name__ == "__main__":
    if PHASE == "restart":
        sys.exit(restart_phase())
    sys.exit(main_phase())
