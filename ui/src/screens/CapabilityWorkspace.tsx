import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import type { CapabilityDetail, InputSpec, OperationSpec, RunEvent, RunResult } from "../lib/types";
import { PlayIcon } from "../components/Icons";

type Props = { capabilityId: string; onOpenRun?: (runId: string) => void };

const STAGES = [
  { key: "prepare", label: "PREPARE" },
  { key: "execute", label: "EXECUTE" },
  { key: "capture", label: "CAPTURE" },
  { key: "harvest", label: "HARVEST" },
  { key: "complete", label: "COMPLETE" },
] as const;

function stageIndex(stage: string) {
  const s = (stage || "").toLowerCase();
  if (s === "failed") return -1;
  const i = STAGES.findIndex((x) => x.key === s);
  return i;
}

function statusClass(status: string) {
  const s = (status || "").toUpperCase();
  if (s === "OK" || s === "FINDINGS-PRESENT") return "good";
  if (s === "FAILED" || s === "PROVIDER-ERROR" || s === "NOT-FOUND" || s === "USAGE" || s === "TIMEOUT") return "bad";
  if (s === "RUNNING" || s === "QUEUED" || s === "PLANNING") return "warn";
  return "";
}

function capKey(id: string) { return `84n.cap.${id}`; }

export function CapabilityWorkspace({ capabilityId, onOpenRun }: Props) {
  const [cap, setCap] = useState<CapabilityDetail | null>(null);
  const [opIndex, setOpIndex] = useState(0);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [status, setStatus] = useState("IDLE");
  const [stage, setStage] = useState("idle");
  const [failureReason, setFailureReason] = useState("");
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState("");
  const [runId, setRunId] = useState<string | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const restoredRef = useRef(false);

  function persist(next: { opIndex?: number; inputs?: Record<string, string>; lastRunId?: string | null }) {
    try {
      const prev = JSON.parse(localStorage.getItem(capKey(capabilityId)) || "{}");
      localStorage.setItem(capKey(capabilityId), JSON.stringify({ ...prev, ...next }));
    } catch {}
  }

  function loadPersisted() {
    try { return JSON.parse(localStorage.getItem(capKey(capabilityId)) || "{}"); } catch { return {}; }
  }

  function mergedInputs(capability: CapabilityDetail, operation: OperationSpec | null): InputSpec[] {
    const base = [...(capability.inputs || [])];
    for (const oi of (operation?.inputs || [])) {
      const i = base.findIndex((x) => x.key === oi.key);
      if (i >= 0) base[i] = oi; else base.push(oi);
    }
    return base;
  }

  async function loadHistory(id: string) {
    try { setHistory(await api.capabilityRuns(id)); } catch {}
  }

  useEffect(() => {
    let alive = true;
    wsRef.current?.close();
    setCap(null); setResult(null); setLogs([]); setStatus("IDLE"); setStage("idle"); setError(""); setOpIndex(0); setFieldErrors({}); setFailureReason(""); setRunId(null);
    restoredRef.current = false;
    api.capability(capabilityId).then(async (c) => {
      if (!alive) return;
      setCap(c);
      const saved = loadPersisted();
      const nextOp = typeof saved.opIndex === "number" ? saved.opIndex : 0;
      setOpIndex(nextOp);
      const op = c.operations?.[nextOp] || c.operations?.[0] || null;
      const specs = mergedInputs(c, op);
      const init: Record<string, string> = {};
      specs.forEach((i) => { init[i.key] = (saved.inputs && saved.inputs[i.key]) ?? i.default ?? ""; });
      setInputs(init);
      restoredRef.current = true;
      loadHistory(c.id);
      if (saved.lastRunId) {
        try {
          const detail = await api.runDetail(saved.lastRunId);
          if (!alive) return;
          hydrateFromRun(detail);
          if (String(detail.status).toLowerCase() === "running") {
            subscribe(saved.lastRunId, true);
          }
        } catch {}
      }
    }).catch((e) => alive && setError(String(e)));
    return () => { alive = false; wsRef.current?.close(); };
  }, [capabilityId]);

  const op = useMemo<OperationSpec | null>(() => cap?.operations?.[opIndex] || null, [cap, opIndex]);
  const inputSpecs = useMemo<InputSpec[]>(() => cap ? mergedInputs(cap, op) : [], [cap, op]);

  useEffect(() => {
    if (!cap || !restoredRef.current) return;
    const saved = loadPersisted();
    const next: Record<string, string> = { ...(saved.inputs || {}) };
    for (const spec of inputSpecs) {
      if (next[spec.key] === undefined) next[spec.key] = spec.default || "";
    }
    setInputs(next);
    persist({ opIndex, inputs: next });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opIndex, cap?.id]);

  function hydrateFromRun(detail: any) {
    const d = detail as RunResult;
    setResult(d);
    setRunId(d.run_id);
    setStatus(String(d.status || "UNKNOWN").toUpperCase());
    setStage((d.stage as string) || (String(d.status).toLowerCase() === "ok" || String(d.status).toLowerCase() === "findings-present" ? "complete" : "failed"));
    setFailureReason((d as any).failure_reason || "");
    const lines: string[] = [];
    if (d.command_preview) lines.push(`COMMAND: ${d.command_preview}`);
    lines.push(`RUN: ${d.run_id}`);
    const stdout = String((d as any).stdout || "");
    const stderr = String((d as any).stderr || "");
    stdout.split("\n").filter(Boolean).forEach((l) => lines.push(l));
    stderr.split("\n").filter(Boolean).forEach((l) => lines.push(`ERR: ${l}`));
    if (String(d.status).toLowerCase() !== "running") {
      lines.push(`STATE: ${String(d.status).toUpperCase()}`);
    }
    setLogs(lines);
    setRunning(String(d.status).toLowerCase() === "running");
  }

  function validate(): boolean {
    if (!cap) return false;
    const errs: Record<string, string> = {};
    for (const inp of inputSpecs) {
      const v = (inputs[inp.key] || "").trim();
      if (inp.required && !v) errs[inp.key] = `${inp.key.toUpperCase()} INPUT MISSING`;
      else if (v && inp.type === "number" && Number.isNaN(Number(v))) errs[inp.key] = `${inp.key.toUpperCase()} INVALID - EXPECTED NUMBER`;
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  }

  async function execute() {
    if (!cap || !op || running) return;
    if (!validate()) return;
    setRunning(true); setError(""); setLogs([]); setResult(null); setStatus("RUNNING"); setStage("prepare"); setFailureReason("");
    persist({ opIndex, inputs, lastRunId: null });
    try {
      const body = { capability_id: cap.id, operation_index: op.index, inputs };
      setLogs([`STATE: PREPARE`, `COMMAND: pending`]);
      const plan = await api.plan(body);
      setLogs([`STATE: PREPARE`, `COMMAND: ${plan.command_preview}`]);
      const started = await api.run(body);
      const id = started.run_id;
      setRunId(id);
      persist({ opIndex, inputs, lastRunId: id });
      setLogs((l) => [...l, `RUN: ${id}`]);
      subscribe(id, false);
    } catch (e: any) {
      const msg = String(e?.message || e);
      setError(msg);
      setStatus("FAILED");
      setStage("failed");
      setFailureReason(msg);
      setLogs((l) => [...l, `ERR: ${msg}`, `STATE: FAILED`]);
      setRunning(false);
    }
  }

  function subscribe(id: string, restoring: boolean) {
    wsRef.current?.close();
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/api/v1/ws/runs/${encodeURIComponent(id)}`);
    wsRef.current = ws;
    ws.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data) as RunEvent;
        if (msg.type === "status") setStatus(String(msg.status).toUpperCase());
        if (msg.type === "stage") {
          setStage(msg.stage);
          setLogs((l) => [...l, `STATE: ${msg.stage.toUpperCase()}${msg.message ? ` - ${msg.message}` : ""}`]);
          if (msg.stage === "failed") setFailureReason(msg.message || "Execution failed");
        }
        if (msg.type === "stdout") setLogs((l) => [...l, msg.line]);
        if (msg.type === "stderr") setLogs((l) => [...l, `ERR: ${msg.line}`]);
        if (msg.type === "error") {
          setFailureReason((msg as any).message || "Execution failed");
        }
        if (msg.type === "completed" || msg.type === "error") {
          ws.close();
          try {
            const detail = await api.runDetail(id);
            setResult(detail);
            setStatus(String(detail.status || "UNKNOWN").toUpperCase());
            setStage((detail.stage as string) || (String(detail.status).toLowerCase() === "ok" || String(detail.status).toLowerCase() === "findings-present" ? "complete" : "failed"));
            setFailureReason((detail as any).failure_reason || failureReason);
            loadHistory(capabilityId);
          } catch {}
          setRunning(false);
        }
      } catch {}
    };
    ws.onerror = () => { /* keep persisted state; detail fetch may still recover */ };
    ws.onclose = async () => {
      // if it closed unexpectedly while running, recover from API
      if (restoring) return;
      try {
        const detail = await api.runDetail(id);
        if (String(detail.status).toLowerCase() !== "running") {
          setResult(detail);
          setStatus(String(detail.status || "UNKNOWN").toUpperCase());
          setStage((detail.stage as string) || "complete");
          setFailureReason((detail as any).failure_reason || "");
          setRunning(false);
        }
      } catch {}
    };
  }

  if (!cap) return <div className="panel"><p className="muted">{error || "LOADING CAPABILITY..."}</p></div>;

  const failed = stage === "failed" || ["FAILED","PROVIDER-ERROR","TIMEOUT","NOT-FOUND","USAGE"].includes(status.toUpperCase());
  const done = !failed && (stage === "complete" || ["OK","FINDINGS-PRESENT"].includes(status.toUpperCase()));
  const activeIdx = failed ? Math.max(0, STAGES.findIndex((s) => s.key === "execute")) : stageIndex(stage);

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="cap-top"><h1>{cap.label}</h1></div>
        <div className="seg-divider" />
        <div className="badges">
          <span className="badge">RISK {cap.risk}</span>
          <span className="badge">NOISE {cap.noise}</span>
          <span className="badge">{cap.operations.length} OPS</span>
          <span className={`badge ${statusClass(status)}`}>{status}</span>
        </div>
        <div className="cap-meta">{cap.phase.toUpperCase()} / {cap.id}</div>
        <div className="ops" style={{ marginTop: 14 }}>
          {cap.operations.map((o, i) => (
            <button key={o.index} className={`chip ${i === opIndex ? "active" : ""}`} onClick={() => { setOpIndex(i); persist({ opIndex: i }); }}>
              {o.name.toUpperCase()} · {o.binary}
            </button>
          ))}
        </div>
      </section>

      <div className="two-col">
        <section className="panel seg">
          <div className="seg-title">INPUT PARAMETERS</div>
          <div className="seg-divider" />
          {inputSpecs.length === 0 && <p className="muted">NO INPUTS REQUIRED.</p>}
          <div className="inputs">
            {inputSpecs.map((inp) => {
              const err = fieldErrors[inp.key];
              return (
                <label key={inp.key} className={`field ${err ? "invalid" : ""}`}>
                  <span>{inp.key.toUpperCase()}{inp.required ? " *" : ""}</span>
                  <input
                    value={inputs[inp.key] || ""}
                    onChange={(e) => {
                      const next = { ...inputs, [inp.key]: e.target.value };
                      setInputs(next); persist({ inputs: next, opIndex });
                      if (fieldErrors[inp.key]) setFieldErrors({ ...fieldErrors, [inp.key]: "" });
                    }}
                    onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); execute(); } }}
                    placeholder={inp.help || inp.key}
                  />
                  {err && <div className="field-msg">{err}</div>}
                </label>
              );
            })}
          </div>
          <div className="actions">
            <button className="btn primary icon-action execute-btn" onClick={execute} disabled={running || !!Object.values(fieldErrors).some(Boolean)} title={running ? "RUNNING" : "EXECUTE"} aria-label={running ? "RUNNING" : "EXECUTE"}>
              <PlayIcon size={18} />
            </button>
          </div>
          {error && <p className="error">{error}</p>}
        </section>

        <section className="panel seg">
          <div className="seg-title">EXECUTION LOG</div>
          <div className="seg-divider" />
          <div className="exec-chain">
            {STAGES.map((s, i) => {
              const isFailed = failed && (i === activeIdx || (activeIdx < 0 && i === 0));
              const isDone = !isFailed && (done ? true : (activeIdx >= 0 && i < activeIdx));
              const isActive = !isFailed && !done && i === activeIdx && running;
              const cls = isFailed ? "failed" : isDone ? "done" : isActive ? "active" : "";
              return (
                <div key={s.key} className={`exec-step ${cls}`}>
                  <div className="exec-dot">{isFailed ? "!" : isDone ? "✓" : i + 1}</div>
                  <div className="exec-label">{s.label}</div>
                  {i < STAGES.length - 1 && <div className={`exec-line ${isDone ? "done" : ""}`} />}
                </div>
              );
            })}
          </div>
          {failureReason && <div className="exec-failure">{failureReason}</div>}
          <div className="log">
            {logs.length === 0 ? <div className="muted">NO EXECUTION LOG YET.</div> : logs.map((l, i) => <div key={i} className={l.startsWith("ERR:") ? "error" : ""}>{l}</div>)}
          </div>
        </section>
      </div>

      <section className="panel seg">
        <div className="seg-title">OUTPUT</div>
        <div className="seg-divider" />
        <div className="output-head" style={{justifyContent:"space-between", marginTop:0}}>
          <div className="muted">{result ? `LAST RUN: ${result.run_id}` : "NO OUTPUT YET."}</div>
          <button className="btn icon-action" disabled={!result?.run_id} onClick={() => result?.run_id && onOpenRun?.(result.run_id)} title="OPEN RUN DETAILS" aria-label="OPEN RUN DETAILS">RAW</button>
        </div>
        <div className="output"><pre>{(result as any)?.processed_text || (result?.stdout ? result.stdout : "NO OUTPUT YET.")}</pre></div>
      </section>

      <section className="panel seg">
        <div className="seg-title">CAPABILITY RUN HISTORY</div>
        <div className="seg-divider" />
        {history.length === 0 ? <p className="muted">NO RUNS FOR THIS CAPABILITY YET.</p> : (
          <div className="table-wrap">
            <table className="table"><thead><tr><th>RUN</th><th>OPERATION</th><th>STATUS</th><th>STAGE</th><th>EXIT</th><th>STARTED</th></tr></thead>
              <tbody>{history.map((r) => (
                <tr key={r.id} style={{cursor:"pointer"}} onClick={() => onOpenRun?.(r.id)}>
                  <td className="mono">{r.id}</td>
                  <td>{r.operation_name}</td>
                  <td className={statusClass(r.status)}>{String(r.status || "").toUpperCase()}</td>
                  <td>{String(r.stage || "").toUpperCase()}</td>
                  <td>{r.exit_code ?? ""}</td>
                  <td className="mono">{r.started_at || ""}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
