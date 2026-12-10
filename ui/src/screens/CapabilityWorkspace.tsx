import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import type { CapabilityDetail, InputSpec, OperationSpec, RunEvent, RunResult } from "../lib/types";
import { PlayIcon, CopyIcon, RefreshIcon, ResumeIcon, StopIcon, CopySmallIcon } from "../components/Icons";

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
  return STAGES.findIndex((x) => x.key === s);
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
  const [status, setStatus] = useState("IDLE");
  const [stage, setStage] = useState("idle");
  const [failureReason, setFailureReason] = useState("");
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState("");
  const [runId, setRunId] = useState<string | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [commandPreview, setCommandPreview] = useState("");
  const [liveOutput, setLiveOutput] = useState("");
  const wsRef = useRef<WebSocket | null>(null);
  const pollRef = useRef<number | null>(null);
  const restoredRef = useRef(false);
  const lastStageIdxRef = useRef<number>(-1);

  function persist(next: { opIndex?: number; inputs?: Record<string, string>; lastRunId?: string | null }) {
    try { const prev = JSON.parse(localStorage.getItem(capKey(capabilityId)) || "{}"); localStorage.setItem(capKey(capabilityId), JSON.stringify({ ...prev, ...next })); } catch {}
  }
  function loadPersisted() { try { return JSON.parse(localStorage.getItem(capKey(capabilityId)) || "{}"); } catch { return {}; } }
  function mergedInputs(capability: CapabilityDetail, operation: OperationSpec | null): InputSpec[] {
    const base = [...(capability.inputs || [])];
    for (const oi of (operation?.inputs || [])) { const i = base.findIndex((x) => x.key === oi.key); if (i >= 0) base[i] = oi; else base.push(oi); }
    return base;
  }
  async function loadHistory(id: string) { try { setHistory(await api.capabilityRuns(id)); } catch {} }

  function stopPolling() { if (pollRef.current) { window.clearInterval(pollRef.current); pollRef.current = null; } }

  async function refreshRun(id: string, finalOnly = false) {
    try {
      const detail = await api.runDetail(id);
      hydrateFromRun(detail);
      const st = String((detail as any).status || "").toLowerCase();
      if (st !== "running") {
        stopPolling();
        setRunning(false);
        loadHistory(capabilityId);
      } else if (!finalOnly) {
        setRunning(true);
      }
      return detail;
    } catch {
      return null;
    }
  }

  function startPolling(id: string) {
    stopPolling();
    pollRef.current = window.setInterval(() => { refreshRun(id); }, 1000);
  }

  useEffect(() => {
    let alive = true;
    wsRef.current?.close();
    setCap(null); setResult(null); setStatus("IDLE"); setStage("idle"); setError(""); setOpIndex(0); setFieldErrors({}); setFailureReason(""); setRunId(null); setCommandPreview(""); setLiveOutput(""); lastStageIdxRef.current = -1;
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
          if (String(detail.status).toLowerCase() === "running") { subscribe(saved.lastRunId, true); startPolling(saved.lastRunId); }
          else { loadHistory(c.id); }
        } catch {}
      }
    }).catch((e) => alive && setError(String(e)));
    return () => { alive = false; wsRef.current?.close(); stopPolling(); };
  }, [capabilityId]);

  const op = useMemo<OperationSpec | null>(() => cap?.operations?.[opIndex] || null, [cap, opIndex]);
  const inputSpecs = useMemo<InputSpec[]>(() => cap ? mergedInputs(cap, op) : [], [cap, op]);

  useEffect(() => {
    if (!cap || !restoredRef.current) return;
    const saved = loadPersisted();
    const next: Record<string, string> = { ...(saved.inputs || {}) };
    for (const spec of inputSpecs) { if (next[spec.key] === undefined) next[spec.key] = spec.default || ""; }
    setInputs(next);
    persist({ opIndex, inputs: next });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opIndex, cap?.id]);

  function hydrateFromRun(detail: any) {
    const d = detail as RunResult;
    setResult(d);
    setRunId(d.run_id);
    const statusStr = String(d.status || "UNKNOWN");
    setStatus(statusStr.toUpperCase());
    const normalized = statusStr.toLowerCase();
    const stRaw = String((d as any).stage || "").toLowerCase();
    const terminalOk = ["ok","findings-present"].includes(normalized);
    const terminalBad = ["failed","provider-error","timeout","not-found","usage","cancelled"].includes(normalized);
    const st = terminalOk ? "complete" : (terminalBad ? (stRaw === "failed" || !stRaw ? "failed" : stRaw) : (stRaw || "prepare"));
    setStage(st);
    const idx = stageIndex(st); if (idx >= 0) lastStageIdxRef.current = idx;
    if (st === "failed" && lastStageIdxRef.current < 0) lastStageIdxRef.current = 0;
    setFailureReason(String((d as any).failure_reason || ""));
    setCommandPreview(String(d.command_preview || ""));
    setLiveOutput(String((d as any).stdout || ""));
    const isRunning = normalized === "running";
    setRunning(isRunning);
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

  async function stopCurrentRun() {
    if (!runId) return;
    try {
      await api.stopRun(runId);
      // optimistic UI; server/WS/poll reconciles
      setFailureReason("Run cancelled by user");
      setStatus("CANCELLED");
      setStage("failed");
      setRunning(false);
      stopPolling();
      await refreshRun(runId, true);
      loadHistory(capabilityId);
    } catch (e: any) {
      setError(e.message || String(e));
    }
  }

  async function execute() {
    if (!cap || !op) return; // allow concurrent runs (each gets its own run id)
    if (!validate()) return;
    stopPolling();
    setRunning(true); setError(""); setResult(null); setStatus("RUNNING"); setStage("prepare"); setFailureReason(""); setLiveOutput(""); setCommandPreview(""); lastStageIdxRef.current = 0;
    persist({ opIndex, inputs, lastRunId: null });
    try {
      const body = { capability_id: cap.id, operation_index: op.index, inputs };
      const plan = await api.plan(body);
      setCommandPreview(plan.command_preview || "");
      const started = await api.run(body);
      const id = started.run_id;
      setRunId(id);
      persist({ opIndex, inputs, lastRunId: id });
      subscribe(id, false);
      startPolling(id);
    } catch (e: any) {
      const msg = String(e?.message || e);
      setError(msg); setStatus("FAILED"); setStage("failed"); setFailureReason(msg); setRunning(false);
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
          const idx = stageIndex(msg.stage);
          if (idx >= 0) lastStageIdxRef.current = idx;
          if (msg.stage === "failed") setFailureReason(msg.message || "Execution failed");
        }
        if (msg.type === "stdout") setLiveOutput((p) => (p ? p + "\n" + msg.line : msg.line));
        if (msg.type === "stderr") setLiveOutput((p) => (p ? p + "\n" + msg.line : msg.line));
        if (msg.type === "error") { setFailureReason((msg as any).message || "Execution failed"); }
        if (msg.type === "completed" || msg.type === "error") {
          const st = String((msg as any).status || "").toLowerCase();
          const terminal = ["ok","findings-present","failed","provider-error","timeout","not-found","usage","cancelled"].includes(st) || msg.type === "error";
          if (terminal) {
            ws.close();
            stopPolling();
            await refreshRun(id, true);
            loadHistory(capabilityId);
          } else {
            // Non-terminal "completed" snapshot (running) - keep live updates.
            setStatus(st.toUpperCase() || "RUNNING");
            setRunning(true);
            startPolling(id);
          }
        }
      } catch {}
    };
    ws.onerror = () => {
      startPolling(id);
    };
    ws.onclose = async () => {
      // Polling/reconciliation handles missed events and terminal state.
      startPolling(id);
      await refreshRun(id);
    };
  }

  async function copyCommand() {
    if (!commandPreview) return;
    try { await navigator.clipboard.writeText(commandPreview); } catch {}
  }

  if (!cap) return <div className="panel"><p className="muted">{error || "LOADING CAPABILITY..."}</p></div>;

  const failed = stage === "failed" || ["FAILED","PROVIDER-ERROR","TIMEOUT","NOT-FOUND","USAGE"].includes(status.toUpperCase());
  const done = !failed && (stage === "complete" || ["OK","FINDINGS-PRESENT"].includes(status.toUpperCase()));
  const activeIdx = failed ? lastStageIdxRef.current >= 0 ? lastStageIdxRef.current : 0 : (stageIndex(stage) >= 0 ? stageIndex(stage) : (running ? 0 : -1));
  const exitCode = result?.exit_code;
  const showExit = !running && result && !failed && (exitCode === 0 || status === "OK" || status === "FINDINGS-PRESENT");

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

      <div className="two-col workspace-two-col">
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
            <button className="btn primary icon-action execute-btn" onClick={execute} disabled={!!Object.values(fieldErrors).some(Boolean)} title="EXECUTE" aria-label="EXECUTE">
              <PlayIcon size={18} />
            </button>
            <button className={`btn icon-action stop-btn ${running ? "active" : ""}`} onClick={stopCurrentRun} disabled={!running || !runId} title={running ? "STOP RUN" : "NO RUNNING EXECUTION"} aria-label="STOP RUN">
              <StopIcon size={18} />
            </button>
          </div>
          {error && <p className="error">{error}</p>}
        </section>

        <section className="panel seg">
          <div className="seg-title">EXECUTION LOG</div>
          <div className="seg-divider" />
          <div className="exec-chain exec-chain-center">
            {STAGES.map((s, i) => {
              const isFailed = failed && i === activeIdx;
              const isDone = !isFailed && (done ? true : (activeIdx >= 0 && i < activeIdx));
              const isActive = !isFailed && !done && i === activeIdx && (running || stage !== "idle");
              const cls = isFailed ? "failed" : isDone ? "done" : isActive ? "active" : "pending";
              return (
                <div key={s.key} className={`exec-step ${cls}`}>
                  <div className="exec-box">{s.label}</div>
                  {i < STAGES.length - 1 && <div className={`exec-line ${isDone ? "done" : ""}`} />}
                </div>
              );
            })}
          </div>

          <div className="exec-detail">
            <div className="exec-command-row">
              <div className="exec-command">{commandPreview || " "}</div>
              <button className="btn icon-action copy-btn" onClick={copyCommand} disabled={!commandPreview} title="COPY COMMAND" aria-label="COPY COMMAND"><CopyIcon size={18} /></button>
            </div>
            <div className="exec-result-row">
              {failed && failureReason ? <div className="exec-error">{failureReason}</div> : null}
              {!failed && showExit ? <div className="exec-ok">EXIT CODE {exitCode ?? 0}</div> : null}
            </div>
          </div>
        </section>
      </div>

      <section className="panel seg">
        <div className="output-head output-head-centered">
          <div className="output-head-spacer" />
          <div className="seg-title output-title-center-main">OUTPUT</div>
          <div className="output-head-action">
            <button className="btn" disabled={!result?.run_id} onClick={() => result?.run_id && onOpenRun?.(result.run_id)}>PROCESSED</button>
          </div>
        </div>
        <div className="seg-divider" />
        <div className="output"><pre>{liveOutput || ""}</pre></div>
      </section>

      <section className="panel seg">
        <div className="seg-title-row">
          <button className="btn icon-action" disabled={!result?.run_id} title="REFRESH ARTIFACTS" aria-label="REFRESH ARTIFACTS" onClick={async()=>{ if(!result?.run_id) return; try{ await refreshRun(result.run_id, true); } catch(e:any){ setError(e.message||String(e)); } }}>
            <RefreshIcon size={18} />
          </button>
          <div className="seg-title">ARTIFACTS</div>
          <button className="btn icon-action" disabled={!result?.run_id} title="RESUME RUN" aria-label="RESUME RUN" onClick={async()=>{ if(!result?.run_id) return; try{ const r=await api.resumeRun(result.run_id); setRunId(r.run_id); setRunning(true); setStatus("RUNNING"); setStage("prepare"); startPolling(r.run_id); subscribe(r.run_id, false); loadHistory(capabilityId); } catch(e:any){ setError(e.message||String(e)); } }}>
            <ResumeIcon size={18} />
          </button>
        </div>
        <div className="seg-divider" />
        <div className="exec-detail artifact-content">
          {(() => {
            const arts: any = (result as any)?.artifacts || {};
            const paths = [arts.out_file, arts.stdout, arts.stderr, arts.parsed_json, arts.processed_txt, arts.processed_json, arts.proof_txt, arts.script_path]
              .filter((p: any) => typeof p === "string" && p.trim().length > 0);
            if (paths.length === 0) return null;
            return <div className="artifact-list">{paths.map((p: string) => (
              <div key={p} className="artifact-path-row">
                <span className="artifact-path mono" title={p}>{p}</span>
                <button className="btn icon-action copy-artifact-btn" onClick={async()=>{ try{ await navigator.clipboard.writeText(p); } catch{} }} title="COPY PATH" aria-label="COPY PATH"><CopySmallIcon size={14} /></button>
              </div>
            ))}</div>;
          })()}
          {error ? <div className="bad" style={{marginTop:8}}>{error}</div> : null}
        </div>
      </section>

      <section className="panel seg">
        <div className="seg-title">CAPABILITY RUN HISTORY</div>
        <div className="seg-divider" />
        {history.length === 0 ? <p className="muted"></p> : (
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
