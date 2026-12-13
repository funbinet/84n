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
  const [payloadItems, setPayloadItems] = useState<any[]>([]);
  const [opIndex, setOpIndex] = useState(0);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  type OpState = { running:boolean; status:string; stage:string; failureReason:string; result:RunResult|null; error:string; runId:string|null; commandPreview:string; liveOutput:string; providerStatus:Record<string,{status:string;message:string}>; lastStageIdx:number };
  const emptyOp = (): OpState => ({ running:false,status:"IDLE",stage:"idle",failureReason:"",result:null,error:"",runId:null,commandPreview:"",liveOutput:"",providerStatus:{},lastStageIdx:-1 });
  const [opStates, setOpStates] = useState<Record<number, OpState>>({});
  const [history, setHistory] = useState<any[]>([]);
  const [globalError,setGlobalError] = useState("");
  const wsRef = useRef<WebSocket | null>(null);
  const pollRef = useRef<number | null>(null);
  const pollKeyRef = useRef<string | null>(null);
  const restoredRef = useRef(false);

  const cur = opStates[opIndex] || emptyOp();
  const setCur = (patch: Partial<OpState> | ((prev: OpState)=>Partial<OpState>)) => {
    setOpStates((prev) => {
      const base = prev[opIndex] || emptyOp();
      const p = typeof patch === 'function' ? patch(base) : patch;
      return { ...prev, [opIndex]: { ...base, ...p } };
    });
  };
  const running = cur.running;
  const status = cur.status;
  const stage = cur.stage;
  const failureReason = cur.failureReason;
  const result = cur.result;
  const error = cur.error;
  const runId = cur.runId;
  const commandPreview = cur.commandPreview;
  const liveOutput = cur.liveOutput;
  const providerStatus = cur.providerStatus;

  function persist(next: Record<string, any>) {
    try { const prev = JSON.parse(localStorage.getItem(capKey(capabilityId)) || "{}"); localStorage.setItem(capKey(capabilityId), JSON.stringify({ ...prev, ...next })); } catch {}
  }
  function loadPersisted() { try { return JSON.parse(localStorage.getItem(capKey(capabilityId)) || "{}"); } catch { return {}; } }
  function mergedInputs(capability: CapabilityDetail, operation: OperationSpec | null): InputSpec[] {
    const base = [...(capability.inputs || [])];
    for (const oi of (operation?.inputs || [])) { const i = base.findIndex((x) => x.key === oi.key); if (i >= 0) base[i] = oi; else base.push(oi); }
    return base;
  }
  async function loadHistory(id: string) { try { setHistory(await api.capabilityRuns(id)); } catch {} }
  async function loadPayloadItems() { try { const r = await api.payloads(); setPayloadItems(Array.isArray(r?.items) ? r.items : []); } catch {} }

  function stopPolling() { if (pollRef.current) { window.clearInterval(pollRef.current); pollRef.current = null; } pollKeyRef.current = null; }

  async function refreshRun(id: string, finalOnly = false, opIdx = opIndex) {
    try {
      const detail = await api.runDetail(id);
      hydrateFromRun(detail, opIdx);
      const st = String((detail as any).status || "").toLowerCase();
      if (st !== "running") {
        const key = `${opIdx}:${id}`;
        if (pollKeyRef.current === key) stopPolling();
        setOpStates((prev)=>({ ...prev, [opIdx]: { ...(prev[opIdx]||emptyOp()), running:false } }));
        try {
          const p = await api.runProcessed(id);
          const txt = String((p as any)?.text || "");
          if (txt.trim()) {
            setOpStates((prev)=>({ ...prev, [opIdx]: { ...(prev[opIdx]||emptyOp()), liveOutput: txt } }));
          } else {
            const raw = await api.runRaw(id);
            const rawTxt = String((raw as any)?.stdout || (raw as any)?.text || "");
            if (rawTxt.trim()) setOpStates((prev)=>({ ...prev, [opIdx]: { ...(prev[opIdx]||emptyOp()), liveOutput: rawTxt } }));
          }
        } catch {}
        loadHistory(capabilityId);
      } else if (!finalOnly) {
        setOpStates((prev)=>({ ...prev, [opIdx]: { ...(prev[opIdx]||emptyOp()), running:true } }));
      }
      return detail;
    } catch {
      return null;
    }
  }

  function startPolling(id: string, opIdx = opIndex) {
    stopPolling();
    pollKeyRef.current = `${opIdx}:${id}`;
    pollRef.current = window.setInterval(() => { refreshRun(id, false, opIdx); }, 1000);
  }

  async function loadCapability(id: string, opts?: { preserveInputs?: boolean }) {
    const c = await api.capability(id);
    setCap(c);
    const saved = loadPersisted();
    const nextOp = typeof saved.opIndex === "number" && saved.opIndex < (c.operations?.length || 0) ? saved.opIndex : 0;
    setOpIndex(nextOp);
    const op = c.operations?.[nextOp] || c.operations?.[0] || null;
    const specs = mergedInputs(c, op);
    const init: Record<string, string> = {};
    specs.forEach((i) => { init[i.key] = (opts?.preserveInputs && inputs[i.key] !== undefined ? inputs[i.key] : (saved.inputs && saved.inputs[i.key])) ?? i.default ?? ""; });
    setInputs(init);
    restoredRef.current = true;
    loadHistory(c.id);
    return c;
  }

  useEffect(() => {
    let alive = true;
    wsRef.current?.close();
    setCap(null); setOpStates({}); setGlobalError(""); setOpIndex(0); setFieldErrors({});
    restoredRef.current = false;
    (async () => {
      try {
        loadPayloadItems();
        const c = await loadCapability(capabilityId);
        if (!alive) return;
        const saved = loadPersisted();
        const nextOp2 = typeof saved.opIndex === "number" && saved.opIndex < (c.operations?.length || 0) ? saved.opIndex : 0;
        const lastRunIds = (saved.lastRunIds && typeof saved.lastRunIds === 'object') ? saved.lastRunIds : (saved.lastRunId ? { [nextOp2]: saved.lastRunId } : {});
        for (const [k,v] of Object.entries(lastRunIds)) {
          const opIdx = Number(k);
          if (!Number.isFinite(opIdx) || typeof v !== 'string' || !v) continue;
          try {
            const detail = await api.runDetail(v);
            if (!alive) return;
            hydrateFromRun(detail, opIdx);
            if (String(detail.status).toLowerCase() === "running") { subscribe(v, true, opIdx); startPolling(v, opIdx); }
          } catch {}
        }
        setOpIndex(nextOp2);
      } catch (e: any) {
        if (alive) setGlobalError(String(e?.message || e));
      }
    })();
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

  function hydrateFromRun(detail: any, opIdx = opIndex) {
    const d = detail as RunResult;
    const statusStr = String(d.status || "UNKNOWN");
    const normalized = statusStr.toLowerCase();
    const stRaw = String((d as any).stage || "").toLowerCase();
    const terminalOk = ["ok","findings-present"].includes(normalized);
    const terminalBad = ["failed","provider-error","timeout","not-found","usage","cancelled"].includes(normalized);
    const st = terminalOk ? "complete" : (terminalBad ? (stRaw === "failed" || !stRaw ? "failed" : stRaw) : (stRaw || "prepare"));
    const idx = stageIndex(st);
    const processed = String((d as any).processed_text || "");
    const raw = String((d as any).stdout || "");
    const isRunning = normalized === "running";
    setOpStates((prev)=> {
      const base = prev[opIdx] || emptyOp();
      // reconcile stuck provider statuses on terminal states
      const providerStatus = { ...(base.providerStatus || {}) };
      if (!isRunning) {
        for (const [k,v] of Object.entries(providerStatus)) {
          if ((v as any)?.status === "running") {
            providerStatus[k] = { status: terminalOk ? "ok" : "unknown", message: `${k} finished (status reconciled)` };
          }
        }
      }
      const nextOutput = processed || raw || base.liveOutput || "";
      return { ...prev, [opIdx]: { ...base,
        result: d,
        runId: d.run_id,
        status: statusStr.toUpperCase(),
        stage: st,
        lastStageIdx: idx >= 0 ? idx : (st === "failed" && base.lastStageIdx < 0 ? 0 : base.lastStageIdx),
        failureReason: String((d as any).failure_reason || ""),
        commandPreview: String(d.command_preview || ""),
        liveOutput: nextOutput,
        running: isRunning,
        providerStatus,
      }};
    });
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
      setCur({ failureReason: "Run cancelled by user", status: "CANCELLED", stage: "failed", running: false });
      stopPolling();
      await refreshRun(runId, true);
      loadHistory(capabilityId);
    } catch (e: any) {
      setCur({ error: e.message || String(e) });
    }
  }

  async function execute() {
    if (!cap || !op) return;
    if (!validate()) return;
    stopPolling();
    setCur({ providerStatus: {}, running: true, error: "", result: null, status: "RUNNING", stage: "prepare", failureReason: "", liveOutput: "", commandPreview: "", lastStageIdx: 0, runId: null });
    persist({ opIndex, inputs });
    try {
      const body = { capability_id: cap.id, operation_index: op.index, inputs };
      const plan = await api.plan(body);
      setCur({ commandPreview: plan.command_preview || "" });
      const started = await api.run(body);
      const id = started.run_id;
      setCur({ runId: id });
      (() => { const p=loadPersisted(); const ids={...(p.lastRunIds||{})}; ids[String(opIndex)]=id; persist({ opIndex, inputs, lastRunIds: ids }); })();
      subscribe(id, false, opIndex);
      startPolling(id, opIndex);
    } catch (e: any) {
      const msg = String(e?.message || e);
      setCur({ error: msg, status: "FAILED", stage: "failed", failureReason: msg, running: false });
    }
  }

  function subscribe(id: string, restoring: boolean, opIdx = opIndex) {
    wsRef.current?.close();
    if (!restoring) setOpStates((prev)=>({ ...prev, [opIdx]: { ...(prev[opIdx]||emptyOp()), providerStatus: {} } }));
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/api/v1/ws/runs/${encodeURIComponent(id)}`);
    wsRef.current = ws;
    const patchOp = (patch: Partial<OpState> | ((prev: OpState)=>Partial<OpState>)) => {
      setOpStates((prev)=>{ const base = prev[opIdx] || emptyOp(); const p = typeof patch==='function'?patch(base):patch; return { ...prev, [opIdx]: { ...base, ...p } }; });
    };
    ws.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data) as RunEvent;
        if (msg.type === "status") patchOp({ status: String((msg as any).status).toUpperCase() });
        if (msg.type === "stage") {
          const idx = stageIndex((msg as any).stage);
          patchOp((prev)=> ({ stage: (msg as any).stage, lastStageIdx: idx >= 0 ? idx : prev.lastStageIdx, failureReason: (msg as any).stage === 'failed' ? ((msg as any).message || 'Execution failed') : prev.failureReason }));
        }
        const consumeLine = (line: string) => {
          const m = line.match(/^\[([^\]]+)\]\s+(running:|OK|FAILED\b)(.*)$/);
          if (m) {
            const name = m[1].trim();
            const kind = m[2];
            patchOp((prev)=>({ providerStatus: { ...(prev.providerStatus||{}), [name]: { status: kind === "running:" ? "running" : kind === "OK" ? "ok" : "failed", message: line } } }));
            return;
          }
          patchOp((prev)=>({ liveOutput: prev.liveOutput ? prev.liveOutput + "\n" + line : line }));
        };
        if (msg.type === "stdout") consumeLine((msg as any).line);
        if (msg.type === "stderr") consumeLine((msg as any).line);
        if (msg.type === "error") { patchOp({ failureReason: (msg as any).message || "Execution failed" }); }
        if (msg.type === "completed" || msg.type === "error") {
          const st = String((msg as any).status || "").toLowerCase();
          const terminal = ["ok","findings-present","failed","provider-error","timeout","not-found","usage","cancelled"].includes(st) || msg.type === "error";
          if (terminal) {
            ws.close();
            stopPolling();
            await refreshRun(id, true);
            loadHistory(capabilityId);
          } else {
            patchOp({ status: st.toUpperCase() || "RUNNING", running: true });
            startPolling(id, opIdx);
          }
        }
      } catch {}
    };
    ws.onerror = () => {
      if (wsRef.current === ws) startPolling(id, opIdx);
    };
    ws.onclose = async () => {
      if (wsRef.current !== ws) return; // detached because action switched or replaced
      startPolling(id, opIdx);
      await refreshRun(id, false, opIdx);
    };
  }

  async function copyCommand() {
    if (!commandPreview) return;
    try { await navigator.clipboard.writeText(commandPreview); } catch {}
  }

  if (!cap) return <div className="panel"><p className="muted">{error || "LOADING CAPABILITY..."}</p></div>;

  const failed = stage === "failed" || ["FAILED","PROVIDER-ERROR","TIMEOUT","NOT-FOUND","USAGE"].includes(status.toUpperCase());
  const done = !failed && (stage === "complete" || ["OK","FINDINGS-PRESENT"].includes(status.toUpperCase()));
  const activeIdx = failed ? (opStates[opIndex]?.lastStageIdx ?? -1) >= 0 ? (opStates[opIndex]?.lastStageIdx ?? -1) : 0 : (stageIndex(stage) >= 0 ? stageIndex(stage) : (running ? 0 : -1));
  const exitCode = result?.exit_code;
  const showExit = !running && result && !failed && (exitCode === 0 || status === "OK" || status === "FINDINGS-PRESENT");

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="cap-top cap-top-row">
          <span className="cap-top-spacer" aria-hidden="true" />
          <h1 className="cap-title">{cap.label}</h1>
          <button className="btn icon-action reload-cap-btn" title="RELOAD CAPABILITY" aria-label="RELOAD CAPABILITY" onClick={async()=>{ try{ await loadCapability(capabilityId, {preserveInputs:true}); } catch(e:any){ setCur({ error: e.message||String(e) }); } }}>
            <RefreshIcon size={16} />
          </button>
        </div>
        <div className="seg-divider" />
        <div className="badges">
          <span className="badge">RISK {cap.risk}</span>
          <span className="badge">NOISE {cap.noise}</span>
          <span className="badge">{cap.operations.length} OPS</span>
          <span className={`badge ${statusClass(status)}`}>{status}</span>
        </div>
        <div className="cap-meta">{cap.phase.toUpperCase()} / {cap.id}</div>
        <div className="ops ops-center" style={{ marginTop: 14 }}>
          {cap.operations.map((o, i) => (
            <button key={o.index} className={`chip ${i === opIndex ? "active" : ""}`} onClick={() => {
              // detach live stream from previous action to avoid state bleed; running action keeps its own state and can be reattached by selecting it again
              wsRef.current?.close();
              stopPolling();
              setOpIndex(i);
              persist({ opIndex: i });
              const next = (opStates[i] || emptyOp());
              if (next.runId && next.running) { subscribe(next.runId, true, i); startPolling(next.runId, i); }
            }}>
              {o.name.toUpperCase()}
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
              const key = (inp.key || "").toLowerCase();
              const typ = (inp.type || "").toLowerCase();
              const isPayload = typ === "payload" || key === "payload" || key === "payload_path" || key.endsWith("_payload") || key.includes("payload") || key === "binary" || key === "artifact" || key === "script" || key === "shell";
              const current = inputs[inp.key] || "";
              return (
                <label key={inp.key} className={`field ${err ? "invalid" : ""}`}>
                  <span>{inp.key.toUpperCase()}{inp.required ? " *" : ""}</span>
                  {isPayload ? (
                    <>
                      <input
                        list={`payloads-${inp.key}`}
                        value={current}
                        onChange={(e) => {
                          const next = { ...inputs, [inp.key]: e.target.value };
                          setInputs(next); persist({ inputs: next, opIndex });
                          if (fieldErrors[inp.key]) setFieldErrors({ ...fieldErrors, [inp.key]: "" });
                        }}
                        onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); execute(); } }}
                        placeholder={inp.help || "select payload path"}
                      />
                      <datalist id={`payloads-${inp.key}`}>
                        {payloadItems.map((p:any) => (
                          <option key={String(p.name || p.path)} value={String(p.path || "")}>{String(p.name || "")}</option>
                        ))}
                      </datalist>
                    </>
                  ) : (
                    <input
                      value={current}
                      onChange={(e) => {
                        const next = { ...inputs, [inp.key]: e.target.value };
                        setInputs(next); persist({ inputs: next, opIndex });
                        if (fieldErrors[inp.key]) setFieldErrors({ ...fieldErrors, [inp.key]: "" });
                      }}
                      onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); execute(); } }}
                      placeholder={inp.help || inp.key}
                    />
                  )}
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
          {(error || globalError) && <p className="error">{error || globalError}</p>}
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
            {Object.keys(providerStatus).length > 0 && (
              <div className="provider-status-row">
                {Object.entries(providerStatus).map(([name, st]) => (
                  <span key={name} className={`badge provider-badge ${st.status === "ok" ? "good" : st.status === "failed" ? "bad" : "warn"}`} title={st.message}>
                    {name.toUpperCase()} {st.status.toUpperCase()}
                  </span>
                ))}
              </div>
            )}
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
          <button className="btn icon-action" disabled={!result?.run_id} title="REFRESH ARTIFACTS" aria-label="REFRESH ARTIFACTS" onClick={async()=>{ if(!result?.run_id) return; try{ await refreshRun(result.run_id, true); } catch(e:any){ setCur({ error: e.message||String(e) }); } }}>
            <RefreshIcon size={18} />
          </button>
          <div className="seg-title">ARTIFACTS</div>
          <button className="btn icon-action" disabled={!result?.run_id} title="RESUME RUN" aria-label="RESUME RUN" onClick={async()=>{ if(!result?.run_id) return; try{ const r=await api.resumeRun(result.run_id); setCur({ runId: r.run_id, running: true, status: "RUNNING", stage: "prepare" }); startPolling(r.run_id, opIndex); subscribe(r.run_id, false, opIndex); loadHistory(capabilityId); } catch(e:any){ setCur({ error: e.message||String(e) }); } }}>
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
                <button className="icon-plain copy-artifact-btn" onClick={async()=>{ try{ await navigator.clipboard.writeText(p); } catch{} }} title="COPY PATH" aria-label="COPY PATH"><CopySmallIcon size={14} /></button>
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
