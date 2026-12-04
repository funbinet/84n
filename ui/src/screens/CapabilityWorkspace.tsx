import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import type { CapabilityDetail, OperationSpec, RunEvent, RunResult } from "../lib/types";
import { PlayIcon, SaveIcon } from "../components/Icons";

type Props = { capabilityId: string };

export function CapabilityWorkspace({ capabilityId }: Props) {
  const [cap, setCap] = useState<CapabilityDetail | null>(null);
  const [opIndex, setOpIndex] = useState(0);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [status, setStatus] = useState("IDLE");
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<"raw" | "findings" | "assets" | "json">("raw");
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [progress, setProgress] = useState(0);
  const [runTimeout, setRunTimeout] = useState(60);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    let alive = true;
    setCap(null); setResult(null); setLogs([]); setStatus("IDLE"); setError(""); setOpIndex(0); setFieldErrors({}); setProgress(0); setStartedAt(null);
    api.capability(capabilityId).then((c) => {
      if (!alive) return;
      setCap(c);
      const init: Record<string, string> = {};
      c.inputs.forEach((i) => { init[i.key] = i.default || ""; });
      setInputs(init);
    }).catch((e) => alive && setError(String(e)));
    return () => { alive = false; wsRef.current?.close(); };
  }, [capabilityId]);

  useEffect(() => {
    if (!running || !startedAt) return;
    const t = setInterval(() => {
      const ms = Date.now() - startedAt;
      const pct = Math.min(95, Math.floor((ms / (Math.max(1, runTimeout) * 1000)) * 100));
      setProgress(pct);
    }, 250);
    return () => clearInterval(t);
  }, [running, startedAt, runTimeout]);

  const op = useMemo<OperationSpec | null>(() => cap?.operations?.[opIndex] || null, [cap, opIndex]);

  function validate(): boolean {
    if (!cap) return false;
    const errs: Record<string, string> = {};
    for (const inp of cap.inputs) {
      const v = (inputs[inp.key] || "").trim();
      if (inp.required && !v) {
        errs[inp.key] = `${inp.key.toUpperCase()} INPUT MISSING`;
      } else if (v && inp.type === "number" && Number.isNaN(Number(v))) {
        errs[inp.key] = `${inp.key.toUpperCase()} INVALID - EXPECTED NUMBER`;
      }
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  }

  async function execute() {
    if (!cap || !op || running) return;
    if (!validate()) return;
    const timeout = (op.timeout && op.timeout > 0 ? op.timeout : cap.timeout) || 60;
    setRunTimeout(timeout);
    setRunning(true); setError(""); setLogs([]); setResult(null); setStatus("PLANNING"); setTab("raw");
    setStartedAt(Date.now()); setProgress(2);
    try {
      const body = { capability_id: cap.id, operation_index: op.index, inputs };
      setLogs((l) => [...l, `STARTED: ${new Date().toLocaleTimeString()}`]);
      const plan = await api.plan(body);
      setLogs((l) => [...l, `COMMAND: ${plan.command_preview}`]);
      setStatus("QUEUED");
      const started = await api.run(body);
      const runId = started.run_id;
      setLogs((l) => [...l, `RUN: ${runId}`]);
      subscribe(runId);
    } catch (e: any) {
      setError(String(e?.message || e));
      setStatus("FAILED");
      setProgress(100);
      setLogs((l) => [...l, `ERROR: ${String(e?.message || e)}`, `FINISHED: ${new Date().toLocaleTimeString()}`]);
      setRunning(false);
    }
  }

  function subscribe(runId: string) {
    wsRef.current?.close();
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/api/v1/ws/runs/${encodeURIComponent(runId)}`);
    wsRef.current = ws;
    ws.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data) as RunEvent;
        if (msg.type === "status") setStatus(msg.status.toUpperCase());
        if (msg.type === "stdout") setLogs((l) => [...l, msg.line]);
        if (msg.type === "stderr") setLogs((l) => [...l, `ERR: ${msg.line}`]);
        if (msg.type === "completed" || msg.type === "error") {
          ws.close();
          try {
            const detail = await api.runDetail(runId);
            setResult(detail);
            setStatus(detail.status.toUpperCase());
            if ((detail as any).stderr && !(detail as any).stdout) {
              // keep stderr visible in logs context; raw tab will show stdout
            }
          } catch {}
          setLogs((l) => [...l, `FINISHED: ${new Date().toLocaleTimeString()}`]);
          setProgress(100);
          setRunning(false);
        }
      } catch {}
    };
    ws.onerror = () => { setRunning(false); setProgress(100); };
  }

  const [saveFormat, setSaveFormat] = useState<"json" | "csv">("json");
  const [formatOpen, setFormatOpen] = useState(false);
  async function saveOutput() {
    if (!result) return;
    window.open(api.exportRun(result.run_id, saveFormat), "_blank");
  }

  if (!cap) return <div className="panel"><p className="muted">{error || "LOADING CAPABILITY..."}</p></div>;

  const statusClass = status === "OK" ? "good" : (status === "FAILED" || status === "PROVIDER-ERROR") ? "bad" : (status === "RUNNING" || status === "QUEUED" || status === "PLANNING") ? "warn" : "";

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="cap-top">
          <h1>{cap.label}</h1>
        </div>
        <div className="seg-divider" />
        <div className="badges">
          <span className="badge">RISK {cap.risk}</span>
          <span className="badge">NOISE {cap.noise}</span>
          <span className="badge">{cap.operations.length} OPS</span>
          <span className={`badge ${statusClass}`}>{status}</span>
        </div>
        <div className="cap-meta">{cap.phase.toUpperCase()} / {cap.id}</div>
        <div className="ops" style={{ marginTop: 14 }}>
          {cap.operations.map((o, i) => (
            <button key={o.index} className={`chip ${i === opIndex ? "active" : ""}`} onClick={() => setOpIndex(i)}>
              {o.name.toUpperCase()} · {o.binary}
            </button>
          ))}
        </div>
      </section>

      <div className="two-col">
        <section className="panel seg">
          <div className="seg-title">INPUT PARAMETERS</div>
          <div className="seg-divider" />
          {cap.inputs.length === 0 && <p className="muted">NO INPUTS REQUIRED.</p>}
          <div className="inputs">
            {cap.inputs.map((inp) => {
              const err = fieldErrors[inp.key];
              return (
                <label key={inp.key} className={`field ${err ? "invalid" : ""}`}>
                  <span>{inp.key.toUpperCase()}{inp.required ? " *" : ""}</span>
                  <input
                    value={inputs[inp.key] || ""}
                    onChange={(e) => {
                      setInputs({ ...inputs, [inp.key]: e.target.value });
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
          <div className="log">
            {logs.length === 0 ? <div className="muted">NO EXECUTION LOG YET.</div> : logs.map((l, i) => <div key={i} className={l.startsWith("ERR:") || l.startsWith("ERROR:") ? "error" : ""}>{l}</div>)}
            {result?.stderr && !logs.some((l)=>l.includes(result.stderr)) && <div className="error">ERR: {result.stderr}</div>}
          </div>
          <div className="run-progress">
            <div className="run-progress-bar"><div className="run-progress-fill" style={{ width: `${running ? Math.max(progress, 5) : progress}%` }} /></div>
            <div className="run-progress-meta"><span className="muted">{running ? "RUNNING" : (status === "IDLE" ? "IDLE" : "DONE")}</span><span className="mono">{running ? progress : (result ? 100 : 0)}%</span></div>
          </div>
        </section>
      </div>

      <section className="panel seg">
        <div className="seg-title">OUTPUT</div>
        <div className="seg-divider" />
        <div className="tabs" style={{ justifyContent: "center", marginTop: 0 }}>
          <button className={`tab ${tab === "raw" ? "active" : ""}`} onClick={() => setTab("raw")}>RAW</button>
          <button className={`tab ${tab === "findings" ? "active" : ""}`} onClick={() => setTab("findings")}>FINDINGS ({result?.parse_stats.findings || 0})</button>
          <button className={`tab ${tab === "assets" ? "active" : ""}`} onClick={() => setTab("assets")}>ASSETS ({result?.parse_stats.assets || 0})</button>
          <button className={`tab ${tab === "json" ? "active" : ""}`} onClick={() => setTab("json")}>JSON</button>
        </div>
        <div className="output-head" style={{ justifyContent: "center", marginTop: 12 }}>
          <div className="save-menu" style={{ justifyContent: "center", position: "relative" }}>
            <div style={{ position: "relative" }}>
              <button className="btn" onClick={() => setFormatOpen((v) => !v)} title="FORMAT">{saveFormat.toUpperCase()}</button>
              {formatOpen && (
                <div className="format-menu">
                  {(["json","csv"] as const).map((f) => (
                    <button key={f} className={`btn ${saveFormat===f?"primary":""}`} onClick={() => { setSaveFormat(f); setFormatOpen(false); }}>{f.toUpperCase()}</button>
                  ))}
                </div>
              )}
            </div>
            <button className="btn icon-action" onClick={saveOutput} disabled={!result} title="SAVE OUTPUT" aria-label="SAVE OUTPUT"><SaveIcon size={16} /></button>
          </div>
        </div>
        <div className="output">
          {tab === "raw" && <pre>{result ? [result.stdout, result.stderr ? `\n[STDERR]\n${result.stderr}` : ""].filter(Boolean).join("") || "NO OUTPUT." : "NO OUTPUT YET."}</pre>}
          {tab === "findings" && <pre>{JSON.stringify(result?.parsed.findings || [], null, 2)}</pre>}
          {tab === "assets" && <pre>{JSON.stringify(result?.parsed.assets || [], null, 2)}</pre>}
          {tab === "json" && <pre>{JSON.stringify(result || {}, null, 2)}</pre>}
        </div>
      </section>
    </div>
  );
}
