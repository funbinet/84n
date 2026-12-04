import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import type { CapabilityDetail, OperationSpec, RunEvent, RunResult } from "../lib/types";
import { PlayIcon, SaveIcon } from "../components/Icons";

type Props = { capabilityId: string };

export function CapabilityWorkspace({ capabilityId }: Props) {
  const [cap, setCap] = useState<CapabilityDetail | null>(null);
  const [opIndex, setOpIndex] = useState(0);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [status, setStatus] = useState("IDLE");
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<"raw" | "findings" | "assets">("raw");
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    let alive = true;
    setCap(null); setResult(null); setLogs([]); setStatus("IDLE"); setError(""); setOpIndex(0);
    api.capability(capabilityId).then((c) => {
      if (!alive) return;
      setCap(c);
      const init: Record<string, string> = {};
      c.inputs.forEach((i) => { init[i.key] = i.default || ""; });
      setInputs(init);
    }).catch((e) => alive && setError(String(e)));
    return () => { alive = false; wsRef.current?.close(); };
  }, [capabilityId]);

  const op = useMemo<OperationSpec | null>(() => cap?.operations?.[opIndex] || null, [cap, opIndex]);

  async function execute() {
    if (!cap || !op || running) return;
    setRunning(true); setError(""); setLogs([]); setResult(null); setStatus("PLANNING"); setTab("raw");
    try {
      const body = { capability_id: cap.id, operation_index: op.index, inputs };
      const plan = await api.plan(body);
      setLogs((l) => [...l, `Command: ${plan.command_preview}`]);
      setStatus("QUEUED");
      const started = await api.run(body);
      const runId = started.run_id;
      setLogs((l) => [...l, `Run: ${runId}`]);
      subscribe(runId);
    } catch (e: any) {
      setError(String(e?.message || e));
      setStatus("FAILED");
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
          } catch {}
          setRunning(false);
        }
      } catch {}
    };
    ws.onerror = () => { setRunning(false); };
  }

  async function save(scope: "raw" | "findings" | "assets" | "all") {
    if (!result) return;
    try { await api.saveReport(result.run_id, scope); } catch {}
    let content = "";
    let name = `${result.capability_id}-${result.run_id}`;
    if (scope === "raw") { content = result.stdout || ""; name += ".txt"; }
    else if (scope === "findings") { content = JSON.stringify(result.parsed.findings, null, 2); name += "-findings.json"; }
    else if (scope === "assets") { content = JSON.stringify(result.parsed.assets, null, 2); name += "-assets.json"; }
    else { content = JSON.stringify(result, null, 2); name += ".json"; }
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  if (!cap) return <div className="panel"><p className="muted">{error || "Loading capability..."}</p></div>;

  return (
    <div className="workspace">
      <section className="panel">
        <div className="cap-header">
          <div>
            <h1>{cap.label}</h1>
            <div className="muted mono">{cap.phase} / {cap.id}</div>
            <p className="muted">{cap.summary}</p>
          </div>
          <div className="badges">
            <span className="badge">RISK {cap.risk}</span>
            <span className="badge">NOISE {cap.noise}</span>
            <span className="badge">{cap.operations.length} OPS</span>
            <span className={`badge ${status === "FAILED" || status === "PROVIDER-ERROR" ? "bad" : status === "OK" ? "good" : ""}`}>{status}</span>
          </div>
        </div>
        <div className="ops">
          {cap.operations.map((o, i) => (
            <button key={o.index} className={`chip ${i === opIndex ? "active" : ""}`} onClick={() => setOpIndex(i)}>
              {o.name} · {o.binary}
            </button>
          ))}
        </div>
      </section>

      <section className="panel">
        <h2>01 INPUT PARAMETERS</h2>
        {cap.inputs.length === 0 && <p className="muted">No inputs required.</p>}
        <div className="inputs">
          {cap.inputs.map((inp) => (
            <label key={inp.key} className="field">
              <span>{inp.key.toUpperCase()}{inp.required ? " *" : ""}</span>
              <input value={inputs[inp.key] || ""} onChange={(e) => setInputs({ ...inputs, [inp.key]: e.target.value })} placeholder={inp.help || inp.key} />
            </label>
          ))}
        </div>
        <div className="actions">
          <button className="btn primary icon-action" onClick={execute} disabled={running} title={running ? "RUNNING" : "EXECUTE"} aria-label={running ? "RUNNING" : "EXECUTE"}>
            <PlayIcon size={16} />
          </button>
        </div>
        {error && <p className="error">{error}</p>}
      </section>

      <section className="panel">
        <h2>02 EXECUTION LOG</h2>
        <div className="log">
          {logs.length === 0 ? <div className="muted">No execution log yet.</div> : logs.map((l, i) => <div key={i} className={l.startsWith("ERR:") ? "error" : ""}>{l}</div>)}
        </div>
      </section>

      <section className="panel">
        <div className="output-head">
          <h2>03 OUTPUT</h2>
          <div className="save-menu">
            <button className="btn icon-action" onClick={() => save("raw")} disabled={!result} title="SAVE RAW" aria-label="SAVE RAW"><SaveIcon size={14} /></button>
            <button className="btn icon-action" onClick={() => save("findings")} disabled={!result} title="SAVE FINDINGS" aria-label="SAVE FINDINGS"><SaveIcon size={14} /></button>
            <button className="btn icon-action" onClick={() => save("assets")} disabled={!result} title="SAVE ASSETS" aria-label="SAVE ASSETS"><SaveIcon size={14} /></button>
            <button className="btn icon-action" onClick={() => save("all")} disabled={!result} title="SAVE ALL" aria-label="SAVE ALL"><SaveIcon size={14} /></button>
            {result && <>
              <a className="btn icon-action" href={api.exportRun(result.run_id, "json")} title="EXPORT JSON" aria-label="EXPORT JSON">JSON</a>
              <a className="btn icon-action" href={api.exportRun(result.run_id, "csv")} title="EXPORT CSV" aria-label="EXPORT CSV">CSV</a>
              <a className="btn icon-action" href={api.exportRun(result.run_id, "md")} title="EXPORT MD" aria-label="EXPORT MD">MD</a>
              <a className="btn icon-action" href={api.exportRun(result.run_id, "txt")} title="EXPORT TXT" aria-label="EXPORT TXT">TXT</a>
            </>}
          </div>
        </div>
        <div className="tabs">
          <button className={`tab ${tab === "raw" ? "active" : ""}`} onClick={() => setTab("raw")}>RAW</button>
          <button className={`tab ${tab === "findings" ? "active" : ""}`} onClick={() => setTab("findings")}>FINDINGS ({result?.parse_stats.findings || 0})</button>
          <button className={`tab ${tab === "assets" ? "active" : ""}`} onClick={() => setTab("assets")}>ASSETS ({result?.parse_stats.assets || 0})</button>
        </div>
        <div className="output">
          {tab === "raw" && <pre>{result?.stdout || "No output yet."}</pre>}
          {tab === "findings" && <pre>{JSON.stringify(result?.parsed.findings || [], null, 2)}</pre>}
          {tab === "assets" && <pre>{JSON.stringify(result?.parsed.assets || [], null, 2)}</pre>}
        </div>
      </section>
    </div>
  );
}
