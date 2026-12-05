import { useEffect, useState } from "react";
import { api } from "../lib/api";

function statusClass(s: string) {
  const v = String(s || "").toLowerCase();
  if (v === "ok" || v === "findings-present") return "good";
  if (v === "failed" || v === "provider-error" || v === "not-found" || v === "usage" || v === "timeout") return "bad";
  if (v === "running" || v === "queued" || v === "planning") return "warn";
  return "";
}

export function RunDetail({ runId, onBack, originLabel }: { runId: string; onBack: () => void; originLabel: string }) {
  const [run, setRun] = useState<any | null>(null);
  const [mode, setMode] = useState<"processed" | "raw">("processed");
  const [processed, setProcessed] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    setError("");
    api.runDetail(runId).then((d: any) => {
      if (!alive) return;
      setRun(d);
      const p = d?.processed_text || (d?.stdout ? String(d.stdout) : "");
      setProcessed(p);
    }).catch((e) => alive && setError(String(e)));
    return () => { alive = false; };
  }, [runId]);

  if (!run) return <div className="panel"><div className="seg-title" style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}><span>RUN DETAIL</span><button className="btn" onClick={onBack}>BACK</button></div><div className="seg-divider" /><p className="muted">{error || "LOADING RUN..."}</p></div>;

  const stdout = run.stdout || run.raw?.stdout || "";
  const stderr = run.stderr || run.raw?.stderr || "";
  const findings = run.parsed?.findings || [];
  const assets = run.parsed?.assets || [];
  const stats = run.parse_stats || {};

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title" style={{display:'flex',justifyContent:'space-between',alignItems:'center',gap:12}}>
          <span>RUN DETAIL</span>
          <div style={{display:'flex',gap:8,alignItems:'center'}}>
            <span className="muted">{originLabel}</span>
            <button className="btn" onClick={onBack}>BACK</button>
          </div>
        </div>
        <div className="seg-divider" />
        <div className="stats">
          <div className="stat"><span className="label">RUN</span><span className="mono">{run.run_id || runId}</span></div>
          <div className="stat"><span className="label">STATUS</span><span className={statusClass(run.status)}>{String(run.status || "").toUpperCase()}</span></div>
          <div className="stat"><span className="label">STAGE</span><span>{String(run.stage || "").toUpperCase()}</span></div>
          <div className="stat"><span className="label">EXIT</span><span>{run.exit_code ?? ""}</span></div>
          <div className="stat"><span className="label">DURATION</span><span>{run.duration_ms ?? ""} MS</span></div>
          <div className="stat"><span className="label">CAPABILITY</span><span className="mono">{run.capability_id || ""}</span></div>
          <div className="stat"><span className="label">OPERATION</span><span>{run.operation_name || ""}</span></div>
          <div className="stat"><span className="label">PROVIDER</span><span>{run.provider || ""}</span></div>
        </div>
        {run.failure_reason ? <div className="exec-failure" style={{marginTop:12}}>{run.failure_reason}</div> : null}
      </section>

      <section className="panel seg">
        <div className="seg-title">INPUTS</div>
        <div className="seg-divider" />
        <pre className="output">{JSON.stringify(run.inputs || {}, null, 2)}</pre>
      </section>

      <section className="panel seg">
        <div className="seg-title" style={{display:'flex',justifyContent:'space-between',alignItems:'center',gap:12}}>
          <span>OUTPUT</span>
          <div className="btn-row" style={{marginTop:0}}>
            <button className={`btn ${mode === "processed" ? "active" : ""}`} onClick={() => setMode("processed")}>PROCESSED OUTPUT</button>
            <button className={`btn ${mode === "raw" ? "active" : ""}`} onClick={() => setMode("raw")}>RAW OUTPUT</button>
          </div>
        </div>
        <div className="seg-divider" />
        {mode === "processed" ? (
          <textarea className="output-editor" value={processed} onChange={(e) => setProcessed(e.target.value)} spellCheck={false} />
        ) : (
          <pre className="output">{stdout || "NO RAW STDOUT."}{stderr ? `\n\n[STDERR]\n${stderr}` : ""}</pre>
        )}
        <div className="muted" style={{marginTop:8}}>{mode === "processed" ? "Processed output is editable (save endpoint added in next task). Raw output is read-only." : "Raw output is read-only source evidence."}</div>
      </section>

      <section className="panel seg">
        <div className="seg-title">FINDINGS ({stats.findings ?? findings.length})</div>
        <div className="seg-divider" />
        {findings.length === 0 ? <p className="muted">NO FINDINGS.</p> : <pre className="output">{JSON.stringify(findings, null, 2)}</pre>}
      </section>

      <section className="panel seg">
        <div className="seg-title">ASSETS ({stats.assets ?? assets.length})</div>
        <div className="seg-divider" />
        {assets.length === 0 ? <p className="muted">NO ASSETS.</p> : <pre className="output">{JSON.stringify(assets, null, 2)}</pre>}
      </section>
    </div>
  );
}
