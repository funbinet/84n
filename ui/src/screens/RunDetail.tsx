import { useEffect, useState } from "react";
import { api } from "../lib/api";

function statusClass(s: string) {
  const v = String(s || "").toLowerCase();
  if (v === "ok" || v === "findings-present") return "good";
  if (v === "failed" || v === "provider-error" || v === "not-found" || v === "usage" || v === "timeout") return "bad";
  if (v === "running" || v === "queued" || v === "planning") return "warn";
  return "";
}

function downloadText(name: string, text: string) {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}

function shortRunId(id: string) {
  if (!id) return "";
  const m = id.match(/^([^_]+_)(.{5}).*$/);
  if (m) return `${m[1]}${m[2]}...`;
  return id.length > 12 ? id.slice(0, 10) + "..." : id;
}

export function RunDetail({ runId, onBack }: { runId: string; onBack: () => void; originLabel?: string }) {
  const [run, setRun] = useState<any | null>(null);
  const [mode, setMode] = useState<"processed" | "raw">("processed");
  const [processed, setProcessed] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [hovered, setHovered] = useState<"processed" | "raw" | null>(null);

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

  async function saveProcessed() {
    if (!run) return;
    setSaving(true); setError("");
    try { await api.saveRunProcessed(runId, processed); }
    catch (e: any) { setError(String(e?.message || e)); }
    finally { setSaving(false); }
  }

  if (!run) return <div className="panel"><div className="seg-title" style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}><button className="btn" onClick={onBack}>BACK</button><span style={{flex:1,textAlign:'center'}}>RUN DETAIL</span><span style={{width:64}} /></div><div className="seg-divider" /><p className="muted">{error || ""}</p></div>;

  const stdout = run.stdout || run.raw?.stdout || "";
  const stderr = run.stderr || run.raw?.stderr || "";
  const findings = run.parsed?.findings || [];
  const assets = run.parsed?.assets || [];
  const stats = run.parse_stats || {};
  const rawText = `${stdout || ""}${stderr ? `\n\n[STDERR]\n${stderr}` : ""}`;

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title run-detail-head">
          <button className="btn" onClick={onBack}>BACK</button>
          <span className="run-detail-title">RUN DETAIL</span>
          <span className="run-detail-spacer" />
        </div>
        <div className="seg-divider" />
        <div className="stats">
          <div className="stat"><span className="label">RUN</span><span className="mono" title={run.run_id || runId}>{shortRunId(run.run_id || runId)}</span></div>
          <div className="stat"><span className="label">STATUS</span><span className={statusClass(run.status)}>{String(run.status || "").toUpperCase()}</span></div>
          <div className="stat"><span className="label">STAGE</span><span>{String(run.stage || "").toUpperCase()}</span></div>
          <div className="stat"><span className="label">EXIT</span><span>{run.exit_code ?? ""}</span></div>
          <div className="stat"><span className="label">DURATION</span><span>{run.duration_ms ?? ""} MS</span></div>
          <div className="stat"><span className="label">CAPABILITY</span><span className="stat-value">{String(run.capability_id||"").replace(/^recon\./,"").toUpperCase() || ""}</span></div>
          <div className="stat"><span className="label">OPERATION</span><span className="stat-value">{run.operation_name || ""}</span></div>
          <div className="stat"><span className="label">PROVIDER</span><span className="stat-value">{String(run.provider||"").replace(/^recon\//,"").replace(/\.(sh|py)$/,"")}</span></div>
        </div>
        {run.failure_reason ? <div className="exec-failure" style={{marginTop:12}}>{run.failure_reason}</div> : null}
      </section>

      <section className="panel seg">
        <div className="seg-title">INPUTS</div>
        <div className="seg-divider" />
        <pre className="output">{JSON.stringify(run.inputs || {}, null, 2)}</pre>
      </section>

      <section className="panel seg">
        <div className="output-top-row">
          <div className="seg-title output-title-center">OUTPUT</div>
          <div className="output-actions-right">
            <div className="hover-menu-wrap" onMouseEnter={() => setHovered("processed")} onMouseLeave={() => setHovered(null)}>
              <button className={`btn ${mode === "processed" ? "active" : ""}`} onClick={() => setMode("processed")}>PROCESSED OUTPUT</button>
              {hovered === "processed" && (
                <div className="hover-menu">
                  <button className="hover-menu-item" onClick={() => downloadText(`${runId}.processed.txt`, processed)}>DOWNLOAD PROCESSED</button>
                  <button className="hover-menu-item" onClick={saveProcessed} disabled={saving}>{saving ? "SAVING..." : "SAVE PROCESSED"}</button>
                </div>
              )}
            </div>
            <div className="hover-menu-wrap" onMouseEnter={() => setHovered("raw")} onMouseLeave={() => setHovered(null)}>
              <button className={`btn ${mode === "raw" ? "active" : ""}`} onClick={() => setMode("raw")}>RAW OUTPUT</button>
              {hovered === "raw" && (
                <div className="hover-menu">
                  <button className="hover-menu-item" onClick={() => downloadText(`${runId}.raw.txt`, rawText)}>DOWNLOAD RAW</button>
                </div>
              )}
            </div>
          </div>
        </div>
        <div className="seg-divider" />
        {mode === "processed" ? (
          <textarea className="output-editor" value={processed} onChange={(e) => setProcessed(e.target.value)} spellCheck={false} />
        ) : (
          <pre className="output">{rawText || ""}</pre>
        )}
        {error && <div className="error center-error">{error}</div>}
      </section>

      <div className="two-col">
        <section className="panel seg">
          <div className="seg-title">FINDINGS ({stats.findings ?? findings.length})</div>
          <div className="seg-divider" />
          <pre className="output">{JSON.stringify(findings, null, 2)}</pre>
        </section>
        <section className="panel seg">
          <div className="seg-title">ASSETS ({stats.assets ?? assets.length})</div>
          <div className="seg-divider" />
          <pre className="output">{JSON.stringify(assets, null, 2)}</pre>
        </section>
      </div>
    </div>
  );
}
