import { useEffect, useState } from "react";
import { api } from "../lib/api";

function statusClass(s: string) {
  const v = String(s || "").toLowerCase();
  if (v === "ok") return "good";
  if (v === "failed" || v === "provider-error" || v === "not-found" || v === "usage") return "bad";
  if (v === "running" || v === "queued" || v === "planning") return "warn";
  return "";
}

export function Jobs({ onOpenCapability, onOpenRun, initialRunId, runOrigin, onBack }: { onOpenCapability: (id: string) => void; onOpenRun?: (id:string)=>void; initialRunId?: string; runOrigin?: any; onBack?: ()=>void }) {
  const [runs, setRuns] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  useEffect(() => { api.runs().then(setRuns).catch(() => {}); }, []);
  async function openRun(id: string) {
    if (onOpenRun) { onOpenRun(id); return; }
    try { setSelected(await api.runDetail(id)); } catch { try { setSelected(await api.runOutput(id)); } catch {} }
  }
  useEffect(() => { if (initialRunId) { (async()=>{ try { setSelected(await api.runDetail(initialRunId)); } catch { try { setSelected(await api.runOutput(initialRunId)); } catch {} } })(); } }, [initialRunId]);
  const sel = selected || {};
  const raw = sel.raw || {};
  const stdout = sel.stdout || raw.stdout || "";
  const stderr = sel.stderr || raw.stderr || "";
  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title" style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}><span>LOGS</span>{onBack && <button className="btn" onClick={onBack}>BACK</button>}</div>
        <div className="seg-divider" />
        {runs.length === 0 ? <p className="muted">NO RUNS YET.</p> : (
          <div className="table-wrap">
          <table className="table"><thead><tr><th>RUN</th><th>CAPABILITY</th><th>OPERATION</th><th>STATUS</th><th>EXIT</th><th>DURATION MS</th></tr></thead>
            <tbody>{runs.map((r) => (
              <tr key={r.id} onClick={() => openRun(r.id)} style={{cursor:"pointer"}}>
                <td className="mono">{r.id}</td><td>{r.capability_id}</td><td>{r.operation_name}</td><td className={statusClass(r.status)}>{String(r.status).toUpperCase()}</td><td>{r.exit_code ?? ""}</td><td>{r.duration_ms ?? ""}</td>
              </tr>
            ))}</tbody>
          </table>
          </div>
        )}
      </section>
      {selected && (
        <section className="panel seg">
          <div className="seg-title">RUN DETAIL</div>
          <div className="seg-divider" />
          <div className="stats">
            <div className="stat"><span className="label">RUN</span><span className="mono">{sel.run_id || sel.run?.id}</span></div>
            <div className="stat"><span className="label">STATUS</span><span className={statusClass(sel.status || sel.run?.status)}>{String(sel.status || sel.run?.status || "").toUpperCase()}</span></div>
            <div className="stat"><span className="label">EXIT</span><span>{sel.exit_code ?? sel.run?.exit_code ?? ""}</span></div>
            <div className="stat"><span className="label">CAPABILITY</span><span className="mono">{sel.capability_id}</span></div>
          </div>
          <h2 style={{marginTop:16}}>INPUTS</h2>
          <pre className="output" style={{marginTop:8}}>{JSON.stringify(sel.inputs || {}, null, 2)}</pre>
          <h2 style={{marginTop:16}}>STDOUT</h2>
          <pre className="output" style={{marginTop:8}}>{stdout || "NO OUTPUT."}</pre>
          <h2 style={{marginTop:16}}>STDERR</h2>
          <pre className="output" style={{marginTop:8}}>{stderr || "NO STDERR."}</pre>
          <h2 style={{marginTop:16}}>FINDINGS</h2>
          <pre className="output" style={{marginTop:8}}>{JSON.stringify(sel.parsed?.findings || [], null, 2)}</pre>
          <h2 style={{marginTop:16}}>ASSETS</h2>
          <pre className="output" style={{marginTop:8}}>{JSON.stringify(sel.parsed?.assets || [], null, 2)}</pre>
        </section>
      )}
    </div>
  );
}
