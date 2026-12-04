import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Jobs({ onOpenCapability }: { onOpenCapability: (id: string) => void }) {
  const [runs, setRuns] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  useEffect(() => { api.runs().then(setRuns).catch(() => {}); }, []);
  async function openRun(id: string) {
    try { setSelected(await api.runDetail(id)); } catch { try { setSelected(await api.runOutput(id)); } catch {} }
  }
  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title">LOGS</div>
        <div className="seg-divider" />
        {runs.length === 0 ? <p className="muted">NO RUNS YET.</p> : (
          <table className="table"><thead><tr><th>RUN</th><th>CAPABILITY</th><th>OPERATION</th><th>STATUS</th><th>EXIT</th><th>DURATION MS</th></tr></thead>
            <tbody>{runs.map((r) => (
              <tr key={r.id} onClick={() => openRun(r.id)} style={{cursor:"pointer"}}>
                <td className="mono">{r.id}</td><td>{r.capability_id}</td><td>{r.operation_name}</td><td className={r.status==="ok"?"good":r.status==="provider-error"||r.status==="failed"?"bad":""}>{String(r.status).toUpperCase()}</td><td>{r.exit_code ?? ""}</td><td>{r.duration_ms ?? ""}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>
      {selected && (
        <section className="panel seg">
          <div className="seg-title">RUN DETAIL</div>
          <div className="seg-divider" />
          <div className="stats">
            <div className="stat"><span className="label">RUN</span><span className="mono">{selected.run_id || selected.run?.id}</span></div>
            <div className="stat"><span className="label">STATUS</span><span>{String(selected.status || selected.run?.status || "").toUpperCase()}</span></div>
            <div className="stat"><span className="label">EXIT</span><span>{selected.exit_code ?? selected.run?.exit_code ?? ""}</span></div>
            <div className="stat"><span className="label">CAPABILITY</span><span className="mono">{selected.capability_id}</span></div>
          </div>
          <h2 style={{marginTop:16}}>INPUTS</h2>
          <pre className="output" style={{marginTop:8}}>{JSON.stringify(selected.inputs || {}, null, 2)}</pre>
          <h2 style={{marginTop:16}}>STDOUT</h2>
          <pre className="output" style={{marginTop:8}}>{selected.stdout || selected.raw?.stdout || "NO OUTPUT."}</pre>
          <h2 style={{marginTop:16}}>FINDINGS</h2>
          <pre className="output" style={{marginTop:8}}>{JSON.stringify(selected.parsed?.findings || [], null, 2)}</pre>
          <h2 style={{marginTop:16}}>ASSETS</h2>
          <pre className="output" style={{marginTop:8}}>{JSON.stringify(selected.parsed?.assets || [], null, 2)}</pre>
        </section>
      )}
    </div>
  );
}
