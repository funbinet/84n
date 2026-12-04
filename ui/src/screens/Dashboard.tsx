import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Dashboard({ onOpenCapability }: { onOpenCapability: (id: string) => void }) {
  const [info, setInfo] = useState<any>(null);
  const [runs, setRuns] = useState<any[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    api.systemInfo().then(setInfo).catch((e) => setError(String(e)));
    api.runs().then(setRuns).catch(() => {});
  }, []);
  return (
    <div className="workspace">
      <section className="panel">
        <h1>DASHBOARD</h1>
        <p className="muted">84N OPERATOR CONSOLE</p>
        {error && <p className="error">{error}</p>}
        {info && (
          <div className="stats">
            <div className="stat"><span className="label">VERSION</span><span>{info.version}</span></div>
            <div className="stat"><span className="label">CAPABILITIES</span><span>{info.capability_count}</span></div>
            <div className="stat"><span className="label">PHASES</span><span>{info.phases?.length || 0}</span></div>
            <div className="stat"><span className="label">CATALOG HASH</span><span className="mono">{info.catalog_hash}</span></div>
          </div>
        )}
      </section>
      <section className="panel">
        <h2>RECENT RUNS</h2>
        {runs.length === 0 ? <p className="muted">NO RUNS YET.</p> : (
          <table className="table">
            <thead><tr><th>RUN</th><th>CAPABILITY</th><th>STATUS</th><th>DURATION</th></tr></thead>
            <tbody>
              {runs.slice(0, 20).map((r) => (
                <tr key={r.id} onClick={() => onOpenCapability(r.capability_id)} style={{cursor:"pointer"}}>
                  <td className="mono">{r.id}</td><td>{r.capability_id}</td><td>{r.status}</td><td>{r.duration_ms ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
