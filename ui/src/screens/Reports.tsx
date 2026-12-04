import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Reports() {
  const [reports, setReports] = useState<any[]>([]);
  useEffect(() => { api.reports().then(setReports).catch(() => {}); }, []);
  return (
    <div className="workspace">
      <section className="panel">
        <h1>REPORTS</h1>
        <p className="muted">SAVED EXECUTION REPORTS AND EXPORTS.</p>
        {reports.length === 0 ? <p className="muted">NO REPORTS SAVED YET.</p> : (
          <table className="table"><thead><tr><th>ID</th><th>CAPABILITY</th><th>STATUS</th><th>CREATED</th></tr></thead>
            <tbody>{reports.map((r) => <tr key={r.id}><td className="mono">{r.id}</td><td>{r.capability_id}</td><td>{r.status}</td><td>{r.created_at}</td></tr>)}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
