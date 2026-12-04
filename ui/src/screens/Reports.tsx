import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Reports() {
  const [reports, setReports] = useState<any[]>([]);
  useEffect(() => { api.reports().then(setReports).catch(() => {}); }, []);
  return (
    <div className="workspace">
      <section className="panel">
        <h1>Reports</h1>
        <p className="muted">Saved execution reports and exports.</p>
        {reports.length === 0 ? <p className="muted">No reports saved yet.</p> : (
          <table className="table"><thead><tr><th>ID</th><th>Capability</th><th>Status</th><th>Created</th></tr></thead>
            <tbody>{reports.map((r) => <tr key={r.id}><td className="mono">{r.id}</td><td>{r.capability_id}</td><td>{r.status}</td><td>{r.created_at}</td></tr>)}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
