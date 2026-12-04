import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Jobs({ onOpenCapability }: { onOpenCapability: (id: string) => void }) {
  const [runs, setRuns] = useState<any[]>([]);
  useEffect(() => { api.runs().then(setRuns).catch(() => {}); }, []);
  return (
    <div className="workspace">
      <section className="panel">
        <h1>Jobs / History</h1>
        {runs.length === 0 ? <p className="muted">No runs yet.</p> : (
          <table className="table"><thead><tr><th>Run</th><th>Capability</th><th>Operation</th><th>Status</th><th>Exit</th><th>Duration ms</th></tr></thead>
            <tbody>{runs.map((r) => (
              <tr key={r.id} onClick={() => onOpenCapability(r.capability_id)} style={{cursor:"pointer"}}>
                <td className="mono">{r.id}</td><td>{r.capability_id}</td><td>{r.operation_name}</td><td>{r.status}</td><td>{r.exit_code ?? ""}</td><td>{r.duration_ms ?? ""}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
