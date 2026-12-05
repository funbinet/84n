import { useEffect, useState } from "react";
import { api } from "../lib/api";

function statusClass(s: string) {
  const v = String(s || "").toLowerCase();
  if (v === "ok" || v === "findings-present") return "good";
  if (v === "failed" || v === "provider-error" || v === "not-found" || v === "usage" || v === "timeout") return "bad";
  if (v === "running" || v === "queued" || v === "planning") return "warn";
  return "";
}

export function Jobs({ onOpenCapability, onOpenRun }: { onOpenCapability: (id: string) => void; onOpenRun: (id: string) => void }) {
  const [runs, setRuns] = useState<any[]>([]);
  useEffect(() => { api.runs().then(setRuns).catch(() => {}); }, []);

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title">LOGS</div>
        <div className="seg-divider" />
        {runs.length === 0 ? <p className="muted">NO RUNS YET.</p> : (
          <div className="table-wrap">
          <table className="table"><thead><tr><th>RUN</th><th>CAPABILITY</th><th>OPERATION</th><th>STATUS</th><th>STAGE</th><th>EXIT</th><th>DURATION MS</th></tr></thead>
            <tbody>{runs.map((r) => (
              <tr key={r.id} onClick={() => onOpenRun(r.id)} style={{cursor:"pointer"}}>
                <td className="mono">{r.id}</td>
                <td className="link" onClick={(e) => { e.stopPropagation(); onOpenCapability(r.capability_id); }}>{r.capability_id}</td>
                <td>{r.operation_name}</td>
                <td className={statusClass(r.status)}>{String(r.status || "").toUpperCase()}</td>
                <td>{String(r.stage || "").toUpperCase()}</td>
                <td>{r.exit_code ?? ""}</td>
                <td>{r.duration_ms ?? ""}</td>
              </tr>
            ))}</tbody>
          </table>
          </div>
        )}
      </section>
    </div>
  );
}
