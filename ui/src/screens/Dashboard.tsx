import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";

export function Dashboard({ onOpenCapability }: { onOpenCapability: (id: string) => void }) {
  const [info, setInfo] = useState<any>(null);
  const [runs, setRuns] = useState<any[]>([]);
  const [providers, setProviders] = useState<any[]>([]);
  useEffect(() => {
    api.systemInfo().then(setInfo).catch(() => {});
    api.runs().then(setRuns).catch(() => {});
    api.probeProviders().then(setProviders).catch(() => { api.providers().then(setProviders).catch(() => {}); });
  }, []);

  const phaseHealth = useMemo(() => {
    const phases = info?.phases || [];
    const byPhase: Record<string, { total: number; ok: number }> = {};
    for (const p of phases) byPhase[p.id] = { total: p.capability_count || 0, ok: p.capability_count || 0 };
    // approximate: if providers missing, we can't perfectly map; show provider availability overall
    return phases;
  }, [info, providers]);

  const mostUsed = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const r of runs) { const ph = (r.capability_id || "").split(".")[0] || "unknown"; counts[ph] = (counts[ph] || 0) + 1; }
    return Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0, 6);
  }, [runs]);

  const providerAvail = useMemo(() => {
    const total = providers.length || 0;
    const ok = providers.filter((p) => p.status === "available").length;
    return total ? Math.round((ok / total) * 100) : 0;
  }, [providers]);

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title">DASHBOARD</div>
        <div className="seg-divider" />
        <div className="stats">
          <div className="stat"><span className="label">VERSION</span><span>{info?.version || "-"}</span></div>
          <div className="stat"><span className="label">CAPABILITIES</span><span>{info?.capability_count ?? "-"}</span></div>
          <div className="stat"><span className="label">PHASES</span><span>{info?.phases?.length ?? "-"}</span></div>
          <div className="stat"><span className="label">CATALOG HASH</span><span className="mono">{info?.catalog_hash || "-"}</span></div>
          <div className="stat"><span className="label">PROVIDER AVAILABILITY</span><span>{providerAvail}%</span></div>
          <div className="stat"><span className="label">RUNS</span><span>{runs.length}</span></div>
        </div>
      </section>

      <section className="panel seg">
        <div className="seg-title">PHASE STATUS</div>
        <div className="seg-divider" />
        <table className="table"><thead><tr><th>PHASE</th><th>CAPABILITIES</th><th>USAGE</th></tr></thead>
          <tbody>
            {(info?.phases || []).map((p: any) => {
              const used = runs.filter((r) => (r.capability_id || "").startsWith(p.id + ".")).length;
              return <tr key={p.id}><td>{String(p.name).toUpperCase()}</td><td>{p.capability_count}</td><td>{used}</td></tr>;
            })}
          </tbody>
        </table>
      </section>

      <section className="panel seg">
        <div className="seg-title">RUN LOGS</div>
        <div className="seg-divider" />
        {runs.length === 0 ? <p className="muted">NO RUNS YET.</p> : (
          <table className="table"><thead><tr><th>RUN</th><th>CAPABILITY</th><th>STATUS</th><th>DURATION</th></tr></thead>
            <tbody>{runs.slice(0, 20).map((r) => (
              <tr key={r.id} onClick={() => onOpenCapability(r.capability_id)} style={{cursor:"pointer"}}>
                <td className="mono">{r.id}</td><td>{r.capability_id}</td><td className={r.status==="ok"?"good":r.status==="provider-error"||r.status==="failed"?"bad":""}>{String(r.status).toUpperCase()}</td><td>{r.duration_ms ?? ""}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
