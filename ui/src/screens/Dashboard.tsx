import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";

function AvailBar({ pct }: { pct: number }) {
  return <div style={{display:"flex",alignItems:"center",gap:10}}><div style={{flex:1,height:8,border:"1px solid var(--border)"}}><div style={{width:`${Math.max(0,Math.min(100,pct))}%`,height:"100%",background:"var(--accent)"}} /></div><span className="mono">{pct}%</span></div>;
}

export function Dashboard({ onOpenCapability }: { onOpenCapability: (id: string) => void }) {
  const [info, setInfo] = useState<any>(null);
  const [runs, setRuns] = useState<any[]>([]);
  const [providers, setProviders] = useState<any[]>([]);
  const [phaseAvailData, setPhaseAvailData] = useState<any[]>([]);
  useEffect(() => {
    api.systemInfo().then(setInfo).catch(() => {});
    api.runs().then(setRuns).catch(() => {});
    api.getProviders().then(setProviders).catch(() => {});
    api.phaseAvailability().then(setPhaseAvailData).catch(() => {});
  }, []);

  const overall = useMemo(() => {
    if (!providers.length) return 0;
    return Math.round((providers.filter(p=>p.status==="available"||p.status==="installed"||p.status==="already_installed").length / providers.length) * 100);
  }, [providers]);

  const phaseUsage = useMemo(() => {
    const phases = info?.phases || [];
    return phases.map((p:any) => {
      const used = runs.filter((r) => (r.capability_id || "").startsWith(p.id + ".")).length;
      return { ...p, used };
    }).sort((a:any,b:any)=>b.used-a.used);
  }, [info, runs]);

  const phaseAvail = useMemo(() => {
    if (phaseAvailData.length) return [...phaseAvailData].sort((a:any,b:any)=> (b.pct||0)-(a.pct||0));
    const phases = info?.phases || [];
    return phases.map((p:any)=>({ ...p, pct: overall })).sort((a:any,b:any)=>b.pct-a.pct);
  }, [info, overall, phaseAvailData]);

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
          <div className="stat"><span className="label">PROVIDER AVAILABILITY</span><span>{overall}%</span></div>
          <div className="stat"><span className="label">RUNS</span><span>{runs.length}</span></div>
        </div>
      </section>

      <div className="two-col">
        <section className="panel seg">
          <div className="seg-title">PHASE STATUS</div>
          <div className="seg-divider" />
          <table className="table"><thead><tr><th>PHASE</th><th>USAGE</th></tr></thead>
            <tbody>{phaseUsage.map((p:any) => <tr key={p.id}><td>{String(p.name).toUpperCase()}</td><td>{p.used}</td></tr>)}</tbody>
          </table>
        </section>
        <section className="panel seg">
          <div className="seg-title">CAPABILITY COUNT</div>
          <div className="seg-divider" />
          <table className="table"><thead><tr><th>PHASE</th><th>CAPABILITIES</th></tr></thead>
            <tbody>{(info?.phases||[]).map((p:any) => <tr key={p.id}><td>{String(p.name).toUpperCase()}</td><td>{p.capability_count}</td></tr>)}</tbody>
          </table>
        </section>
      </div>

      <section className="panel seg">
        <div className="seg-title">PROVIDER AVAILABILITY</div>
        <div className="seg-divider" />
        <table className="table"><thead><tr><th>PHASE</th><th>AVAILABILITY</th></tr></thead>
          <tbody>{phaseAvail.map((p:any)=><tr key={p.id}><td>{String(p.name).toUpperCase()}</td><td><AvailBar pct={p.pct}/></td></tr>)}</tbody>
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
