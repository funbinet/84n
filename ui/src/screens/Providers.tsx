import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import { DownloadIcon, SaveIcon, XIcon, ChevronDown, ChevronRight } from "../components/Icons";

function AvailBar({ pct }: { pct: number }) {
  return <div style={{display:"flex",alignItems:"center",gap:10}}><div style={{flex:1,height:8,border:"1px solid var(--border)",position:"relative"}}><div style={{width:`${Math.max(0,Math.min(100,pct))}%`,height:"100%",background:"var(--accent)"}} /></div><span className="mono">{pct}%</span></div>;
}

export function Providers() {
  const [providers, setProviders] = useState<any[]>([]);
  const [creds, setCreds] = useState<any[]>([]);
  const [info, setInfo] = useState<any>(null);
  const [host, setHost] = useState<any>(null);
  const [phaseAvailData, setPhaseAvailData] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [listOpen, setListOpen] = useState(true);
  const [installing, setInstalling] = useState<Record<string, string>>({});
  const [selected, setSelected] = useState<any | null>(null);
  const [form, setForm] = useState({ provider: "", key_name: "API_KEY", value: "" });
  const [msg, setMsg] = useState("");

  async function loadAll() {
    try { setInfo(await api.systemInfo()); } catch {}
    try { setHost(await api.hostInfo()); } catch {}
    try { setProviders(await api.getProviders()); } catch { try { setProviders(await api.probeProviders()); } catch {} }
    try { setCreds(await api.credentials()); } catch {}
    try { setPhaseAvailData(await api.phaseAvailability()); } catch {}
  }
  useEffect(() => { loadAll(); }, []);

  async function probe() {
    setLoading(true);
    try { setProviders(await api.probeProviders()); } catch (e:any) { setMsg(String(e?.message||e)); }
    setLoading(false);
  }

  async function install(name: string) {
    setInstalling((m) => ({ ...m, [name]: "installing" }));
    try {
      const r = await api.installProvider(name);
      setInstalling((m) => ({ ...m, [name]: r.status || "failed" }));
      await probe();
      setSelected((s:any) => s && s.name === name ? { ...s, ...r, status: r.status, path: r.path, log: r.log } : s);
    } catch (e:any) {
      setInstalling((m) => ({ ...m, [name]: "failed" }));
      setMsg(String(e?.message||e));
    }
  }

  async function saveCred() {
    if (!form.provider || !form.key_name) return;
    try {
      await api.upsertCredential(form);
      setForm({ ...form, value: "" });
      setCreds(await api.credentials());
      setMsg("CREDENTIAL SAVED");
    } catch (e:any) { setMsg(String(e?.message||e)); }
  }

  const overall = useMemo(() => {
    if (!providers.length) return 0;
    return Math.round((providers.filter(p=>p.status==="available" || p.status==="installed" || p.status==="already_installed").length / providers.length) * 100);
  }, [providers]);

  const phaseStatus = useMemo(() => {
    if (phaseAvailData.length) return [...phaseAvailData].sort((a:any,b:any)=> (b.pct||0)-(a.pct||0));
    const phases = info?.phases || [];
    return phases.map((p:any)=>({ ...p, pct: overall })).sort((a:any,b:any)=>b.pct-a.pct);
  }, [info, overall, phaseAvailData]);

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title">PROVIDERS</div>
        <div className="seg-divider" />
        <div className="cap-meta" style={{marginBottom:12}}>{host ? `HOST: ${String(host.os_id||"").toUpperCase()} / PKG: ${String(host.pkg_manager||"").toUpperCase()}` : "HOST MODE"}</div>
        <div className="actions" style={{justifyContent:"center", marginTop:0, marginBottom:12}}>
          <button className="btn icon-action" onClick={() => setListOpen(v=>!v)} title={listOpen?"COLLAPSE":"EXPAND"} aria-label="TOGGLE LIST">
            {listOpen ? <ChevronDown size={16}/> : <ChevronRight size={16}/>}
          </button>
        </div>
        {msg && <p className="muted" style={{textAlign:"center"}}>{msg}</p>}
        {listOpen && (
          <table className="table"><thead><tr><th>PROVIDER</th><th>BINARY</th><th>INSTALL</th><th>STATUS</th></tr></thead>
            <tbody>{providers.map((p,i) => {
              const st = installing[p.name] || p.status;
              return (
                <tr key={i} onClick={() => setSelected(p)} style={{cursor:"pointer"}}>
                  <td>{p.name}</td>
                  <td className="mono">{p.binary || p.name}</td>
                  <td><button className="btn icon-action" onClick={(e)=>{e.stopPropagation(); install(p.name);}} title="INSTALL" aria-label="INSTALL"><DownloadIcon size={14} /></button></td>
                  <td className={st==="available"||st==="installed"||st==="already_installed"?"good":st==="installing"?"muted":"bad"}>{String(st).toUpperCase()}</td>
                </tr>
              );
            })}</tbody>
          </table>
        )}
      </section>

      <div className="two-col">
        <section className="panel seg">
          <div className="seg-title">API KEYS / CREDENTIALS</div>
          <div className="seg-divider" />
          <div className="inputs">
            <label className="field"><span>PROVIDER</span><input value={form.provider} onChange={(e)=>setForm({...form, provider:e.target.value})} placeholder="shodan / censys / github" /></label>
            <label className="field"><span>KEY NAME</span><input value={form.key_name} onChange={(e)=>setForm({...form, key_name:e.target.value})} placeholder="API_KEY" /></label>
            <label className="field"><span>VALUE</span><input type="password" value={form.value} onChange={(e)=>setForm({...form, value:e.target.value})} placeholder="ENTER SECRET" /></label>
            <div className="actions"><button className="btn icon-action" onClick={saveCred} title="SAVE CREDENTIAL" aria-label="SAVE"><SaveIcon size={16} /></button></div>
          </div>
          {creds.length>0 && <table className="table"><thead><tr><th>PROVIDER</th><th>KEY</th><th>CONFIGURED</th></tr></thead><tbody>{creds.map((c,i)=><tr key={i}><td>{c.provider}</td><td className="mono">{c.key_name}</td><td className={c.configured?"good":"bad"}>{c.configured?"YES":"NO"}</td></tr>)}</tbody></table>}
        </section>

        <section className="panel seg">
          <div className="seg-title">PROVIDER STATUS</div>
          <div className="seg-divider" />
          <table className="table"><thead><tr><th>PHASE</th><th>AVAILABILITY</th></tr></thead>
            <tbody>{phaseStatus.map((p:any)=><tr key={p.id}><td>{String(p.name).toUpperCase()}</td><td><AvailBar pct={p.pct}/></td></tr>)}</tbody>
          </table>
        </section>
      </div>

      {selected && (
        <div className="search-overlay" onClick={()=>setSelected(null)}>
          <div className="search-modal" style={{maxWidth:720}} onClick={(e)=>e.stopPropagation()}>
            <div className="search-input-wrap" style={{justifyContent:"space-between"}}>
              <strong>{String(selected.name).toUpperCase()}</strong>
              <button className="icon-btn sm" onClick={()=>setSelected(null)} aria-label="CLOSE"><XIcon size={14}/></button>
            </div>
            <div style={{padding:16, display:"grid", gap:10}}>
              <div className="stat"><span className="label">BINARY</span><span className="mono">{selected.binary || selected.name}</span></div>
              <div className="stat"><span className="label">STATUS</span><span className={(installing[selected.name]||selected.status)==="available"||(installing[selected.name]||selected.status)==="installed"||(installing[selected.name]||selected.status)==="already_installed"?"good":"bad"}>{String(installing[selected.name] || selected.status).toUpperCase()}</span></div>
              <div className="stat"><span className="label">PATH</span><span className={`mono ${selected.path ? "good" : "bad"}`}>{selected.path || "NOT FOUND"}</span></div>
              {selected.method && <div className="stat"><span className="label">METHOD</span><span className="mono">{selected.method}</span></div>}
              {selected.log && <><div className="label">INSTALL LOG</div><pre className="output" style={{maxHeight:220}}>{selected.log}</pre></>}
              <div className="actions" style={{justifyContent:"center"}}>
                <button className="btn icon-action" onClick={()=>install(selected.name)} title="INSTALL / RETRY" aria-label="INSTALL"><DownloadIcon size={16}/></button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
