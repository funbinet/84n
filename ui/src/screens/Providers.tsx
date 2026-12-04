import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import { DownloadIcon, SaveIcon, XIcon } from "../components/Icons";

export function Providers() {
  const [providers, setProviders] = useState<any[]>([]);
  const [creds, setCreds] = useState<any[]>([]);
  const [info, setInfo] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [installing, setInstalling] = useState<Record<string, string>>({});
  const [selected, setSelected] = useState<any | null>(null);
  const [form, setForm] = useState({ provider: "", key_name: "API_KEY", value: "" });
  const [msg, setMsg] = useState("");

  async function loadAll() {
    try { setInfo(await api.systemInfo()); } catch {}
    try { const p = await api.probeProviders(); setProviders(p); } catch { try { setProviders(await api.providers()); } catch {} }
    try { setCreds(await api.credentials()); } catch {}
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
      setSelected((s:any) => s && s.name === name ? { ...s, ...r } : s);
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

  const phaseStatus = useMemo(() => {
    const phases = info?.phases || [];
    if (!providers.length) return phases.map((p:any)=>({ ...p, pct: 0 }));
    // rough: we don't have per-provider phase map on frontend; show overall availability per phase count
    const overall = Math.round((providers.filter(p=>p.status==="available").length / providers.length) * 100);
    return phases.map((p:any)=>({ ...p, pct: overall }));
  }, [info, providers]);

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title">PROVIDERS</div>
        <div className="seg-divider" />
        <div className="actions" style={{justifyContent:"center", marginTop:0, marginBottom:12}}>
          <button className="btn icon-action" onClick={probe} disabled={loading} title="PROBE PROVIDERS" aria-label="PROBE"><DownloadIcon size={16} /></button>
        </div>
        {msg && <p className="muted" style={{textAlign:"center"}}>{msg}</p>}
        <table className="table"><thead><tr><th>PROVIDER</th><th>BINARY</th><th>INSTALL</th><th>STATUS</th></tr></thead>
          <tbody>{providers.map((p,i) => {
            const st = installing[p.name] || p.status;
            return (
              <tr key={i} onClick={() => setSelected(p)} style={{cursor:"pointer"}}>
                <td>{p.name}</td>
                <td className="mono">{p.binary || p.name}</td>
                <td><button className="btn icon-action" onClick={(e)=>{e.stopPropagation(); install(p.name);}} title="INSTALL" aria-label="INSTALL"><DownloadIcon size={14} /></button></td>
                <td className={st==="available"||st==="installed"?"good":st==="installing"?"muted":"bad"}>{String(st).toUpperCase()}</td>
              </tr>
            );
          })}</tbody>
        </table>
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
            <tbody>{phaseStatus.map((p:any)=><tr key={p.id}><td>{String(p.name).toUpperCase()}</td><td>{p.pct}%</td></tr>)}</tbody>
          </table>
        </section>
      </div>

      {selected && (
        <div className="search-overlay" onClick={()=>setSelected(null)}>
          <div className="search-modal" style={{maxWidth:640}} onClick={(e)=>e.stopPropagation()}>
            <div className="search-input-wrap" style={{justifyContent:"space-between"}}>
              <strong>{String(selected.name).toUpperCase()}</strong>
              <button className="icon-btn sm" onClick={()=>setSelected(null)} aria-label="CLOSE"><XIcon size={14}/></button>
            </div>
            <div style={{padding:16, display:"grid", gap:10}}>
              <div className="stat"><span className="label">BINARY</span><span className="mono">{selected.binary || selected.name}</span></div>
              <div className="stat"><span className="label">STATUS</span><span className={selected.status==="available"||selected.status==="installed"?"good":"bad"}>{String(installing[selected.name] || selected.status).toUpperCase()}</span></div>
              {selected.log && <><div className="label">LOG</div><pre className="output" style={{maxHeight:200}}>{selected.log}</pre></>}
              <div className="actions" style={{justifyContent:"center"}}>
                <button className="btn icon-action" onClick={()=>install(selected.name)} title="INSTALL/RETRY" aria-label="INSTALL"><DownloadIcon size={16}/></button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
