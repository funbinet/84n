import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { DownloadIcon, SaveIcon } from "../components/Icons";

export function Providers() {
  const [providers, setProviders] = useState<any[]>([]);
  const [creds, setCreds] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState({ provider: "", key_name: "API_KEY", value: "" });
  const [msg, setMsg] = useState("");

  async function load() {
    try { setProviders(await api.providers()); } catch {}
    try { setCreds(await api.credentials()); } catch {}
  }
  useEffect(() => { load(); }, []);

  async function probe() {
    setLoading(true); setMsg("");
    try { const p = await api.probeProviders(); setProviders(p); setMsg("PROBE COMPLETE"); }
    catch (e: any) { setMsg(String(e?.message || e)); }
    setLoading(false);
  }

  async function saveCred() {
    if (!form.provider || !form.key_name) return;
    setMsg("");
    try {
      await api.upsertCredential(form);
      setForm({ ...form, value: "" });
      setMsg("CREDENTIAL SAVED");
      setCreds(await api.credentials());
    } catch (e: any) { setMsg(String(e?.message || e)); }
  }

  return (
    <div className="workspace">
      <section className="panel">
        <div className="output-head">
          <div>
            <h1>PROVIDERS / TOOLS</h1>
            <p className="muted">TOOL AVAILABILITY, INSTALL STATUS, AND CREDENTIALS.</p>
          </div>
          <button className="btn icon-action" onClick={probe} disabled={loading} title="PROBE PROVIDERS" aria-label="PROBE PROVIDERS"><DownloadIcon size={16} /></button>
        </div>
        {msg && <p className="muted">{msg}</p>}
        {providers.length === 0 ? <p className="muted">NO PROVIDER DATA YET. RUN PROBE.</p> : (
          <table className="table"><thead><tr><th>PROVIDER</th><th>BINARY</th><th>STATUS</th></tr></thead>
            <tbody>{providers.slice(0, 200).map((p, i) => <tr key={i}><td>{p.name}</td><td className="mono">{p.binary || p.name}</td><td className={p.status === "available" ? "good" : "bad"}>{String(p.status).toUpperCase()}</td></tr>)}</tbody>
          </table>
        )}
      </section>

      <section className="panel">
        <h2>API KEYS / CREDENTIALS</h2>
        <p className="muted">PERSIST API KEYS FOR PROVIDERS THAT REQUIRE THEM. VALUES ARE STORED LOCALLY IN 84N DATA.</p>
        <div className="inputs" style={{ maxWidth: 720 }}>
          <label className="field"><span>PROVIDER</span><input value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value })} placeholder="shodan / censys / github" /></label>
          <label className="field"><span>KEY NAME</span><input value={form.key_name} onChange={(e) => setForm({ ...form, key_name: e.target.value })} placeholder="API_KEY" /></label>
          <label className="field"><span>VALUE</span><input type="password" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} placeholder="ENTER SECRET" /></label>
          <div className="actions"><button className="btn icon-action" onClick={saveCred} title="SAVE CREDENTIAL" aria-label="SAVE CREDENTIAL"><SaveIcon size={16} /></button></div>
        </div>
        {creds.length > 0 && (
          <table className="table"><thead><tr><th>PROVIDER</th><th>KEY</th><th>CONFIGURED</th><th>UPDATED</th></tr></thead>
            <tbody>{creds.map((c, i) => <tr key={i}><td>{c.provider}</td><td className="mono">{c.key_name}</td><td className={c.configured ? "good" : "bad"}>{c.configured ? "YES" : "NO"}</td><td className="mono">{c.updated_at}</td></tr>)}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
