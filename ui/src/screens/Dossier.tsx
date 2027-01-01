import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Dossier() {
  const [targets, setTargets] = useState<any[]>([]);
  const [selected, setSelected] = useState("");
  const [dossier, setDossier] = useState<any>(null);
  const [name, setName] = useState("");
  const [scope, setScope] = useState('{"domains":[]}');
  const [nodeKind, setNodeKind] = useState("host");
  const [nodeKey, setNodeKey] = useState("");
  const [error, setError] = useState("");

  async function loadTargets() {
    try { setTargets(await api.targets()); } catch (e: any) { setError(String(e.message)); }
  }
  useEffect(() => { loadTargets(); }, []);
  useEffect(() => {
    if (!selected) { setDossier(null); return; }
    api.targetDossier(selected).then(setDossier).catch((e) => setError(String(e.message)));
  }, [selected]);

  async function createTarget(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      let parsed: any = {};
      try { parsed = JSON.parse(scope || "{}"); } catch { parsed = { raw: scope }; }
      const t = await api.createTarget({ name, scope: parsed });
      setName("");
      await loadTargets();
      setSelected(t.id);
    } catch (err: any) { setError(String(err.message)); }
  }

  async function addNode(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || !nodeKey.trim()) return;
    setError("");
    try {
      await api.addGraphNode(selected, { kind: nodeKind, key: nodeKey, label: nodeKey, attrs: {} });
      setNodeKey("");
      const d = await api.targetDossier(selected);
      setDossier(d);
    } catch (err: any) { setError(String(err.message)); }
  }

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title">TARGET DOSSIER</div>
        <div className="seg-divider" />
        <form className="dossier-row" onSubmit={createTarget}>
          <input placeholder="TARGET NAME" value={name} onChange={(e) => setName(e.target.value)} />
          <input placeholder='{"domains":["example.com"]}' value={scope} onChange={(e) => setScope(e.target.value)} />
          <button className="btn" type="submit">CREATE TARGET</button>
        </form>
        {error && <div className="login-error">{error.toUpperCase()}</div>}
        <table className="table">
          <thead><tr><th>TARGET</th><th>STATUS</th><th>CREATED</th></tr></thead>
          <tbody>
            {targets.map((t) => (
              <tr key={t.id} onClick={() => setSelected(t.id)} style={{ cursor: "pointer" }}>
                <td>{t.name}</td><td>{t.status}</td><td>{t.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {selected && (
        <section className="panel seg">
          <div className="seg-title">GRAPH / EVIDENCE</div>
          <div className="seg-divider" />
          <form className="dossier-row" onSubmit={addNode}>
            <select value={nodeKind} onChange={(e) => setNodeKind(e.target.value)}>
              <option value="host">host</option>
              <option value="port">port</option>
              <option value="service">service</option>
              <option value="url">url</option>
              <option value="finding">finding</option>
            </select>
            <input placeholder="NODE KEY" value={nodeKey} onChange={(e) => setNodeKey(e.target.value)} />
            <button className="btn" type="submit">ADD NODE</button>
          </form>
          {dossier && (
            <>
              <div className="stats">
                <div className="stat"><span className="label">NODES</span><span>{dossier.graph?.nodes?.length ?? 0}</span></div>
                <div className="stat"><span className="label">EDGES</span><span>{dossier.graph?.edges?.length ?? 0}</span></div>
                <div className="stat"><span className="label">FINDINGS</span><span>{dossier.findings?.length ?? 0}</span></div>
                <div className="stat"><span className="label">ARTIFACTS</span><span>{dossier.artifacts?.length ?? 0}</span></div>
              </div>
              <pre className="dossier-json">{JSON.stringify(dossier.graph, null, 2)}</pre>
            </>
          )}
        </section>
      )}
    </div>
  );
}
