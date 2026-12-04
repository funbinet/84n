import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Providers() {
  const [providers, setProviders] = useState<any[]>([]);
  useEffect(() => { api.providers().then(setProviders).catch(() => {}); }, []);
  return (
    <div className="workspace">
      <section className="panel">
        <h1>Providers / Tools</h1>
        <p className="muted">Tool availability and diagnostics.</p>
        {providers.length === 0 ? <p className="muted">No provider data yet. Probe endpoint will be expanded in later phases.</p> : (
          <table className="table"><thead><tr><th>Name</th><th>Status</th><th>Version</th></tr></thead>
            <tbody>{providers.map((p, i) => <tr key={i}><td>{p.name}</td><td>{p.status}</td><td>{p.version}</td></tr>)}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
