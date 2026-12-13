import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { CopySmallIcon, DownloadIcon, RefreshIcon } from "../components/Icons";

export function Payloads() {
  const [items, setItems] = useState<any[]>([]);
  const [root, setRoot] = useState("");

  async function load() {
    try {
      const r = await api.payloads();
      setItems(Array.isArray(r?.items) ? r.items : []);
      setRoot(String(r?.root || ""));
    } catch {}
  }

  useEffect(() => { load(); }, []);

  async function copyPath(path: string) {
    try { await navigator.clipboard.writeText(path); } catch {}
  }

  function download(name: string) {
    const a = document.createElement("a");
    a.href = api.payloadDownloadUrl(name);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  return (
    <div className="workspace">
      <section className="panel seg">
        <div className="seg-title-row">
          <button className="btn icon-action" onClick={load} title="REFRESH" aria-label="REFRESH"><RefreshIcon size={16}/></button>
          <div className="seg-title">PAYLOADS</div>
          <span className="cap-top-spacer" aria-hidden="true" />
        </div>
        <div className="seg-divider" />
        <div className="muted mono" style={{marginBottom:8, fontSize:11}}>{root}</div>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>NAME</th><th>CAPABILITY</th><th>CREATED</th><th></th></tr></thead>
            <tbody>
              {items.map((p) => (
                <tr key={p.name || p.id}>
                  <td className="mono" title={p.path || p.name}>{p.name}</td>
                  <td>{p.capability || ""}</td>
                  <td className="mono">{p.created_at || ""}</td>
                  <td style={{width:72, textAlign:"right", whiteSpace:"nowrap"}}>
                    <button className="icon-plain" onClick={() => copyPath(String(p.path || ""))} title="COPY PATH" aria-label="COPY PATH" style={{marginRight:8}}>
                      <CopySmallIcon size={14} />
                    </button>
                    <button className="icon-plain" onClick={() => download(String(p.name || ""))} title="DOWNLOAD" aria-label="DOWNLOAD">
                      <DownloadIcon size={14} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
