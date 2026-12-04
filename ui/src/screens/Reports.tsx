import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { SaveIcon, EditIcon } from "../components/Icons";

export function Reports() {
  const [reports, setReports] = useState<any[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [content, setContent] = useState("");
  const [original, setOriginal] = useState("");
  const [editing, setEditing] = useState(false);

  async function load() { try { setReports(await api.reports()); } catch {} }
  useEffect(() => { load(); }, []);

  async function openReport(r: any) {
    setSelected(r); setEditing(false);
    try { const c = await api.reportContent(r.id); setContent(c.content || ""); setOriginal(c.content || ""); }
    catch { setContent("{}"); setOriginal("{}"); }
  }

  async function save() {
    if (!selected) return;
    try { await api.saveReportContent(selected.id, content); setOriginal(content); setEditing(false); } catch {}
  }

  const dirty = editing && content !== original;

  return (
    <div className="workspace" style={{height:"calc(100vh - 120px)", minHeight:400}}>
      <section className="panel seg" style={{height:"100%", minHeight:0}}>
        <div className="seg-title">REPORTS</div>
        <div className="seg-divider" />
        <div className="reports-split">
          <div className="reports-list">
            {reports.length === 0 ? <p className="muted">NO REPORTS SAVED YET.</p> : (
              <table className="table"><thead><tr><th>ID</th><th>CAPABILITY</th><th>STATUS</th><th>CREATED</th></tr></thead>
                <tbody>{reports.map((r) => (
                  <tr key={r.id} onClick={()=>openReport(r)} style={{cursor:"pointer"}} className={selected?.id===r.id?"active-row":""}>
                    <td className="mono">{r.id}</td><td>{r.capability_id}</td><td className={r.status==="ok"?"good":"bad"}>{String(r.status).toUpperCase()}</td><td className="mono">{r.created_at}</td>
                  </tr>
                ))}</tbody>
              </table>
            )}
          </div>
          <div className="reports-preview seg">
            <div className="seg-title">PREVIEW</div>
            <div className="seg-divider" />
            <div className="actions" style={{justifyContent:"center", marginTop:0, marginBottom:8}}>
              {!editing && <button className="btn icon-action" onClick={()=>setEditing(true)} disabled={!selected} title="EDIT" aria-label="EDIT"><EditIcon size={16}/></button>}
              {editing && <button className={`btn icon-action ${dirty ? "primary" : ""}`} onClick={save} disabled={!selected} title="SAVE" aria-label="SAVE"><SaveIcon size={16}/></button>}
            </div>
            {!selected ? <p className="muted">SELECT A REPORT.</p> : editing ? (
              <textarea className="report-editor" value={content} onChange={(e)=>setContent(e.target.value)} />
            ) : (
              <pre className="output" style={{flex:1, minHeight:0, maxHeight:"none", overflow:"auto"}}>{content || "NO CONTENT."}</pre>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
