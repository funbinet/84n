import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function Settings({ theme, onToggleTheme }: { theme: "dark" | "light"; onToggleTheme: () => void }) {
  const [settings, setSettings] = useState<any>(null);
  useEffect(() => { api.settings().then(setSettings).catch(() => {}); }, []);
  return (
    <div className="workspace">
      <section className="panel">
        <h1>Settings</h1>
        <div className="inputs">
          <label className="field"><span>THEME</span><div><button className="btn" onClick={onToggleTheme}>{theme === "dark" ? "Switch to Light" : "Switch to Dark"}</button></div></label>
          <label className="field"><span>AUTOSAVE REPORTS</span><div className="muted">{String(settings?.autosave_reports ?? false)}</div></label>
          <label className="field"><span>BIND</span><div className="mono muted">0.0.0.0:8411</div></label>
          <label className="field"><span>DATA DIR</span><div className="mono muted">/app/data</div></label>
        </div>
      </section>
    </div>
  );
}
