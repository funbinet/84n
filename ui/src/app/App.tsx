import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { CapabilitySummary, PhaseSummary } from "../lib/types";
import { Dashboard } from "../screens/Dashboard";
import { CapabilityWorkspace } from "../screens/CapabilityWorkspace";
import { Reports } from "../screens/Reports";
import { Settings } from "../screens/Settings";
import { Providers } from "../screens/Providers";
import { Jobs } from "../screens/Jobs";

type Screen = "dashboard" | "capability" | "reports" | "providers" | "jobs" | "settings";

export function App() {
  const [theme, setTheme] = useState<"dark" | "light">(() => (localStorage.getItem("84n-theme") === "light" ? "light" : "dark"));
  const [screen, setScreen] = useState<Screen>("dashboard");
  const [phases, setPhases] = useState<PhaseSummary[]>([]);
  const [caps, setCaps] = useState<CapabilitySummary[]>([]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({ recon: true });
  const [selectedCap, setSelectedCap] = useState<string>("");

  useEffect(() => { document.documentElement.setAttribute("data-theme", theme); localStorage.setItem("84n-theme", theme); }, [theme]);
  useEffect(() => { api.phases().then(setPhases).catch(() => {}); api.capabilities().then(setCaps).catch(() => {}); }, []);

  const logo = theme === "dark" ? "/84n-white.png" : "/84n-black.png";
  const capsByPhase = phases.map((p) => ({ ...p, items: caps.filter((c) => c.phase === p.id) }));

  function openCapability(id: string) { setSelectedCap(id); setScreen("capability"); }

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <img src={logo} alt="84N" className="logo" />
          <div>
            <div className="title">84N</div>
            <div className="subtitle">Security Operations Framework</div>
          </div>
        </div>
        <div className="header-actions">
          <button className="btn" onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} title="Toggle theme">
            {theme === "dark" ? "Light" : "Dark"}
          </button>
          <button className="btn" onClick={() => setScreen("settings")} title="Settings">Settings</button>
        </div>
      </header>

      <div className="shell">
        <aside className="sidebar">
          <div className={`nav-item ${screen === "dashboard" ? "active" : ""}`} onClick={() => setScreen("dashboard")}>Dashboard</div>
          <div className="nav-section">PHASES</div>
          {capsByPhase.map((p) => (
            <div key={p.id}>
              <div className="nav-item phase" onClick={() => setExpanded((e) => ({ ...e, [p.id]: !e[p.id] }))}>
                <span>{expanded[p.id] ? "▾" : "▸"} {p.name}</span>
                <span className="count">{p.capability_count}</span>
              </div>
              {expanded[p.id] && p.items.map((c) => (
                <div key={c.id} className={`nav-item cap ${selectedCap === c.id && screen === "capability" ? "active" : ""}`} onClick={() => openCapability(c.id)}>
                  {c.label}
                </div>
              ))}
            </div>
          ))}
          <div className="nav-section">SYSTEM</div>
          <div className={`nav-item ${screen === "reports" ? "active" : ""}`} onClick={() => setScreen("reports")}>Reports</div>
          <div className={`nav-item ${screen === "providers" ? "active" : ""}`} onClick={() => setScreen("providers")}>Providers</div>
          <div className={`nav-item ${screen === "jobs" ? "active" : ""}`} onClick={() => setScreen("jobs")}>Jobs</div>
          <div className={`nav-item ${screen === "settings" ? "active" : ""}`} onClick={() => setScreen("settings")}>Settings</div>
        </aside>

        <main className="main">
          {screen === "dashboard" && <Dashboard onOpenCapability={openCapability} />}
          {screen === "capability" && selectedCap && <CapabilityWorkspace capabilityId={selectedCap} />}
          {screen === "capability" && !selectedCap && <div className="panel"><p className="muted">Select a capability from the sidebar.</p></div>}
          {screen === "reports" && <Reports />}
          {screen === "providers" && <Providers />}
          {screen === "jobs" && <Jobs onOpenCapability={openCapability} />}
          {screen === "settings" && <Settings theme={theme} onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} />}
        </main>
      </div>
    </div>
  );
}
