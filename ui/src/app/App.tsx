import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import type { CapabilitySummary, PhaseSummary } from "../lib/types";
import { Dashboard } from "../screens/Dashboard";
import { CapabilityWorkspace } from "../screens/CapabilityWorkspace";
import { Reports } from "../screens/Reports";
import { Payloads } from "../screens/Payloads";
import { Providers } from "../screens/Providers";
import { Jobs } from "../screens/Jobs";
import { RunDetail } from "../screens/RunDetail";
import { GearIcon, SearchIcon, DashboardIcon, ReportsIcon, ProvidersIcon, JobsIcon, CollapseIcon, ExpandIcon, ChevronDown, ChevronRight, XIcon, ReconIcon, SurfaceIcon, VulnIcon, ExploitIcon, PayloadIcon, EscalationIcon, CredsIcon, LateralIcon, PersistenceIcon, WirelessIcon, CtfIcon, CapabilityIcon, iconForCapability, EyeIcon } from "../components/Icons";
import { TerminalPopup } from "../components/TerminalPopup";
import { Login } from "../screens/Login";
import { Dossier } from "../screens/Dossier";

function TerminalIcon({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polyline points="4 17 10 11 4 5" />
      <line x1="12" y1="19" x2="20" y2="19" />
    </svg>
  );
}

type Screen = "dashboard" | "capability" | "reports" | "payloads" | "providers" | "jobs" | "run" | "dossier";
type RunOrigin = { type: "jobs" } | { type: "capability"; capabilityId: string } | null;
type FontChoice = "jetbrains" | "iosevka" | "cascadia";

const FONT_STACKS: Record<FontChoice, string> = {
  jetbrains: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
  iosevka: '"Iosevka", "JetBrains Mono", ui-monospace, monospace',
  cascadia: '"Cascadia Code", "JetBrains Mono", ui-monospace, monospace',
};

const UI_STATE_KEY = "84n.ui.state";
function loadUiState() {
  try { return JSON.parse(localStorage.getItem(UI_STATE_KEY) || "{}"); } catch { return {}; }
}

export function App() {
  const [authUser, setAuthUser] = useState<any>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [dossierFlag, setDossierFlag] = useState<boolean>(() => {
    const envFlag = (import.meta as any).env?.VITE_V2_DOSSIER_UI === "true";
    return envFlag || localStorage.getItem("84n.dossier") === "1";
  });
  useEffect(() => {
    const onUnauth = () => { api.logout().catch(() => {}); setAuthUser(null); };
    window.addEventListener("84n:unauthorized", onUnauth);
    if (api.hasToken()) {
      api.me().then((u) => setAuthUser(u)).catch(() => setAuthUser(null)).finally(() => setAuthChecking(false));
    } else setAuthChecking(false);
    return () => window.removeEventListener("84n:unauthorized", onUnauth);
  }, []);
  const init = loadUiState();
  const [theme, setTheme] = useState<"dark" | "light">(() => (localStorage.getItem("84n-theme") === "light" ? "light" : "dark"));
  const [font, setFont] = useState<FontChoice>(() => {
    const v = localStorage.getItem("84n-font") as FontChoice;
    return (["jetbrains","iosevka","cascadia"] as string[]).includes(v) ? v : "jetbrains";
  });
  const [screen, setScreen] = useState<Screen>(() => (["dashboard","capability","reports","payloads","providers","jobs","run","dossier"].includes(init.screen) ? init.screen : "dashboard"));
  const [phases, setPhases] = useState<PhaseSummary[]>([]);
  const [caps, setCaps] = useState<CapabilitySummary[]>([]);
  const [providers, setProviders] = useState<any[]>([]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [selectedCap, setSelectedCap] = useState<string>(() => typeof init.selectedCap === "string" ? init.selectedCap : "");
  const [selectedRunId, setSelectedRunId] = useState<string>(() => typeof init.selectedRunId === "string" ? init.selectedRunId : "");
  const [runOrigin, setRunOrigin] = useState<RunOrigin>(() => (init.runOrigin && typeof init.runOrigin === "object") ? init.runOrigin : null);
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    const v = localStorage.getItem("84n-sidebar-collapsed");
    return v === null ? true : v === "1";
  });
  const [gearOpen, setGearOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [settings, setSettings] = useState<any>({ theme_mode: "dark", autosave_reports: false, report_dir: "" });
  const [showSudo, setShowSudo] = useState(false);
  const [sudoDirty, setSudoDirty] = useState(false);
  const gearRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const phaseRefs = useRef<Record<string, HTMLDivElement | null>>({});

  useEffect(() => { document.documentElement.setAttribute("data-theme", theme); localStorage.setItem("84n-theme", theme); }, [theme]);
  useEffect(() => { document.documentElement.style.setProperty("--font-ui", FONT_STACKS[font]); localStorage.setItem("84n-font", font); }, [font]);
  useEffect(() => { localStorage.setItem("84n-sidebar-collapsed", collapsed ? "1" : "0"); }, [collapsed]);
  useEffect(() => { localStorage.setItem(UI_STATE_KEY, JSON.stringify({ screen, selectedCap, selectedRunId, runOrigin })); }, [screen, selectedCap, selectedRunId, runOrigin]);
  useEffect(() => { api.phases().then(setPhases).catch(() => {}); api.capabilities().then(setCaps).catch(() => {}); api.settings().then(setSettings).catch(() => {}); api.getProviders().then(setProviders).catch(() => {}); }, []);
  useEffect(() => {
    const onDoc = (e: MouseEvent) => { if (gearRef.current && !gearRef.current.contains(e.target as Node)) setGearOpen(false); };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);
  useEffect(() => { if (searchOpen) setTimeout(() => searchRef.current?.focus(), 0); }, [searchOpen]);

  const logo = theme === "dark" ? "/84n-white.png" : "/84n-black.png";
  const PHASE_ORDER = ["recon","surface","vulnerability","payload","exploitation","escalation","credentials","lateral","persistence","wireless","ctf"];
  const phaseIconMap: Record<string, any> = {
    recon: ReconIcon, surface: SurfaceIcon, vulnerability: VulnIcon, exploitation: ExploitIcon, payload: PayloadIcon,
    escalation: EscalationIcon, credentials: CredsIcon, lateral: LateralIcon, persistence: PersistenceIcon, wireless: WirelessIcon, ctf: CtfIcon,
  };
  const orderedPhases = [...phases].sort((a,b) => {
    const ai = PHASE_ORDER.indexOf(a.id); const bi = PHASE_ORDER.indexOf(b.id);
    return (ai === -1 ? 999 : ai) - (bi === -1 ? 999 : bi);
  });
  const capsByPhase = orderedPhases.map((p) => ({ ...p, items: caps.filter((c) => c.phase === p.id) }));

  const searchResults = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return [];
    const out: { kind: string; label: string; sub: string; action: () => void }[] = [];
    for (const c of caps) {
      const bins = (c.binaries || []).join(" ");
      const hay = `${c.id} ${c.label} ${c.summary} ${c.phase} ${bins}`.toLowerCase();
      if (hay.includes(q)) {
        const matchedBin = (c.binaries || []).find((b) => b.toLowerCase().includes(q));
        out.push({ kind: matchedBin ? "CAPABILITY / TOOL" : "CAPABILITY", label: c.label, sub: `${c.phase} / ${c.id}${matchedBin ? ` / ${matchedBin}` : ""}`, action: () => openCapability(c.id) });
      }
    }
    for (const p of phases) {
      if (p.name.toLowerCase().includes(q) || p.id.includes(q)) out.push({ kind: "PHASE", label: p.name.toUpperCase(), sub: `${p.capability_count} CAPABILITIES`, action: () => { setCollapsed(false); setExpanded({ [p.id]: true }); setSearchOpen(false); setTimeout(()=>phaseRefs.current[p.id]?.scrollIntoView({block:'start',behavior:'smooth'}),60); } });
    }
    for (const pr of providers) {
      const hay = `${pr.name || ""} ${pr.binary || ""} ${pr.status || ""}`.toLowerCase();
      if (hay.includes(q)) out.push({ kind: "PROVIDER", label: String(pr.name || pr.binary || "").toUpperCase(), sub: `${String(pr.status || "unknown").toUpperCase()}${pr.path ? ` / ${pr.path}` : ""}`, action: () => { setScreen("providers"); setSearchOpen(false); setSearch(""); } });
    }
    const seen = new Set<string>();
    return out.filter((r) => { const k = r.kind+"|"+r.label+"|"+r.sub; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 30);
  }, [search, caps, phases, providers]);

  function openCapability(id: string) { setSelectedCap(id); setScreen("capability"); setSearchOpen(false); setSearch(""); setCollapsed(true); }

  function openPhase(id: string) {
    if (collapsed) {
      setCollapsed(false);
      setExpanded({ [id]: true });
      setTimeout(() => phaseRefs.current[id]?.scrollIntoView({ block: "start", behavior: "smooth" }), 60);
      return;
    }
    setExpanded((prev) => (prev[id] ? {} : { [id]: true }));
  }

  function toggleSidebar() {
    setCollapsed((v) => {
      const next = !v;
      if (next) setExpanded({});
      return next;
    });
  }
  async function patchSetting(key: string, value: any) {
    const next = { ...settings, [key]: value };
    setSettings(next);
    try { await api.patchSettings({ [key]: value }); } catch {}
  }

  if (authChecking) return <div className="login-wrap"><div className="panel login-panel">CHECKING SESSION...</div></div>;
  if (!authUser) return <Login onLogin={(u) => { setAuthUser(u); }} />;

  return (
    <div className={`app ${collapsed ? "sidebar-collapsed" : ""}`}>
      <header className="header">
        <div className="brand-area">
          <button className="icon-btn mobile-menu-btn" onClick={toggleSidebar} aria-label="MENU" title="MENU">
            {collapsed ? <ExpandIcon size={18} /> : <CollapseIcon size={18} />}
          </button>
          <div className="brand" onClick={() => { setScreen("dashboard"); setCollapsed(true); }} role="button" tabIndex={0}>
            <img src={logo} alt="84N" className="logo" />
          </div>
        </div>

        <div className="header-center">
          <button className="search-trigger" onClick={() => setSearchOpen(true)} aria-label="SEARCH">
            <SearchIcon size={16} />
            <span>SEARCH CAPABILITIES, ACTIONS, PROVIDERS</span>
          </button>
        </div>

        <div className="header-actions" ref={gearRef}>
          {authUser?.role === "owner" && (
            <button className={`icon-btn ${terminalOpen ? "active" : ""}`} onClick={() => setTerminalOpen((v) => !v)} aria-label="TERMINAL" title="TERMINAL">
              <TerminalIcon size={18} />
            </button>
          )}
          <button className={`icon-btn ${gearOpen ? "active" : ""}`} onClick={() => setGearOpen((v) => !v)} aria-label="SETTINGS" title="SETTINGS">
            <GearIcon size={18} />
          </button>
          {gearOpen && (
            <div className="dropdown">
              <div className="drop-section">SESSION</div>
              <div className="drop-row"><span>{String(authUser?.email || "").toUpperCase()} / {String(authUser?.role || "").toUpperCase()}</span></div>
              <div className="drop-row">
                <span>DOSSIER UI</span>
                <button className="toggle-btn" onClick={() => { const v = !dossierFlag; setDossierFlag(v); localStorage.setItem("84n.dossier", v ? "1" : "0"); }}>{dossierFlag ? "ON" : "OFF"}</button>
              </div>
              <div className="drop-row">
                <span>LOGOUT</span>
                <button className="toggle-btn" onClick={async () => { await api.logout(); setAuthUser(null); setScreen("dashboard"); }}>SIGN OUT</button>
              </div>
              <div className="drop-section">APPEARANCE</div>
              <div className="drop-row">
                <span>THEME</span>
                <button className="toggle-btn" onClick={() => { const t = theme === "dark" ? "light" : "dark"; setTheme(t); patchSetting("theme_mode", t); }}>{theme === "dark" ? "LIGHT" : "DARK"}</button>
              </div>
              <div className="drop-row">
                <span>AUTOSAVE REPORTS</span>
                <button className="toggle-btn" onClick={() => patchSetting("autosave_reports", !settings.autosave_reports)}>{settings.autosave_reports ? "ON" : "OFF"}</button>
              </div>
              <div className="drop-section">FONT</div>
              <div className="font-row">
                {(["jetbrains", "iosevka", "cascadia"] as FontChoice[]).map((f) => (
                  <button key={f} className={`font-btn ${font === f ? "active" : ""}`} onClick={() => setFont(f)}>{f === "jetbrains" ? "JETBRAINS" : f === "iosevka" ? "IOSEVKA" : "CASCADIA"}</button>
                ))}
              </div>
              <div className="drop-section">PATHS</div>
              <label className="drop-field">
                <span>REPORTS PATH</span>
                <input value={settings.report_dir || ""} placeholder="./data/reports" onChange={(e) => setSettings({ ...settings, report_dir: e.target.value })} onBlur={(e) => patchSetting("report_dir", e.target.value)} />
              </label>
              <label className="drop-field">
                <span>BIND</span>
                <input value={settings.bind || "127.0.0.1:8411"} onChange={(e) => setSettings({ ...settings, bind: e.target.value })} onBlur={(e) => patchSetting("bind", e.target.value)} />
              </label>
              <div className="drop-section">HOST</div>
              <div className="font-row">
                {([["auto","AUTO"],["arch","ARCH"],["debian","DEBIAN"]] as const).map(([v,l]) => (
                  <button key={v} className={`font-btn ${(settings.host_os || "auto") === v ? "active" : ""}`} onClick={() => { setSettings({ ...settings, host_os: v }); patchSetting("host_os", v); }}>{l}</button>
                ))}
              </div>
              <div className="drop-section">SUDO</div>
              <div className="drop-row">
                <span>USE SUDO</span>
                <div style={{display:'flex',gap:8,alignItems:'center'}}>
                  <button className="toggle-btn" onClick={() => patchSetting("sudo_enabled", !settings.sudo_enabled)}>{settings.sudo_enabled ? "ON" : "OFF"}</button>
                  {sudoDirty && <button className="toggle-btn" onClick={async () => { if (settings.sudo_password) { await patchSetting("sudo_password", settings.sudo_password); setSudoDirty(false); } }}>SAVE</button>}
                </div>
              </div>
              <label className="drop-field">
                <span>SUDO PASSWORD</span>
                <div className="password-wrap">
                  <input type={showSudo ? "text" : "password"} value={settings.sudo_password || ""} placeholder={settings.sudo_password_set ? "********" : ""} onChange={(e) => { setSettings({ ...settings, sudo_password: e.target.value }); setSudoDirty(true); }} onBlur={async (e) => { if (e.target.value) { await patchSetting("sudo_password", e.target.value); setSudoDirty(false); } }} />
                  <button type="button" className="icon-btn sm eye-btn" aria-label="SHOW PASSWORD" onMouseDown={() => setShowSudo(true)} onMouseUp={() => setShowSudo(false)} onMouseLeave={() => setShowSudo(false)} onTouchStart={() => setShowSudo(true)} onTouchEnd={() => setShowSudo(false)}><EyeIcon size={16} /></button>
                </div>
              </label>
            </div>
          )}
        </div>
      </header>

      {searchOpen && (
        <div className="search-overlay" onClick={() => setSearchOpen(false)}>
          <div className="search-modal" onClick={(e) => e.stopPropagation()}>
            <div className="search-input-wrap">
              <SearchIcon size={16} />
              <input ref={searchRef} value={search} onChange={(e) => setSearch(e.target.value)} placeholder="SEARCH CAPABILITIES, OPERATIONS, PROVIDERS..." />
              <button className="icon-btn sm" onClick={() => setSearchOpen(false)} aria-label="CLOSE"><XIcon size={14} /></button>
            </div>
            <div className="search-results">
              {search.trim() === "" && <div className="search-empty">TYPE TO SEARCH</div>}
              {search.trim() !== "" && searchResults.length === 0 && <div className="search-empty">NO RESULTS</div>}
              {searchResults.map((r, i) => (
                <button key={i} className="search-item" onClick={r.action}>
                  <span className="search-kind">{r.kind}</span>
                  <span className="search-label">{r.label}</span>
                  <span className="search-sub">{r.sub}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      <TerminalPopup open={terminalOpen} enabled={authUser?.role === "owner"} onClose={() => setTerminalOpen(false)} />

      <div className="shell">
        {!collapsed && <div className="sidebar-overlay" onClick={() => setCollapsed(true)} />}
        <aside className="sidebar">
          <div className="side-top">
            <button className={`side-item ${screen === "dashboard" ? "active" : ""}`} onClick={() => { setScreen("dashboard"); setCollapsed(true); }} title="DASHBOARD">
              <DashboardIcon size={18} /><span className="side-label">DASHBOARD</span>
            </button>
            {dossierFlag && (
              <button className={`side-item ${screen === "dossier" ? "active" : ""}`} onClick={() => { setScreen("dossier"); setCollapsed(true); }} title="DOSSIER">
                <CapabilityIcon size={18} /><span className="side-label">DOSSIER</span>
              </button>
            )}
          </div>

          <div className="side-mid">
                        {capsByPhase.map((p) => (
              <div key={p.id} className="phase-group" ref={(el) => { phaseRefs.current[p.id] = el; }}>
                <button className={`side-item phase ${expanded[p.id] ? "expanded" : ""} ${p.items.some(c=>c.id===selectedCap) ? "active" : ""}`} onClick={() => openPhase(p.id)} title={p.name.toUpperCase()}>
                  <span className="phase-icon">{(() => { const I = phaseIconMap[p.id] || CapabilityIcon; return <I size={16} />; })()}</span>
                  <span className="phase-chevron">{expanded[p.id] ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</span>
                  <span className="side-label">{p.name.toUpperCase()}</span>
                  <span className="count">{p.capability_count}</span>
                </button>
                {expanded[p.id] && !collapsed && p.items.map((c) => (
                  <button key={c.id} className={`side-item cap ${selectedCap === c.id && screen === "capability" ? "active" : ""}`} onClick={() => openCapability(c.id)} title={c.label}>
                    <span className="cap-icon">{(() => { const I = iconForCapability(c.id, c.label); return <I size={14} />; })()}</span>
                    <span className="side-label">{c.label}</span>
                  </button>
                ))}
              </div>
            ))}
          </div>

          <div className="side-bottom">
                        <button className={`side-item ${screen === "reports" ? "active" : ""}`} onClick={() => { setScreen("reports"); setCollapsed(true); }} title="REPORTS"><ReportsIcon size={18} /><span className="side-label">REPORTS</span></button>
                        <button className={`side-item ${screen === "payloads" ? "active" : ""}`} onClick={() => { setScreen("payloads"); setCollapsed(true); }} title="PAYLOADS"><PayloadIcon size={18} /><span className="side-label">PAYLOADS</span></button>
            <button className={`side-item ${screen === "providers" ? "active" : ""}`} onClick={() => { setScreen("providers"); setCollapsed(true); }} title="PROVIDERS"><ProvidersIcon size={18} /><span className="side-label">PROVIDERS</span></button>
            <button className={`side-item ${screen === "jobs" ? "active" : ""}`} onClick={() => { setScreen("jobs"); setCollapsed(true); }} title="LOGS"><JobsIcon size={18} /><span className="side-label">LOGS</span></button>
            <div className="side-collapse">
              <button className="icon-btn collapse-btn" onClick={toggleSidebar} aria-label={collapsed ? "EXPAND SIDEBAR" : "COLLAPSE SIDEBAR"} title={collapsed ? "EXPAND" : "COLLAPSE"}>
                {collapsed ? <ExpandIcon size={18} /> : <CollapseIcon size={18} />}
              </button>
            </div>
          </div>
        </aside>

        <main className="main">
          {screen === "dashboard" && <Dashboard onOpenCapability={openCapability} />}
          {selectedCap && (
            <div style={{ display: screen === "capability" ? "block" : "none" }}>
              <CapabilityWorkspace capabilityId={selectedCap} onOpenRun={(id) => { setSelectedRunId(id); setRunOrigin({ type: "capability", capabilityId: selectedCap }); setScreen("run"); }} />
            </div>
          )}
          {screen === "capability" && !selectedCap && <div className="panel"><p className="muted">SELECT A CAPABILITY FROM THE SIDEBAR.</p></div>}
          {screen === "dossier" && <Dossier />}
          {screen === "reports" && <Reports />}
          {screen === "payloads" && <Payloads />}
          {screen === "providers" && <Providers />}
          {screen === "jobs" && <Jobs onOpenCapability={openCapability} onOpenRun={(id) => { setSelectedRunId(id); setRunOrigin({ type: "jobs" }); setScreen("run"); }} />}
          {screen === "run" && selectedRunId && <RunDetail runId={selectedRunId} onBack={() => {
            if (runOrigin?.type === "capability") { setSelectedCap(runOrigin.capabilityId); setScreen("capability"); }
            else { setScreen("jobs"); }
          }} />}
        </main>
      </div>
    </div>
  );
}
