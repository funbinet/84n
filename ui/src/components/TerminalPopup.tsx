import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { wsUrl } from "../lib/api";

type Props = { open: boolean; enabled?: boolean; onClose: () => void };

export function TerminalPopup({ open, enabled = true, onClose }: Props) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const openedRef = useRef(false);
  const [status, setStatus] = useState<"connecting" | "connected" | "disconnected">("connecting");

  function connect() {
    const term = termRef.current;
    if (!term) return;
    try { wsRef.current?.close(); } catch {}
    setStatus("connecting");
    const ws = new WebSocket(wsUrl("/api/v1/ws/terminal"));
    wsRef.current = ws;

    ws.onopen = () => {
      setStatus("connected");
      try { fitRef.current?.fit(); } catch {}
      term.focus();
    };
    ws.onmessage = (ev) => {
      const data = typeof ev.data === "string" ? ev.data : "";
      if (data) term.write(data);
    };
    ws.onclose = () => {
      setStatus("disconnected");
      term.write("\r\n[terminal disconnected]\r\n");
    };
    ws.onerror = () => {};
  }

  useEffect(() => {
    if (openedRef.current) return;
    if (!enabled) return;
    if (!hostRef.current) return;
    openedRef.current = true;

    const term = new Terminal({
      cursorBlink: true,
      fontFamily: "var(--font-ui)",
      fontSize: 13,
      lineHeight: 1.25,
      convertEol: false,
      theme: {
        background: "#0D0D0D",
        foreground: "#F2F1F2",
        cursor: "#F2780C",
        selectionBackground: "#595959",
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(hostRef.current);
    fit.fit();
    term.focus();

    termRef.current = term;
    fitRef.current = fit;

    term.onData((data) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) ws.send(data);
    });

    const onResize = () => { try { fitRef.current?.fit(); } catch {} };
    window.addEventListener("resize", onResize);

    connect();

    return () => {
      window.removeEventListener("resize", onResize);
      try { wsRef.current?.close(); } catch {}
      try { term.dispose(); } catch {}
      wsRef.current = null;
      termRef.current = null;
      fitRef.current = null;
      openedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setTimeout(() => {
      try { fitRef.current?.fit(); } catch {}
      try { termRef.current?.focus(); } catch {}
      try {
        const term = termRef.current;
        if (!term) return;
        const dark = document.documentElement.getAttribute("data-theme") !== "light";
        term.options.theme = dark
          ? { background: "#0D0D0D", foreground: "#F2F1F2", cursor: "#F2780C", selectionBackground: "#595959" }
          : { background: "#F2F1F2", foreground: "#0D0D0D", cursor: "#F2780C", selectionBackground: "#A6A6A6" };
      } catch {}
    }, 30);
  }, [open]);

  return (
    <div className="search-overlay terminal-overlay" style={{ display: open ? "flex" : "none" }} onClick={onClose}>
      <div className="terminal-modal" onClick={(e) => e.stopPropagation()}>
        <div className="terminal-modal-head">
          <div className="terminal-modal-title">TERMINAL</div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            {status !== "connected" && (
              <button className="btn" onClick={() => { const term = termRef.current; if (term) { connect(); } }} title="RECONNECT">RECONNECT</button>
            )}
            <button className="icon-btn sm" onClick={onClose} aria-label="CLOSE" title="CLOSE">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
              </svg>
            </button>
          </div>
        </div>
        <div className="terminal-modal-body">
          {enabled ? <div ref={hostRef} className="terminal-host" /> : <div className="terminal-disabled">TERMINAL IS OWNER-ONLY AND DISABLED BY DEFAULT.</div>}
        </div>
      </div>
    </div>
  );
}
