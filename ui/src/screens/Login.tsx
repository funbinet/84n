import { useState } from "react";
import { api } from "../lib/api";

export function Login({ onLogin }: { onLogin: (user: any) => void }) {
  const [email, setEmail] = useState("owner@84n.local");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const user = await api.login(email, password);
      onLogin(user);
    } catch (err: any) {
      setError(String(err?.message || "login failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="panel login-panel" onSubmit={submit}>
        <div className="seg-title">84N ACCESS</div>
        <div className="seg-divider" />
        <label className="drop-field">
          <span>EMAIL</span>
          <input value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" />
        </label>
        <label className="drop-field">
          <span>PASSWORD</span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </label>
        {error && <div className="login-error">{error.toUpperCase()}</div>}
        <button className="btn" type="submit" disabled={busy}>{busy ? "AUTHENTICATING..." : "LOGIN"}</button>
      </form>
    </div>
  );
}
