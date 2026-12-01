import { useEffect, useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { GlitchTitle, SpeedLinesBackground } from "../vfx/components";
import { impactFrame, shake, smearIn } from "../vfx/sakuga";

export default function Login() {
  const { login } = useAuth();
  const nav = useNavigate();
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const card = useRef<HTMLFormElement>(null);
  useEffect(() => {
    smearIn(card.current);
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await login(u, p);
      impactFrame("var(--neon-cyan)");
      nav("/");
    } catch (ex) {
      setErr((ex as Error).message);
      shake(card.current, 12);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="login-wrap">
      <SpeedLinesBackground intensity={1.4} />
      <div className="login-art"><div className="kanji">影</div></div>
      <form ref={card} className="panel login-card" onSubmit={submit}>
        <div className="brand-logo">KAGE//CTI</div>
        <GlitchTitle as="h3" text="Vulnerability Intelligence Platform" />
        <p className="muted" style={{ marginTop: 6 }}>Đăng nhập để tiếp tục — mọi phiên được ghi nhật ký kiểm toán.</p>
        <label className="field mt">Username
          <input autoFocus autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} required />
        </label>
        <label className="field mt">Password
          <input type="password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} required />
        </label>
        {err && <div className="callout danger mt">{err}</div>}
        <button className="btn pink solid mt" style={{ width: "100%", padding: 12 }} disabled={busy}>
          {busy ? "Authenticating…" : "▶ Access System"}
        </button>
      </form>
    </div>
  );
}
