import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { animate } from "animejs";
import { api, fmtDate } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useDebounced, useInterval } from "../lib/hooks";
import { SpeedLinesBackground } from "../vfx/components";
import { impactFrame, reducedMotion, smearIn } from "../vfx/sakuga";
import { Sev, Status } from "./ui";

const NAV = [
  { to: "/", icon: "◈", label: "Dashboard", jp: "総覧", perm: "dashboard:read" },
  { to: "/vuln", icon: "⚠", label: "Vuln", jp: "脆弱性", perm: "cve:read" },
  { to: "/assets", icon: "▣", label: "Assets", jp: "資産", perm: "asset:read" },
  { to: "/audit", icon: "☰", label: "Audit", jp: "監査", perm: "audit:read" },
  { to: "/settings", icon: "⚙", label: "Settings", jp: "設定", perm: "settings:read" },
];

export default function Layout() {
  const { user, logout, can } = useAuth();
  const navRef = useRef<HTMLElement>(null);
  useEffect(() => {
    smearIn(navRef.current?.querySelectorAll("a"), { from: "left" });
  }, []);
  return (
    <div className="app">
      <SpeedLinesBackground intensity={0.6} />
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo">KAGE//CTI</div>
          <div className="brand-sub">Vuln Intelligence</div>
        </div>
        <nav className="nav" ref={navRef}>
          {NAV.filter((n) => can(n.perm)).map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === "/"}>
              <span className="nav-icon">{n.icon}</span>
              {n.label}
              <span className="jp">{n.jp}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div style={{ color: "var(--text)", fontWeight: 700 }}>{user?.full_name || user?.username}</div>
          <div style={{ fontSize: 12 }}>{user?.roles.join(", ")}</div>
          <button className="btn sm pink mt" onClick={() => { impactFrame(); logout(); }}>Logout</button>
        </div>
      </aside>
      <div className="main">
        <header className="header">
          <GlobalSearch />
          <div className="grow" />
          <Notifications />
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

function GlobalSearch() {
  const [q, setQ] = useState("");
  const [res, setRes] = useState<any>(null);
  const [open, setOpen] = useState(false);
  const dq = useDebounced(q, 300);
  const nav = useNavigate();
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (dq.trim().length < 2) return setRes(null);
    api.get("/search", { q: dq.trim() }).then(setRes).catch(() => setRes(null));
  }, [dq]);
  useEffect(() => {
    const h = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);
  const go = (path: string) => {
    setOpen(false);
    setQ("");
    nav(path);
  };
  const empty = res && !res.cves.length && !res.assets.length && !res.cases.length;
  return (
    <div className="search" ref={box}>
      <span className="icon">⌕</span>
      <input placeholder="Tìm CVE, sản phẩm, hostname, IP…  (vd: CVE-2025-, openssl, 10.0.0.5)" value={q}
        onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)} />
      {open && res && (
        <div className="search-results">
          {empty && <div className="empty">Không có kết quả</div>}
          {res.cves.length > 0 && (
            <div className="search-group">
              <h6>CVE</h6>
              {res.cves.map((c: any) => (
                <a key={c.cve_id} className="search-item" onClick={() => go(`/vuln?cve=${c.cve_id}`)}>
                  <b>{c.cve_id}</b> <Sev s={c.severity} /> <small>{c.title || c.description}</small>
                </a>
              ))}
            </div>
          )}
          {res.cases.length > 0 && (
            <div className="search-group">
              <h6>Affected cases</h6>
              {res.cases.map((c: any) => (
                <a key={c.id} className="search-item" onClick={() => go(`/vuln?tab=affected&case=${c.id}`)}>
                  <b>{c.cve_id}</b> <Status s={c.status} />
                </a>
              ))}
            </div>
          )}
          {res.assets.length > 0 && (
            <div className="search-group">
              <h6>Assets</h6>
              {res.assets.map((a: any) => (
                <a key={a.asset_id} className="search-item" onClick={() => go(`/assets?asset=${a.asset_id}`)}>
                  <b>{a.asset_id}</b> <span className="muted">{a.hostname} {a.ip}</span>
                  <small>{a.product} {a.version}</small>
                </a>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function Notifications() {
  const [data, setData] = useState<{ unread: number; items: any[] }>({ unread: 0, items: [] });
  const [open, setOpen] = useState(false);
  const bell = useRef<HTMLButtonElement>(null);
  const prev = useRef(0);
  const nav = useNavigate();
  const load = () =>
    api.get("/notifications", { limit: 30 }).then((d) => {
      if (d.unread > prev.current && prev.current !== 0 && !reducedMotion())
        animate(bell.current!, { rotate: [0, -25, 25, -15, 15, 0], duration: 700, ease: "outQuad" });
      prev.current = d.unread || 0.0001;
      setData(d);
    }).catch(() => {});
  useEffect(() => {
    load();
  }, []);
  useInterval(load, 30000);
  const markAll = async () => {
    await api.post("/notifications/read", null);
    load();
  };
  return (
    <>
      <button ref={bell} className="bell" onClick={() => setOpen(!open)} aria-label="Notifications">
        🔔{data.unread > 0 && <span className="dot">{data.unread > 99 ? "99+" : data.unread}</span>}
      </button>
      {open && (
        <div className="notif-panel">
          <div className="flex between" style={{ padding: "10px 14px", borderBottom: "1px solid var(--line)" }}>
            <b className="pink">THÔNG BÁO</b>
            <button className="btn sm ghost" onClick={markAll}>Đánh dấu đã đọc</button>
          </div>
          {data.items.length === 0 && <div className="empty">Chưa có thông báo</div>}
          {data.items.map((n) => (
            <div key={n.id} className={`notif ${n.read ? "" : "unread"}`}
              onClick={async () => {
                await api.post("/notifications/read", [n.id]);
                setOpen(false);
                load();
                if (n.link) nav(n.link);
              }}>
              <div><b>{n.title}</b></div>
              <div className="muted" style={{ fontSize: 13 }}>{n.message}</div>
              <small>{n.kind} · {fmtDate(n.created_at)}</small>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
