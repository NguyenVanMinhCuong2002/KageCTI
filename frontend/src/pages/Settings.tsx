import { useEffect, useState } from "react";
import { Loading, Modal, Status, useToast } from "../components/ui";
import { api, fmtDate } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useFetch } from "../lib/hooks";
import { GlitchTitle, PanelStage } from "../vfx/components";
import { speedBurst } from "../vfx/sakuga";

const TABS = [
  ["users", "Users", "user:manage"], ["roles", "Roles & Permissions", "user:manage"], ["sources", "CTI Sources", "settings:read"],
  ["telegram", "Telegram", "settings:read"], ["apikeys", "API Keys", "user:manage"], ["ai", "AI Agent", "settings:read"],
  ["risk", "Risk Scoring", "settings:read"], ["notifications", "Notifications", "settings:read"], ["scheduler", "Scheduler", "settings:read"],
] as const;

export default function Settings() {
  const { can } = useAuth();
  const tabs = TABS.filter(([, , p]) => can(p));
  const [tab, setTab] = useState<string>(tabs[0]?.[0] ?? "sources");
  const all = useFetch(() => api.get("/settings"), []);
  return (
    <div>
      <div className="page-head"><div><div className="sub">設定 · Platform configuration</div><GlitchTitle text="Settings" /></div></div>
      <div className="tabs" style={{ flexWrap: "wrap" }}>
        {tabs.map(([k, label]) => <button key={k} className={`tab ${tab === k ? "active" : ""}`} onClick={() => setTab(k)}>{label}</button>)}
      </div>
      <PanelStage deps={[tab]}>
        <div className="panel">
          {tab === "users" && <Users />}
          {tab === "roles" && <Roles />}
          {tab === "apikeys" && <ApiKeys />}
          {!["users", "roles", "apikeys"].includes(tab) && (!all.data ? <Loading /> : (
            <>
              {tab === "sources" && <Sources cfg={all.data.cti_sources} state={all.data.sync_state} env={all.data.env} onSaved={all.reload} />}
              {tab === "telegram" && <Telegram cfg={all.data.telegram} onSaved={all.reload} />}
              {tab === "ai" && <AiAgent cfg={all.data.ai_agent} env={all.data.env} onSaved={all.reload} />}
              {tab === "risk" && <Risk cfg={all.data.risk_scoring} onSaved={all.reload} />}
              {tab === "notifications" && <Notif cfg={all.data.notifications} onSaved={all.reload} />}
              {tab === "scheduler" && <Scheduler cfg={all.data.scheduler} onSaved={all.reload} />}
            </>
          ))}
        </div>
      </PanelStage>
    </div>
  );
}

function useSave(key: string, onSaved: () => void) {
  const toast = useToast();
  return async (value: any, el?: HTMLElement | null) => {
    try {
      await api.put(`/settings/${key}`, value);
      speedBurst(el ?? null, "var(--neon-green)");
      toast("Đã lưu cấu hình");
      onSaved();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
}

function SaveBtn({ onClick }: { onClick: (el: HTMLElement) => void }) {
  const { can } = useAuth();
  return can("settings:write") ? <button className="btn pink mt" onClick={(e) => onClick(e.currentTarget)}>Lưu cấu hình</button> : null;
}

function Toggle({ label, value, onChange }: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  return <label className="check"><input type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked)} />{label}</label>;
}

function Num({ label, value, onChange, step = 1 }: { label: string; value: number; onChange: (v: number) => void; step?: number }) {
  return <label className="field">{label}<input type="number" step={step} value={value} onChange={(e) => onChange(Number(e.target.value))} /></label>;
}

// ---------- Users ----------
function Users() {
  const toast = useToast();
  const { data, reload } = useFetch(() => api.get("/users"), []);
  const roles = useFetch(() => api.get("/roles"), []);
  const [edit, setEdit] = useState<any | null>(null);
  const save = async () => {
    try {
      const body = { full_name: edit.full_name, email: edit.email || null, roles: edit.roles, active: edit.active, ...(edit.password ? { password: edit.password } : {}) };
      if (edit.id) await api.patch(`/users/${edit.id}`, body);
      else await api.post("/users", { ...body, username: edit.username, password: edit.password });
      toast("Đã lưu người dùng");
      setEdit(null);
      reload();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <>
      <div className="flex between"><h3>User Management</h3><button className="btn pink" onClick={() => setEdit({ username: "", roles: ["viewer"], active: true })}>+ Người dùng</button></div>
      <table className="data">
        <thead><tr><th>Username</th><th>Họ tên</th><th>Email</th><th>Roles</th><th>Trạng thái</th><th>Đăng nhập gần nhất</th></tr></thead>
        <tbody>{data?.map((u: any) => (
          <tr key={u.id} onClick={() => setEdit({ ...u, password: "" })}>
            <td><b>{u.username}</b></td><td>{u.full_name}</td><td>{u.email}</td><td>{u.roles.join(", ")}</td>
            <td><span className={`badge ${u.active ? "ok" : "muted"}`}>{u.active ? "active" : "disabled"}</span></td><td>{fmtDate(u.last_login)}</td>
          </tr>))}</tbody>
      </table>
      {edit && (
        <Modal title={edit.id ? `Sửa ${edit.username}` : "Tạo người dùng"} onClose={() => setEdit(null)}>
          <div className="form-grid">
            <label className="field">Username<input value={edit.username} disabled={!!edit.id} onChange={(e) => setEdit({ ...edit, username: e.target.value })} /></label>
            <label className="field">Họ tên<input value={edit.full_name ?? ""} onChange={(e) => setEdit({ ...edit, full_name: e.target.value })} /></label>
            <label className="field">Email<input value={edit.email ?? ""} onChange={(e) => setEdit({ ...edit, email: e.target.value })} /></label>
            <label className="field">{edit.id ? "Đặt lại mật khẩu" : "Mật khẩu *"}<input type="password" value={edit.password ?? ""} onChange={(e) => setEdit({ ...edit, password: e.target.value })} /></label>
          </div>
          <div className="mt flex wrap">
            {roles.data?.roles.map((r: any) => (
              <Toggle key={r.name} label={r.name} value={edit.roles.includes(r.name)}
                onChange={(v) => setEdit({ ...edit, roles: v ? [...edit.roles, r.name] : edit.roles.filter((x: string) => x !== r.name) })} />
            ))}
          </div>
          <div className="mt"><Toggle label="Active" value={edit.active} onChange={(v) => setEdit({ ...edit, active: v })} /></div>
          <button className="btn pink mt" onClick={save}>Lưu</button>
        </Modal>
      )}
    </>
  );
}

// ---------- Roles ----------
function Roles() {
  const toast = useToast();
  const { data, reload } = useFetch(() => api.get("/roles"), []);
  const [edit, setEdit] = useState<any | null>(null);
  if (!data) return <Loading />;
  const perms = Object.entries(data.permissions as Record<string, string>);
  const save = async () => {
    try {
      await api.put("/roles", { name: edit.name, description: edit.description, permissions: edit.permissions });
      toast("Đã lưu role");
      setEdit(null);
      reload();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <>
      <div className="flex between"><h3>Roles and Permissions</h3><button className="btn pink" onClick={() => setEdit({ name: "", description: "", permissions: [] })}>+ Role</button></div>
      <table className="data">
        <thead><tr><th>Role</th><th>Mô tả</th><th>Quyền</th></tr></thead>
        <tbody>{data.roles.map((r: any) => (
          <tr key={r.name} onClick={() => r.name !== "admin" && setEdit({ ...r })}>
            <td><b>{r.name}</b> {r.builtin && <span className="badge muted">built-in</span>}</td><td>{r.description}</td>
            <td style={{ fontSize: 12 }} className="mono">{r.permissions.join(", ")}</td>
          </tr>))}</tbody>
      </table>
      {edit && (
        <Modal title={edit.name ? `Role: ${edit.name}` : "Tạo role"} onClose={() => setEdit(null)}>
          <label className="field">Tên<input value={edit.name} disabled={!!edit.builtin} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></label>
          <label className="field mt">Mô tả<input value={edit.description ?? ""} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></label>
          <div className="mt" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
            {perms.map(([p, d]) => (
              <Toggle key={p} label={`${p} — ${d}`} value={edit.permissions.includes(p)}
                onChange={(v) => setEdit({ ...edit, permissions: v ? [...edit.permissions, p] : edit.permissions.filter((x: string) => x !== p) })} />
            ))}
          </div>
          <div className="btn-row mt">
            <button className="btn pink" onClick={save}>Lưu</button>
            {edit.name && !edit.builtin && <button className="btn ghost" onClick={async () => {
              try { await api.del(`/roles/${edit.name}`); setEdit(null); reload(); } catch (e) { toast((e as Error).message, "error"); }
            }}>Xoá role</button>}
          </div>
        </Modal>
      )}
    </>
  );
}

// ---------- API keys ----------
function ApiKeys() {
  const toast = useToast();
  const { data, reload } = useFetch(() => api.get("/me/api-keys"), []);
  const [name, setName] = useState("");
  const [created, setCreated] = useState<string | null>(null);
  return (
    <>
      <h3>API Keys</h3>
      <p className="muted">Dùng header <code>X-API-Key</code> để truy cập REST API (quyền theo role của bạn). Khóa chỉ hiển thị một lần và được lưu dưới dạng hash.</p>
      <div className="flex">
        <input placeholder="Tên khóa (vd: SIEM integration)" value={name} onChange={(e) => setName(e.target.value)} />
        <button className="btn pink" disabled={name.length < 2} onClick={async () => {
          try { const r = await api.post("/me/api-keys", { name }); setCreated(r.key); setName(""); reload(); } catch (e) { toast((e as Error).message, "error"); }
        }}>Tạo khóa</button>
      </div>
      {created && <div className="callout warn mt">Sao chép ngay, khóa sẽ không hiển thị lại: <code style={{ userSelect: "all" }}>{created}</code></div>}
      <table className="data mt">
        <thead><tr><th>Tên</th><th>Prefix</th><th>Tạo lúc</th><th>Dùng gần nhất</th><th /></tr></thead>
        <tbody>{data?.map((k: any) => (
          <tr key={k.id} style={{ cursor: "default" }}><td>{k.name}</td><td className="mono">{k.prefix}…</td><td>{fmtDate(k.created_at)}</td><td>{fmtDate(k.last_used)}</td>
            <td><button className="btn sm pink" onClick={async () => { await api.del(`/me/api-keys/${k.id}`); reload(); }}>Thu hồi</button></td></tr>))}</tbody>
      </table>
    </>
  );
}

// ---------- CTI sources ----------
function Sources({ cfg, state, env, onSaved }: { cfg: any; state: any; env: any; onSaved: () => void }) {
  const [c, setC] = useState(cfg);
  const save = useSave("cti_sources", onSaved);
  const toast = useToast();
  const { can } = useAuth();
  useEffect(() => setC(cfg), [cfg]);
  const run = async (job: string) => {
    try { await api.post(`/settings/jobs/${job}/run`); toast(`Đã đưa ${job} vào hàng đợi`); } catch (e) { toast((e as Error).message, "error"); }
  };
  const stateKey: Record<string, string> = { cisa_kev: "cisa_kev" };
  const jobOf: Record<string, string> = { nvd: "collect_nvd", cve_program: "collect_cve_program", cisa_kev: "collect_kev", epss: "collect_epss",
    osv: "collect_osv", ghsa: "collect_ghsa", vendor_feeds: "collect_vendor_feeds", telegram: "collect_telegram" };
  return (
    <>
      <h3>CTI Sources</h3>
      <p className="muted">Khóa API nguồn (NVD_API_KEY, GITHUB_TOKEN) cấu hình qua biến môi trường: NVD {env.NVD_API_KEY ? "✓" : "✗"} · GitHub {env.GITHUB_TOKEN ? "✓" : "✗"}</p>
      <table className="data">
        <thead><tr><th>Nguồn</th><th>Bật</th><th>Lần chạy gần nhất</th><th>Trạng thái đồng bộ</th><th /></tr></thead>
        <tbody>{Object.entries(c).map(([k, v]: any) => (
          <tr key={k} style={{ cursor: "default" }}>
            <td><b>{v.label}</b><div className="muted mono" style={{ fontSize: 11 }}>{k}</div></td>
            <td><input type="checkbox" checked={v.enabled} onChange={(e) => setC({ ...c, [k]: { ...v, enabled: e.target.checked } })} /></td>
            <td>{fmtDate(state[stateKey[k] ?? k]?.last_run)}</td>
            <td className="mono" style={{ fontSize: 11 }}>{JSON.stringify(Object.fromEntries(Object.entries(state[stateKey[k] ?? k] ?? {}).filter(([x]) => x !== "last_run"))).slice(0, 120)}</td>
            <td>{can("settings:write") && <button className="btn sm cyan" onClick={() => run(jobOf[k])}>Chạy ngay</button>}</td>
          </tr>))}</tbody>
      </table>
      <div className="section">
        <h4>Vendor Security Advisory feeds (RSS/Atom)</h4>
        {c.vendor_feeds.feeds.map((f: any, i: number) => (
          <div key={i} className="flex" style={{ marginBottom: 6 }}>
            <input style={{ width: 200 }} value={f.name} onChange={(e) => setC({ ...c, vendor_feeds: { ...c.vendor_feeds, feeds: c.vendor_feeds.feeds.map((x: any, j: number) => j === i ? { ...x, name: e.target.value } : x) } })} />
            <input className="grow" value={f.url} onChange={(e) => setC({ ...c, vendor_feeds: { ...c.vendor_feeds, feeds: c.vendor_feeds.feeds.map((x: any, j: number) => j === i ? { ...x, url: e.target.value } : x) } })} />
            <button className="btn sm ghost" onClick={() => setC({ ...c, vendor_feeds: { ...c.vendor_feeds, feeds: c.vendor_feeds.feeds.filter((_: any, j: number) => j !== i) } })}>×</button>
          </div>
        ))}
        <button className="btn sm purple" onClick={() => setC({ ...c, vendor_feeds: { ...c.vendor_feeds, feeds: [...c.vendor_feeds.feeds, { name: "", url: "https://" }] } })}>+ Feed</button>
      </div>
      <div className="form-grid mt">
        <Num label="CVE Program: tối đa bản ghi/lần" value={c.cve_program.max_records_per_run} onChange={(v) => setC({ ...c, cve_program: { ...c.cve_program, max_records_per_run: v } })} />
        <Num label="EPSS: tối đa CVE/lần" value={c.epss.max_per_run} onChange={(v) => setC({ ...c, epss: { ...c.epss, max_per_run: v } })} />
        <Num label="OSV: tối đa truy vấn/lần" value={c.osv.max_per_run} onChange={(v) => setC({ ...c, osv: { ...c.osv, max_per_run: v } })} />
      </div>
      <SaveBtn onClick={(el) => save(c, el)} />
    </>
  );
}

function Telegram({ cfg, onSaved }: { cfg: any; onSaved: () => void }) {
  const [c, setC] = useState({ ...cfg, allowed_chat_ids: (cfg.allowed_chat_ids ?? []).join(", ") });
  const save = useSave("telegram", onSaved);
  const toast = useToast();
  return (
    <>
      <h3>Telegram Configuration</h3>
      <p className="muted">Bot dùng để (1) gửi thông báo và (2) thu thập CVE từ các kênh/nhóm mà bot đã được thêm vào và được cấp quyền. Chỉ các chat trong danh sách cho phép được xử lý. Token được mã hoá khi lưu.</p>
      <div className="form-grid">
        <label className="field">Bot token<input value={c.bot_token} onChange={(e) => setC({ ...c, bot_token: e.target.value })} placeholder="123456:ABC…" /></label>
        <label className="field">Chat ID nhận thông báo<input value={c.notify_chat_id} onChange={(e) => setC({ ...c, notify_chat_id: e.target.value })} /></label>
        <label className="field">Chat được phép thu thập (ID hoặc @username, phẩy)<input value={c.allowed_chat_ids} onChange={(e) => setC({ ...c, allowed_chat_ids: e.target.value })} /></label>
      </div>
      <div className="btn-row">
        <SaveBtn onClick={(el) => save({ ...c, allowed_chat_ids: c.allowed_chat_ids.split(",").map((x: string) => x.trim()).filter(Boolean) }, el)} />
        <button className="btn ghost mt" onClick={() => api.post("/settings/telegram/test").then(() => toast("Đã gửi tin nhắn thử")).catch((e) => toast(e.message, "error"))}>Gửi thử</button>
      </div>
    </>
  );
}

function AiAgent({ cfg, env, onSaved }: { cfg: any; env: any; onSaved: () => void }) {
  const [c, setC] = useState(cfg);
  const save = useSave("ai_agent", onSaved);
  const tasks = useFetch(() => api.get("/settings/ai-tasks"), []);
  return (
    <>
      <h3>AI Agent Configuration</h3>
      <p className="muted">Agent chạy trên Anthropic API (server-side web search/fetch) trong container riêng không có quyền truy cập DB. ANTHROPIC_API_KEY: {env.ANTHROPIC_API_KEY ? "✓ đã cấu hình" : "✗ chưa cấu hình (đặt trong .env)"}</p>
      <div className="flex wrap">
        <Toggle label="Bật AI Agent" value={c.enabled} onChange={(v) => setC({ ...c, enabled: v })} />
        <Toggle label="Tự động tạo task khi thiếu thông tin" value={c.auto_trigger} onChange={(v) => setC({ ...c, auto_trigger: v })} />
        <Toggle label="Bao gồm CVE trong KEV" value={c.include_kev} onChange={(v) => setC({ ...c, include_kev: v })} />
        <Toggle label="Chỉ khi khớp tài sản" value={c.only_when_assets_match} onChange={(v) => setC({ ...c, only_when_assets_match: v })} />
      </div>
      <div className="form-grid mt">
        <Num label="CVSS tối thiểu để tự động" step={0.1} value={c.min_cvss} onChange={(v) => setC({ ...c, min_cvss: v })} />
        <Num label="Số task tự động tối đa / ngày" value={c.max_tasks_per_day} onChange={(v) => setC({ ...c, max_tasks_per_day: v })} />
        <Num label="Chỉ CVE công bố trong (ngày)" value={c.max_age_days} onChange={(v) => setC({ ...c, max_age_days: v })} />
        <Num label="Cooldown giữa 2 lần (giờ)" value={c.retry_cooldown_hours} onChange={(v) => setC({ ...c, retry_cooldown_hours: v })} />
      </div>
      <div className="section"><h4>Agents</h4>
        <div className="flex wrap">
          {Object.entries({ cve_research: "CVE Research Agent", patch_research: "Patch Research Agent", mitigation: "Mitigation Agent", validation: "Validation Agent" }).map(([k, l]) => (
            <Toggle key={k} label={l} value={c.agents[k]} onChange={(v) => setC({ ...c, agents: { ...c.agents, [k]: v } })} />))}
        </div>
      </div>
      <SaveBtn onClick={(el) => save(c, el)} />
      <div className="section"><h4>AI tasks gần đây</h4>
        <table className="data"><thead><tr><th>CVE</th><th>Loại</th><th>Trigger</th><th>Trạng thái</th><th>Tạo lúc</th><th>Chi phí</th></tr></thead>
          <tbody>{tasks.data?.map((t: any) => (
            <tr key={t.id} style={{ cursor: "default" }}><td className="mono">{t.cve_id}</td><td>{t.task_types.join(", ")}</td><td>{t.trigger} / {t.requested_by}</td>
              <td><span className={`badge ${t.status === "completed" ? "ok" : t.status === "failed" ? "lvl-critical" : "warn"}`}>{t.status}</span> <small className="muted">{t.progress ?? t.error ?? ""}</small></td>
              <td>{fmtDate(t.created_at)}</td><td className="muted" style={{ fontSize: 12 }}>{t.usage ? `${t.usage.input_tokens + t.usage.output_tokens} tok · ${t.usage.web_searches} search` : ""}</td></tr>))}</tbody>
        </table>
      </div>
    </>
  );
}

function Risk({ cfg, onSaved }: { cfg: any; onSaved: () => void }) {
  const [c, setC] = useState(cfg);
  const save = useSave("risk_scoring", onSaved);
  const total = Object.values(c.weights as Record<string, number>).reduce((a, b) => a + b, 0);
  const map = (name: string, label: string) => (
    <div className="section"><h4>{label}</h4>
      <div className="form-grid">{Object.entries(c[name]).map(([k, v]: any) => (
        <Num key={k} label={k} step={0.05} value={v} onChange={(x) => setC({ ...c, [name]: { ...c[name], [k]: x } })} />))}</div>
    </div>
  );
  return (
    <>
      <h3>Risk Scoring Configuration</h3>
      <div className="callout">Risk = Σ(trọng số × yếu tố) / Σ trọng số × 100 (+ thưởng exploit nếu có PoC nhưng chưa vào KEV). Yếu tố: CVSS/10, EPSS, KEV(0/1), Criticality, Exposure, Business impact (0–1).</div>
      <div className="section"><h4>Trọng số (tổng {total.toFixed(2)})</h4>
        <div className="form-grid">{Object.entries(c.weights).map(([k, v]: any) => (
          <Num key={k} label={k} step={0.05} value={v} onChange={(x) => setC({ ...c, weights: { ...c.weights, [k]: x } })} />))}</div>
      </div>
      {map("criticality_map", "Business criticality → hệ số")}
      {map("exposure_map", "Network exposure → hệ số")}
      {map("business_impact_map", "Business impact → hệ số")}
      <div className="section"><h4>Ngưỡng mức rủi ro</h4>
        <div className="form-grid">
          {Object.entries(c.thresholds).map(([k, v]: any) => <Num key={k} label={`≥ ${k}`} value={v} onChange={(x) => setC({ ...c, thresholds: { ...c.thresholds, [k]: x } })} />)}
          <Num label="Exploit bonus" value={c.exploit_bonus} onChange={(x) => setC({ ...c, exploit_bonus: x })} />
        </div>
      </div>
      <SaveBtn onClick={(el) => save(c, el)} />
    </>
  );
}

function Notif({ cfg, onSaved }: { cfg: any; onSaved: () => void }) {
  const [c, setC] = useState(cfg);
  const save = useSave("notifications", onSaved);
  return (
    <>
      <h3>Notification Settings</h3>
      <div className="flex wrap">
        <Toggle label="Thông báo trong ứng dụng" value={c.in_app} onChange={(v) => setC({ ...c, in_app: v })} />
        <Toggle label="Gửi qua Telegram" value={c.telegram} onChange={(v) => setC({ ...c, telegram: v })} />
        <Toggle label="CVE vào KEV" value={c.notify_kev} onChange={(v) => setC({ ...c, notify_kev: v })} />
        <Toggle label="CVE khớp tài sản" value={c.notify_asset_match} onChange={(v) => setC({ ...c, notify_asset_match: v })} />
        <Toggle label="Kết quả AI Research" value={c.notify_ai_results} onChange={(v) => setC({ ...c, notify_ai_results: v })} />
        <Toggle label="Thay đổi mức rủi ro" value={c.notify_risk_change} onChange={(v) => setC({ ...c, notify_risk_change: v })} />
      </div>
      <div className="form-grid mt"><Num label="CVSS tối thiểu để báo CVE mới" step={0.1} value={c.min_cvss_new_cve} onChange={(v) => setC({ ...c, min_cvss_new_cve: v })} /></div>
      <SaveBtn onClick={(el) => save(c, el)} />
    </>
  );
}

function Scheduler({ cfg, onSaved }: { cfg: any; onSaved: () => void }) {
  const [c, setC] = useState(cfg);
  const save = useSave("scheduler", onSaved);
  const toast = useToast();
  const { can } = useAuth();
  const setJob = (k: string, patch: any) => setC({ ...c, jobs: { ...c.jobs, [k]: { ...c.jobs[k], ...patch } } });
  return (
    <>
      <h3>Scheduler Configuration</h3>
      <p className="muted">Celery Beat kiểm tra mỗi phút và chạy các job đến hạn theo cấu hình dưới đây (thay đổi có hiệu lực ngay).</p>
      <table className="data">
        <thead><tr><th>Job</th><th>Bật</th><th>Chu kỳ (phút)</th><th /></tr></thead>
        <tbody>{Object.entries(c.jobs).map(([k, j]: any) => (
          <tr key={k} style={{ cursor: "default" }}>
            <td><b>{j.label}</b><div className="mono muted" style={{ fontSize: 11 }}>{k}</div></td>
            <td><input type="checkbox" checked={j.enabled} onChange={(e) => setJob(k, { enabled: e.target.checked })} /></td>
            <td><input type="number" min={5} value={j.interval_minutes} onChange={(e) => setJob(k, { interval_minutes: Number(e.target.value) })} style={{ width: 110 }} /></td>
            <td>{can("settings:write") && <button className="btn sm cyan" onClick={() => api.post(`/settings/jobs/${k}/run`).then(() => toast(`Đã chạy ${k}`)).catch((e) => toast(e.message, "error"))}>Chạy ngay</button>}</td>
          </tr>))}</tbody>
      </table>
      <SaveBtn onClick={(el) => save(c, el)} />
      <div className="mt"><Status s="new" /> <span className="muted">Workflow: New → Enrichment → Pending Review → Affected/Not Affected → Remediation → Verification → Closed</span></div>
    </>
  );
}
