import { useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Drawer, Level, Loading, Modal, Pager, Sev, Status, useToast } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useDebounced, useFetch } from "../lib/hooks";
import { GlitchTitle, useCascade } from "../vfx/components";
import { impactFrame } from "../vfx/sakuga";

const EMPTY = {
  asset_id: "", name: "", hostname: "", ip: "", vendor: "", product: "", version: "", os: "", os_version: "",
  environment: "production", criticality: "medium", business_impact: "medium", exposure: "internal", owner: "",
  tags: [] as string[], notes: "", components: [] as any[],
};

export default function Assets() {
  const { can } = useAuth();
  const toast = useToast();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const [env, setEnv] = useState("");
  const [crit, setCrit] = useState("");
  const [expo, setExpo] = useState("");
  const [page, setPage] = useState(1);
  const [edit, setEdit] = useState<any | null>(null);
  const [importing, setImporting] = useState(false);
  const meta = useFetch(() => api.get("/assets/meta"), []);
  const { data, loading, reload } = useFetch(
    () => api.get("/assets", { q: dq, environment: env, criticality: crit, exposure: expo, page, size: 50 }), [dq, env, crit, expo, page]);
  const ref = useCascade<HTMLDivElement>(data);
  const view = sp.get("asset");

  return (
    <div>
      <div className="page-head">
        <div><div className="sub">資産 · Technology inventory</div><GlitchTitle text="Asset Inventory" /></div>
        {can("asset:write") && (
          <div className="btn-row">
            <button className="btn purple" onClick={() => setImporting(true)}>⤒ Import CSV</button>
            <button className="btn pink" onClick={() => setEdit({ ...EMPTY })}>+ Thêm tài sản</button>
          </div>
        )}
      </div>
      <div className="panel">
        <div className="filters">
          <input type="search" placeholder="Asset ID / hostname / IP / sản phẩm…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
          <select value={env} onChange={(e) => setEnv(e.target.value)}><option value="">Mọi môi trường</option>{meta.data?.environments.map((x: string) => <option key={x}>{x}</option>)}</select>
          <select value={crit} onChange={(e) => setCrit(e.target.value)}><option value="">Mọi mức quan trọng</option>{meta.data?.levels.map((x: string) => <option key={x}>{x}</option>)}</select>
          <select value={expo} onChange={(e) => setExpo(e.target.value)}><option value="">Mọi exposure</option>{meta.data?.exposures.map((x: string) => <option key={x}>{x}</option>)}</select>
        </div>
        <div className="table-wrap" ref={ref}>
          {loading && !data ? <Loading /> : (
            <table className="data">
              <thead><tr><th>Asset ID</th><th>Hostname / IP</th><th>Vendor / Product / Version</th><th>OS</th><th>Env</th><th>Criticality</th><th>Exposure</th><th>Owner</th><th>Open vulns</th></tr></thead>
              <tbody>
                {data?.items.map((a: any) => (
                  <tr key={a.asset_id} onClick={() => setSp({ asset: a.asset_id })}>
                    <td className="mono"><b>{a.asset_id}</b><div className="muted">{a.name}</div></td>
                    <td>{a.hostname}<div className="muted mono">{a.ip}</div></td>
                    <td>{a.vendor} {a.product} <span className="mono">{a.version}</span></td>
                    <td>{a.os} {a.os_version}</td><td>{a.environment}</td><td><Level l={a.criticality} /></td>
                    <td><span className={`badge ${a.exposure === "internet" ? "lvl-critical" : a.exposure === "dmz" ? "lvl-high" : "muted"}`}>{a.exposure}</span></td>
                    <td>{a.owner}</td>
                    <td>{a.open_vulns > 0 ? <b className="pink">{a.open_vulns}</b> : <span className="muted">0</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {data && data.items.length === 0 && <div className="empty">Chưa có tài sản. Thêm thủ công hoặc import CSV để bắt đầu đối chiếu CVE.</div>}
        </div>
        {data && <Pager page={page} size={50} total={data.total} onPage={setPage} />}
      </div>
      {edit && <AssetForm initial={edit} meta={meta.data} onClose={() => setEdit(null)} onSaved={() => { reload(); setEdit(null); }} />}
      {importing && <ImportModal onClose={() => setImporting(false)} onDone={reload} />}
      {view && <AssetView id={view} onClose={() => setSp({})} onEdit={(a) => setEdit(a)} onDeleted={() => { setSp({}); reload(); toast("Đã xoá tài sản"); }} />}
    </div>
  );
}

function AssetView({ id, onClose, onEdit, onDeleted }: { id: string; onClose: () => void; onEdit: (a: any) => void; onDeleted: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const nav = useNavigate();
  const { data } = useFetch(() => api.get(`/assets/${id}`), [id]);
  if (!data) return <Drawer onClose={onClose}><Loading /></Drawer>;
  const a = data.asset;
  const extra = data.components.filter((c: any) => !c.primary && c.kind !== "os");
  return (
    <Drawer onClose={onClose}>
      <GlitchTitle as="h2" text={a.asset_id} />
      <div className="muted">{a.name} · {a.hostname} · {a.ip}</div>
      {can("asset:write") && (
        <div className="btn-row mt">
          <button className="btn cyan" onClick={() => onEdit({ ...EMPTY, ...a, components: extra })}>Sửa</button>
          <button className="btn pink" onClick={async () => {
            if (!confirm(`Xoá tài sản ${a.asset_id}?`)) return;
            try { await api.del(`/assets/${a.asset_id}`); impactFrame(); onDeleted(); } catch (e) { toast((e as Error).message, "error"); }
          }}>Xoá</button>
        </div>
      )}
      <div className="section"><h4>Thông tin</h4>
        <dl className="kv">
          <dt>Vendor / Product</dt><dd>{a.vendor} {a.product} <span className="mono">{a.version}</span></dd>
          <dt>Hệ điều hành</dt><dd>{a.os} {a.os_version}</dd>
          <dt>Môi trường</dt><dd>{a.environment}</dd>
          <dt>Business criticality</dt><dd><Level l={a.criticality} /></dd>
          <dt>Business impact</dt><dd><Level l={a.business_impact} /></dd>
          <dt>Network exposure</dt><dd>{a.exposure}</dd>
          <dt>Owner</dt><dd>{a.owner ?? "—"}</dd>
          <dt>Tags</dt><dd>{a.tags?.join(", ") || "—"}</dd>
          <dt>Ghi chú</dt><dd>{a.notes ?? "—"}</dd>
        </dl>
      </div>
      <div className="section"><h4>Thành phần phần mềm ({data.components.length})</h4>
        <table className="data"><thead><tr><th>Loại</th><th>Vendor</th><th>Product / Package</th><th>Version</th><th>Ecosystem</th></tr></thead>
          <tbody>{data.components.map((c: any, i: number) => (
            <tr key={i} style={{ cursor: "default" }}><td>{c.kind}</td><td>{c.vendor}</td><td>{c.product ?? c.package}</td><td className="mono">{c.version}</td><td>{c.ecosystem}</td></tr>))}</tbody>
        </table>
      </div>
      <div className="section"><h4>CVE liên quan ({data.cves.length})</h4>
        <table className="data"><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Fixed</th><th>Status</th></tr></thead>
          <tbody>{data.cves.map((c: any) => (
            <tr key={c.cve_id} onClick={() => nav(`/vuln?cve=${c.cve_id}`)}><td className="mono">{c.cve_id} {c.kev?.in_kev && <span className="badge kev">KEV</span>}</td>
              <td><Sev s={c.severity} /></td><td>{c.cvss?.score}</td><td className="mono">{c.patch?.latest_fixed ?? "—"}</td><td><Status s={c.triage_status} /></td></tr>))}</tbody>
        </table>
      </div>
    </Drawer>
  );
}

function AssetForm({ initial, meta, onClose, onSaved }: { initial: any; meta: any; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [f, setF] = useState<any>(initial);
  const isNew = !initial.created_at;
  const set = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value });
  const setComp = (i: number, k: string, v: string) => setF({ ...f, components: f.components.map((c: any, j: number) => (j === i ? { ...c, [k]: v } : c)) });
  const save = async () => {
    const body = { ...f, tags: typeof f.tags === "string" ? f.tags.split(",").map((t: string) => t.trim()).filter(Boolean) : f.tags };
    for (const k of Object.keys(body)) if (body[k] === "") body[k] = null;
    body.environment ??= "production"; body.criticality ??= "medium"; body.business_impact ??= "medium"; body.exposure ??= "internal";
    try {
      if (isNew) await api.post("/assets", body);
      else await api.put(`/assets/${f.asset_id}`, body);
      impactFrame("var(--neon-cyan)");
      toast("Đã lưu — đang đối chiếu lại CVE với tài sản");
      onSaved();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  const opt = (xs?: string[]) => xs?.map((x) => <option key={x}>{x}</option>);
  return (
    <Modal title={isNew ? "Thêm tài sản" : `Sửa ${f.asset_id}`} onClose={onClose} wide>
      <div className="form-grid">
        <label className="field">Asset ID *<input value={f.asset_id} disabled={!isNew} onChange={set("asset_id")} placeholder="SRV-WEB-01" /></label>
        <label className="field">Tên<input value={f.name ?? ""} onChange={set("name")} /></label>
        <label className="field">Hostname<input value={f.hostname ?? ""} onChange={set("hostname")} /></label>
        <label className="field">IP<input value={f.ip ?? ""} onChange={set("ip")} /></label>
        <label className="field">Vendor<input value={f.vendor ?? ""} onChange={set("vendor")} placeholder="apache" /></label>
        <label className="field">Product<input value={f.product ?? ""} onChange={set("product")} placeholder="http_server" /></label>
        <label className="field">Version<input value={f.version ?? ""} onChange={set("version")} placeholder="2.4.57" /></label>
        <label className="field">Operating System<input value={f.os ?? ""} onChange={set("os")} placeholder="Ubuntu" /></label>
        <label className="field">OS Version<input value={f.os_version ?? ""} onChange={set("os_version")} placeholder="22.04" /></label>
        <label className="field">Environment<select value={f.environment} onChange={set("environment")}>{opt(meta?.environments)}</select></label>
        <label className="field">Business Criticality<select value={f.criticality} onChange={set("criticality")}>{opt(meta?.levels)}</select></label>
        <label className="field">Business Impact<select value={f.business_impact} onChange={set("business_impact")}>{opt(meta?.levels)}</select></label>
        <label className="field">Network Exposure<select value={f.exposure} onChange={set("exposure")}>{opt(meta?.exposures)}</select></label>
        <label className="field">Asset Owner<input value={f.owner ?? ""} onChange={set("owner")} /></label>
        <label className="field">Tags (phẩy)<input value={Array.isArray(f.tags) ? f.tags.join(", ") : f.tags} onChange={set("tags")} /></label>
      </div>
      <label className="field mt">Ghi chú<textarea value={f.notes ?? ""} onChange={set("notes")} /></label>
      <div className="section">
        <h4>Thành phần bổ sung (thư viện, middleware…)</h4>
        {f.components.map((c: any, i: number) => (
          <div key={i} className="flex wrap" style={{ marginBottom: 6 }}>
            <select value={c.kind ?? "library"} onChange={(e) => setComp(i, "kind", e.target.value)}>
              <option>application</option><option>library</option><option>firmware</option>
            </select>
            <input placeholder="vendor" value={c.vendor ?? ""} onChange={(e) => setComp(i, "vendor", e.target.value)} style={{ width: 110 }} />
            <input placeholder="product" value={c.product ?? ""} onChange={(e) => setComp(i, "product", e.target.value)} style={{ width: 130 }} />
            <input placeholder="version" value={c.version ?? ""} onChange={(e) => setComp(i, "version", e.target.value)} style={{ width: 90 }} />
            <input placeholder="ecosystem (PyPI, npm…)" value={c.ecosystem ?? ""} onChange={(e) => setComp(i, "ecosystem", e.target.value)} style={{ width: 150 }} />
            <input placeholder="package" value={c.package ?? ""} onChange={(e) => setComp(i, "package", e.target.value)} style={{ width: 130 }} />
            <button className="btn sm ghost" onClick={() => setF({ ...f, components: f.components.filter((_: any, j: number) => j !== i) })}>×</button>
          </div>
        ))}
        <button className="btn sm purple" onClick={() => setF({ ...f, components: [...f.components, { kind: "library" }] })}>+ Thành phần</button>
      </div>
      <div className="btn-row mt">
        <button className="btn pink" disabled={!f.asset_id} onClick={save}>Lưu</button>
        <button className="btn ghost" onClick={onClose}>Hủy</button>
      </div>
    </Modal>
  );
}

function ImportModal({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const file = useRef<HTMLInputElement>(null);
  const [res, setRes] = useState<any>(null);
  useEffect(() => setRes(null), []);
  const upload = async () => {
    const fd = new FormData();
    fd.append("file", file.current!.files![0]);
    try {
      const r = await api.post("/assets/import", fd);
      setRes(r);
      onDone();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <Modal title="Import tài sản từ CSV" onClose={onClose}>
      <p className="muted">Cột: <code>asset_id,name,hostname,ip,vendor,product,version,os,os_version,environment,criticality,business_impact,exposure,owner,tags</code> (tags phân tách bằng <code>;</code>). Asset ID trùng sẽ được cập nhật.</p>
      <input type="file" accept=".csv" ref={file} />
      <div className="btn-row mt"><button className="btn pink" onClick={upload}>Upload</button></div>
      {res && (
        <div className="callout mt">Tạo mới {res.created} · cập nhật {res.updated} · lỗi {res.errors.length}
          {res.errors.slice(0, 10).map((e: any) => <div key={e.line} className="pink" style={{ fontSize: 13 }}>Dòng {e.line}: {e.error}</div>)}
        </div>
      )}
    </Modal>
  );
}
