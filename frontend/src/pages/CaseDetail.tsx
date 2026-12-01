import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Drawer, Level, Loading, Modal, Sev, Status, STATUS_LABEL, useToast } from "../components/ui";
import { api, fmtDate, pct } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useFetch } from "../lib/hooks";
import { GlitchTitle } from "../vfx/components";
import { impactFrame, stamp } from "../vfx/sakuga";

const FLOW = ["pending_review", "affected", "remediation", "verification", "closed"];
const ACTION_LABEL: Record<string, string> = {
  affected: "Xác nhận ảnh hưởng", not_affected: "Không ảnh hưởng", remediation: "Bắt đầu khắc phục",
  verification: "Chuyển kiểm tra", closed: "Đạt — Đóng case", pending_review: "Mở lại đánh giá",
};

export default function CaseDetail({ caseId, onClose }: { caseId: string; onClose: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const [, setSp] = useSearchParams();
  const { data, loading, reload } = useFetch(() => api.get(`/cases/${caseId}`), [caseId]);
  const users = useFetch(() => api.get("/users/directory"), []);
  const [trans, setTrans] = useState<string | null>(null);
  const [form, setForm] = useState<any>({});
  const stampRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (data) {
      setForm({ assignee: data.case.assignee ?? "", plan: data.case.plan ?? "", due_date: data.case.due_date ?? "",
        override: data.case.risk_override?.level ?? "", override_reason: data.case.risk_override?.reason ?? "" });
      stamp(stampRef.current);
    }
  }, [data]);

  if (loading && !data) return <Drawer onClose={onClose}><Loading /></Drawer>;
  if (!data) return <Drawer onClose={onClose}><div className="empty">Không tìm thấy case</div></Drawer>;
  const k = data.case;
  const cve = data.cve ?? {};
  const idx = FLOW.indexOf(k.status);

  const save = async () => {
    try {
      await api.patch(`/cases/${caseId}`, {
        assignee: form.assignee || null, plan: form.plan || null, due_date: form.due_date || null,
        risk_override: form.override ? { level: form.override, reason: form.override_reason } : null,
      });
      toast("Đã lưu case");
      reload();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };

  return (
    <Drawer onClose={onClose}>
      <div className="flex between">
        <div>
          <div className="muted" style={{ letterSpacing: ".2em", fontSize: 12 }}>VULNERABILITY CASE · 案件</div>
          <GlitchTitle as="h2" text={k.cve_id} />
        </div>
        <div ref={stampRef} className="stamp">{STATUS_LABEL[k.status]}</div>
      </div>
      <div className="flex wrap mt">
        <Sev s={cve.severity} /> <Level l={k.risk?.level} /> <span className="muted">Risk score {k.risk?.score}</span>
        {cve.kev?.in_kev && <span className="badge kev">KEV</span>}
        <a onClick={() => setSp((p) => { p.delete("case"); p.set("cve", k.cve_id); return p; })} style={{ cursor: "pointer" }}>Xem hồ sơ CVE →</a>
      </div>
      <p className="muted">{(cve.description ?? "").slice(0, 400)}</p>

      <div className="section">
        <h4>Workflow</h4>
        <div className="flow">
          {k.status === "not_affected" ? <div className="node current">Not Affected</div> :
            FLOW.map((s, i) => <div key={s} className={`node ${i < idx ? "done" : i === idx ? "current" : ""}`}>{STATUS_LABEL[s]}</div>)}
        </div>
        <div className="btn-row mt">
          {Object.keys(data.transitions).map((to) => (
            <button key={to} className={`btn ${to === "closed" ? "green" : to === "not_affected" ? "ghost" : k.status === "verification" && to === "remediation" ? "pink" : "cyan"}`}
              onClick={() => setTrans(to)}>
              {k.status === "verification" && to === "remediation" ? "✗ Không đạt — quay lại Remediation"
                : k.status === "closed" && to === "remediation" ? "↺ Mở lại khắc phục" : ACTION_LABEL[to] ?? to}
            </button>
          ))}
        </div>
        {k.resolution && <div className="callout mt">Lý do Not Affected: {k.resolution.reason} <small className="muted">— {k.resolution.by}, {fmtDate(k.resolution.at)}</small></div>}
      </div>

      <div className="section">
        <h4>Rủi ro</h4>
        <dl className="kv">
          <dt>Score / Level</dt><dd><b>{k.risk?.score}</b> <Level l={k.risk?.level} /> {k.risk?.override && <span className="badge warn">override: {k.risk.override.reason}</span>}</dd>
          <dt>Yếu tố</dt><dd className="mono" style={{ fontSize: 12 }}>{Object.entries(k.risk?.factors ?? {}).map(([f, v]) => `${f}=${v}`).join(" · ")}</dd>
          <dt>CVSS / EPSS</dt><dd>{cve.cvss?.score ?? "—"} / {pct(cve.epss?.score)}</dd>
          <dt>Bản vá</dt><dd>{cve.patch?.latest_fixed ? <>Fixed version mới nhất: <b className="mono">{cve.patch.latest_fixed}</b></> : <span className="muted">Chưa xác định</span>} ({cve.patch?.status})</dd>
        </dl>
      </div>

      <div className="section">
        <h4>Tài sản bị ảnh hưởng ({k.affected_assets?.length ?? 0})</h4>
        <table className="data">
          <thead><tr><th>Asset</th><th>Công nghệ & phiên bản</th><th>Đối chiếu</th><th>Môi trường</th><th>Risk</th></tr></thead>
          <tbody>
            {k.affected_assets?.map((a: any) => {
              const r = k.risk?.per_asset?.find((x: any) => x.asset_id === a.asset_id);
              return (
                <tr key={a.asset_id} style={{ cursor: "default" }}>
                  <td><b>{a.hostname ?? a.asset_id}</b><div className="muted" style={{ fontSize: 12 }}>{a.asset_id} · {a.ip}</div></td>
                  <td>{a.component?.vendor} {a.component?.product} <span className="mono">{a.component?.version}</span></td>
                  <td style={{ fontSize: 13 }}>{a.match_result}<div className="muted">{a.reason}</div></td>
                  <td>{a.environment} · {a.criticality}</td>
                  <td>{r ? <><Level l={r.level} /> {r.score}</> : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="section">
        <h4>Phân công & kế hoạch xử lý</h4>
        <div className="form-grid">
          <label className="field">Người phụ trách
            <select value={form.assignee} disabled={!can("case:write")} onChange={(e) => setForm({ ...form, assignee: e.target.value })}>
              <option value="">— chưa phân công —</option>
              {users.data?.map((u: any) => <option key={u.username} value={u.username}>{u.full_name || u.username}</option>)}
            </select>
          </label>
          <label className="field">Hạn xử lý
            <input type="date" value={form.due_date} disabled={!can("case:write")} onChange={(e) => setForm({ ...form, due_date: e.target.value })} />
          </label>
          <label className="field">Điều chỉnh mức rủi ro
            <select value={form.override} disabled={!can("case:write")} onChange={(e) => setForm({ ...form, override: e.target.value })}>
              <option value="">Theo Risk Engine</option>
              {["critical", "high", "medium", "low"].map((l) => <option key={l}>{l}</option>)}
            </select>
          </label>
          {form.override && <label className="field">Lý do điều chỉnh<input value={form.override_reason} onChange={(e) => setForm({ ...form, override_reason: e.target.value })} /></label>}
        </div>
        <label className="field mt">Kế hoạch xử lý
          <textarea value={form.plan} disabled={!can("case:write")} onChange={(e) => setForm({ ...form, plan: e.target.value })}
            placeholder="VD: Nâng cấp lên 2.4.62 trong maintenance window 22:00 thứ 6; trước đó áp dụng WAF rule…" />
        </label>
        {can("case:write") && <button className="btn cyan mt" onClick={save}>Lưu</button>}
      </div>

      <div className="section">
        <h4>Bằng chứng xác minh ({k.evidence?.length ?? 0})</h4>
        {k.evidence?.map((e: any, i: number) => (
          <div key={i} className="callout" style={{ marginBottom: 6 }}>
            <span className="badge muted">{e.type}</span> {e.content} {e.url && <a href={e.url} target="_blank" rel="noreferrer noopener">{e.url}</a>}
            <div className="muted" style={{ fontSize: 12 }}>{e.added_by} · {fmtDate(e.added_at)}</div>
          </div>
        ))}
        {can("case:write") && <AddEvidence caseId={caseId} onDone={reload} />}
      </div>

      <div className="section">
        <h4>Lịch sử chuyển trạng thái</h4>
        <div className="timeline">
          {[...(k.history ?? [])].reverse().map((h: any, i: number) => (
            <div key={i} className="ev">
              <Status s={h.from} /> → <Status s={h.to} /> bởi <b>{h.by}</b> <small>· {fmtDate(h.ts)}</small>
              {h.note && <div className="muted">{h.note}</div>}
            </div>
          ))}
        </div>
      </div>

      {trans && <TransitionModal caseId={caseId} cveId={k.cve_id} to={trans} from={k.status} onClose={() => setTrans(null)} onDone={reload} />}
    </Drawer>
  );
}

function AddEvidence({ caseId, onDone }: { caseId: string; onDone: () => void }) {
  const toast = useToast();
  const [type, setType] = useState("note");
  const [content, setContent] = useState("");
  const [url, setUrl] = useState("");
  const add = async () => {
    try {
      await api.post(`/cases/${caseId}/evidence`, { type, content, url: url || null });
      setContent(""); setUrl("");
      toast("Đã thêm bằng chứng");
      onDone();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <div className="flex wrap mt">
      <select value={type} onChange={(e) => setType(e.target.value)}>
        <option value="note">Ghi chú</option><option value="scan">Kết quả scan</option><option value="config">Cấu hình</option>
        <option value="ticket">Ticket</option><option value="screenshot_url">Ảnh chụp (URL)</option>
      </select>
      <input className="grow" placeholder="Nội dung bằng chứng" value={content} onChange={(e) => setContent(e.target.value)} />
      <input placeholder="URL (tuỳ chọn)" value={url} onChange={(e) => setUrl(e.target.value)} />
      <button className="btn sm purple" disabled={!content && !url} onClick={add}>+ Thêm</button>
    </div>
  );
}

function TransitionModal({ caseId, cveId, from, to, onClose, onDone }: { caseId: string; cveId: string; from: string; to: string; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const [ev, setEv] = useState("");
  const [url, setUrl] = useState("");
  const needsReason = to === "not_affected" || (from === "verification" && to === "remediation");
  const needsEvidence = ["not_affected", "verification", "closed"].includes(to);
  const submit = async () => {
    try {
      await api.post(`/cases/${caseId}/transition`, {
        to, reason: reason || null, evidence: ev || url ? [{ type: to === "closed" || to === "verification" ? "scan" : "note", content: ev, url: url || null }] : [],
      });
      impactFrame(to === "closed" ? "var(--neon-green)" : to === "remediation" && from === "verification" ? "var(--neon-pink)" : "var(--neon-cyan)");
      toast(`${cveId}: ${STATUS_LABEL[from]} → ${STATUS_LABEL[to]}`);
      onDone();
      onClose();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <Modal title={`${STATUS_LABEL[from]} → ${STATUS_LABEL[to]}`} onClose={onClose}>
      <label className="field">{needsReason ? "Lý do *" : "Ghi chú"}
        <textarea value={reason} onChange={(e) => setReason(e.target.value)} />
      </label>
      <label className="field mt">Bằng chứng {needsEvidence ? "* (hoặc đã có sẵn trong case)" : "(tuỳ chọn)"}
        <textarea value={ev} onChange={(e) => setEv(e.target.value)} placeholder="Kết quả quét lại, phiên bản sau cập nhật, ảnh cấu hình…" />
      </label>
      <label className="field mt">Link bằng chứng<input value={url} onChange={(e) => setUrl(e.target.value)} /></label>
      <div className="btn-row mt">
        <button className="btn pink" disabled={needsReason && reason.trim().length < 3} onClick={submit}>Xác nhận</button>
        <button className="btn ghost" onClick={onClose}>Hủy</button>
      </div>
    </Modal>
  );
}
