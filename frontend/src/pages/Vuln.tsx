import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import TechFilter, { techLabel, type Tech } from "../components/TechFilter";
import { Chips, Level, Loading, Modal, PatchBadge, Pager, Sev, SortTh, Status, STATUS_LABEL, useToast } from "../components/ui";
import { api, fmtDay, pct } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useDebounced, useFetch } from "../lib/hooks";
import { GlitchTitle, useCascade } from "../vfx/components";
import { impactFrame, speedBurst } from "../vfx/sakuga";
import CaseDetail from "./CaseDetail";
import CveDetail from "./CveDetail";

const SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const NEWS_STATUS = ["new", "enrichment", "pending_review", "not_affected", "affected", "remediation", "verification", "closed"];
const CASE_STATUS = ["pending_review", "affected", "remediation", "verification", "closed", "not_affected"];
const PATCH = ["verified", "ai_validated", "ai_unverified", "none"];

export default function Vuln() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") === "affected" ? "affected" : "news";
  const setTab = (t: string) => setSp((p) => { const n = new URLSearchParams(); if (t === "affected") n.set("tab", t); void p; return n; });
  const openCve = sp.get("cve");
  const openCase = sp.get("case");
  const close = (k: string) => setSp((p) => { p.delete(k); return p; });

  return (
    <div>
      <div className="page-head">
        <div>
          <div className="sub">脆弱性 · Vulnerability management</div>
          <GlitchTitle text={tab === "news" ? "Vulnerability News" : "Affected Vulnerabilities"} />
        </div>
      </div>
      <div className="tabs">
        <button className={`tab ${tab === "news" ? "active" : ""}`} onClick={() => setTab("news")}>A · Vulnerability News</button>
        <button className={`tab ${tab === "affected" ? "active" : ""}`} onClick={() => setTab("affected")}>B · Affected Vulnerabilities</button>
      </div>
      {tab === "news" ? <News sp={sp} setSp={setSp} /> : <Affected sp={sp} setSp={setSp} />}
      {openCve && <CveDetail cveId={openCve} onClose={() => close("cve")} />}
      {openCase && <CaseDetail caseId={openCase} onClose={() => close("case")} />}
    </div>
  );
}

type SP = { sp: URLSearchParams; setSp: ReturnType<typeof useSearchParams>[1] };

function News({ sp, setSp }: SP) {
  const { can } = useAuth();
  const toast = useToast();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const dq = useDebounced(q);
  const [sev, setSev] = useState<string[]>(sp.getAll("severity"));
  const [status, setStatus] = useState<string[]>(sp.getAll("status").length ? sp.getAll("status") : ["new", "enrichment"]);
  const [patch, setPatch] = useState<string[]>(sp.getAll("patch_status"));
  const [kev, setKev] = useState(sp.get("kev") === "true");
  const [exploit, setExploit] = useState(false);
  const [matched, setMatched] = useState(false);
  const [days, setDays] = useState(sp.get("days") ?? "");
  const [techs, setTechsState] = useState<Tech[]>(sp.getAll("tech").map((v) => ({ value: v, label: techLabel(v) })));
  const [techMode, setTechModeState] = useState<"any" | "all">(sp.get("tech_mode") === "all" ? "all" : "any");
  // keep the technology selection in the URL so a filtered view can be bookmarked / shared
  const syncUrl = (t: Tech[], m: string) => setSp((p) => {
    p.delete("tech"); p.delete("tech_mode");
    t.forEach((x) => p.append("tech", x.value));
    if (t.length > 1 && m === "all") p.set("tech_mode", m);
    return p;
  }, { replace: true });
  const setTechs = (t: Tech[]) => { setTechsState(t); syncUrl(t, techMode); };
  const setTechMode = (m: "any" | "all") => { setTechModeState(m); syncUrl(techs, m); };
  const [sort, setSort] = useState("published");
  const [order, setOrder] = useState("desc");
  const [page, setPage] = useState(1);
  const [notAff, setNotAff] = useState<string | null>(null);

  const params = useMemo(() => ({
    q: dq, severity: sev, status, patch_status: patch, kev: kev || undefined, exploit: exploit || undefined,
    matched: matched || undefined, days: days || undefined,
    tech: techs.map((t) => t.value), tech_mode: techs.length > 1 ? techMode : undefined,
  }), [dq, sev, status, patch, kev, exploit, matched, days, techs, techMode]);
  useEffect(() => setPage(1), [params]);
  const { data, loading, reload } = useFetch(() => api.get("/cves", { ...params, sort, order, page, size: 25 }), [params, sort, order, page]);
  const ref = useCascade<HTMLDivElement>(data);
  const onSort = (k: string) => (k === sort ? setOrder(order === "desc" ? "asc" : "desc") : (setSort(k), setOrder("desc")));
  const open = (id: string) => setSp((p) => { p.set("cve", id); return p; });

  const accept = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    speedBurst(e.currentTarget as HTMLElement, "var(--neon-green)");
    try {
      await api.post(`/cves/${id}/accept`, {});
      toast(`${id} → Pending Review`);
      reload();
    } catch (ex) {
      toast((ex as Error).message, "error");
    }
  };

  return (
    <div className="panel">
      <div className="filters">
        <input type="search" placeholder="CVE ID / từ khóa…" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={days} onChange={(e) => setDays(e.target.value)}>
          <option value="">Mọi thời gian</option><option value="1">24 giờ</option><option value="7">7 ngày</option>
          <option value="30">30 ngày</option><option value="90">90 ngày</option>
        </select>
        <div className="grow" />
        {can("cve:export") && (
          <button className="btn yellow" onClick={() => api.download("/cves/export", params).catch((e) => toast(e.message, "error"))}>⤓ Export Excel</button>
        )}
      </div>
      <TechFilter value={techs} onChange={setTechs} mode={techMode} onMode={setTechMode} />
      <div className="filters">
        <Chips options={SEVS} value={sev} onChange={setSev} />
        <span className="muted">|</span>
        <button className={`chip ${kev ? "on" : ""}`} onClick={() => setKev(!kev)}>KEV</button>
        <button className={`chip ${exploit ? "on" : ""}`} onClick={() => setExploit(!exploit)}>Exploit/PoC</button>
        <button className={`chip ${matched ? "on" : ""}`} onClick={() => setMatched(!matched)}>Khớp tài sản</button>
        <span className="muted">|</span>
        <Chips options={PATCH} value={patch} onChange={setPatch}
          labels={{ verified: "Patch ✓", ai_validated: "AI ✓", ai_unverified: "AI ?", none: "No patch" }} />
      </div>
      <div className="filters">
        <span className="muted" style={{ fontSize: 12 }}>TRẠNG THÁI:</span>
        <Chips options={NEWS_STATUS} value={status} onChange={setStatus} labels={STATUS_LABEL} />
      </div>
      <div className="table-wrap" ref={ref}>
        {loading && !data ? <Loading /> : (
          <table className="data">
            <thead>
              <tr>
                <SortTh k="cve_id" label="CVE" sort={sort} order={order} onSort={onSort} />
                <th>Vendor / Product</th>
                <th>Description</th>
                <SortTh k="cvss" label="CVSS" sort={sort} order={order} onSort={onSort} />
                <SortTh k="epss" label="EPSS" sort={sort} order={order} onSort={onSort} />
                <th>Intel</th>
                <th>Patch</th>
                <SortTh k="published" label="Published" sort={sort} order={order} onSort={onSort} />
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.items.map((c: any) => (
                <tr key={c.cve_id} onClick={() => open(c.cve_id)}>
                  <td className="mono" style={{ whiteSpace: "nowrap" }}><b>{c.cve_id}</b><br /><Sev s={c.severity} /></td>
                  <td style={{ fontSize: 13, minWidth: 140 }}>
                    {[...new Set((c.affected ?? []).map((a: any) => `${a.vendor ?? a.ecosystem ?? ""} ${a.product ?? ""}`.trim()))].slice(0, 3).join(", ") || <span className="muted">—</span>}
                  </td>
                  <td><div className="desc-cell">{c.title || c.description || <i>Chưa có mô tả (nguồn chưa chính thức)</i>}</div></td>
                  <td><b>{c.cvss?.score ?? "—"}</b><div className="muted" style={{ fontSize: 11 }}>v{c.cvss?.version ?? "?"}</div></td>
                  <td>{pct(c.epss?.score)}</td>
                  <td>
                    <div className="flex wrap" style={{ gap: 4 }}>
                      {c.kev?.in_kev && <span className="badge kev">KEV</span>}
                      {c.exploit?.available && <span className="badge exploit">PoC</span>}
                      {(c.match_summary?.asset_ids?.length ?? 0) > 0 && <span className="badge lvl-high">{c.match_summary.asset_ids.length} asset</span>}
                      {!c.authoritative && <span className="badge muted">unofficial</span>}
                    </div>
                  </td>
                  <td><PatchBadge s={c.patch?.status} /></td>
                  <td style={{ whiteSpace: "nowrap" }}>{fmtDay(c.published)}</td>
                  <td><Status s={c.triage_status} /></td>
                  <td onClick={(e) => e.stopPropagation()}>
                    {can("cve:triage") && ["new", "enrichment", "not_affected"].includes(c.triage_status) && (
                      <div className="btn-row" style={{ flexWrap: "nowrap" }}>
                        <button className="btn sm green" onClick={(e) => accept(e, c.cve_id)}>Accept</button>
                        {c.triage_status !== "not_affected" && (
                          <button className="btn sm ghost" onClick={() => setNotAff(c.cve_id)}>Not Affected</button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data && data.items.length === 0 && <div className="empty">Không có CVE phù hợp bộ lọc</div>}
      </div>
      {data && <Pager page={page} size={25} total={data.total} onPage={setPage} />}
      {notAff && <NotAffectedModal cveId={notAff} onClose={() => setNotAff(null)} onDone={reload} />}
    </div>
  );
}

export function NotAffectedModal({ cveId, onClose, onDone, caseId }: { cveId: string; onClose: () => void; onDone: () => void; caseId?: string }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const [ev, setEv] = useState("");
  const [url, setUrl] = useState("");
  const submit = async () => {
    const evidence = ev || url ? [{ type: "note", content: ev, url: url || null }] : [];
    try {
      if (caseId) await api.post(`/cases/${caseId}/transition`, { to: "not_affected", reason, evidence });
      else await api.post(`/cves/${cveId}/not-affected`, { reason, evidence });
      impactFrame("var(--neon-purple)");
      toast(`${cveId} → Not Affected`);
      onDone();
      onClose();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  return (
    <Modal title={`Not Affected · ${cveId}`} onClose={onClose}>
      <p className="muted">Ghi nhận kết quả xác minh không ảnh hưởng. Lý do là bắt buộc; nên đính kèm bằng chứng.</p>
      <label className="field">Lý do *
        <select value={reason} onChange={(e) => setReason(e.target.value)}>
          <option value="">— chọn hoặc nhập bên dưới —</option>
          <option>Sản phẩm/thành phần không được sử dụng trong hệ thống</option>
          <option>Phiên bản đang dùng không nằm trong dải bị ảnh hưởng</option>
          <option>Tính năng/cấu hình dễ bị tấn công không được bật</option>
          <option>Đã có biện pháp kiểm soát bù trừ loại bỏ vector tấn công</option>
        </select>
      </label>
      <label className="field mt">Hoặc mô tả lý do
        <textarea value={reason} onChange={(e) => setReason(e.target.value)} />
      </label>
      <label className="field mt">Bằng chứng (ghi chú, kết quả scan, cấu hình…)
        <textarea value={ev} onChange={(e) => setEv(e.target.value)} />
      </label>
      <label className="field mt">Link bằng chứng (ticket, report)
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" />
      </label>
      <div className="btn-row mt">
        <button className="btn pink" disabled={reason.trim().length < 3} onClick={submit}>Xác nhận Not Affected</button>
        <button className="btn ghost" onClick={onClose}>Hủy</button>
      </div>
    </Modal>
  );
}

function Affected({ sp, setSp }: SP) {
  const { can } = useAuth();
  const toast = useToast();
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const [status, setStatus] = useState<string[]>(sp.getAll("status").length ? sp.getAll("status") : ["pending_review", "affected", "remediation", "verification"]);
  const [risk, setRisk] = useState<string[]>([]);
  const [assignee, setAssignee] = useState("");
  const [sort, setSort] = useState("risk");
  const [order, setOrder] = useState("desc");
  const [page, setPage] = useState(1);
  const users = useFetch(() => api.get("/users/directory"), []);
  const params = useMemo(() => ({ q: dq, status, risk, assignee }), [dq, status, risk, assignee]);
  useEffect(() => setPage(1), [params]);
  const { data, loading } = useFetch(() => api.get("/cases", { ...params, sort, order, page, size: 25 }), [params, sort, order, page, sp.get("case")]);
  const ref = useCascade<HTMLDivElement>(data);
  const onSort = (k: string) => (k === sort ? setOrder(order === "desc" ? "asc" : "desc") : (setSort(k), setOrder("desc")));

  return (
    <div className="panel">
      <div className="filters">
        <input type="search" placeholder="CVE / hostname / kế hoạch…" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
          <option value="">Mọi người phụ trách</option>
          {users.data?.map((u: any) => <option key={u.username} value={u.username}>{u.full_name || u.username}</option>)}
        </select>
        <Chips options={["critical", "high", "medium", "low"]} value={risk} onChange={setRisk} />
        <div className="grow" />
        {can("cve:export") && <button className="btn yellow" onClick={() => api.download("/cases/export", params).catch((e) => toast(e.message, "error"))}>⤓ Export Excel</button>}
      </div>
      <div className="filters">
        <span className="muted" style={{ fontSize: 12 }}>WORKFLOW:</span>
        <Chips options={CASE_STATUS} value={status} onChange={setStatus} labels={STATUS_LABEL} />
      </div>
      <div className="table-wrap" ref={ref}>
        {loading && !data ? <Loading /> : (
          <table className="data">
            <thead>
              <tr>
                <SortTh k="cve" label="CVE" sort={sort} order={order} onSort={onSort} />
                <th>Tài sản bị ảnh hưởng</th>
                <th>Công nghệ / phiên bản</th>
                <SortTh k="risk" label="Risk" sort={sort} order={order} onSort={onSort} />
                <th>Người phụ trách</th>
                <th>Kế hoạch</th>
                <SortTh k="due" label="Hạn" sort={sort} order={order} onSort={onSort} />
                <th>Trạng thái</th>
                <th>Bằng chứng</th>
                <SortTh k="updated" label="Cập nhật" sort={sort} order={order} onSort={onSort} />
              </tr>
            </thead>
            <tbody>
              {data?.items.map((k: any) => (
                <tr key={k.id} onClick={() => setSp((p) => { p.set("case", k.id); return p; })}>
                  <td className="mono"><b>{k.cve_id}</b><br /><Sev s={k.cve?.severity} /> {k.cve?.kev?.in_kev && <span className="badge kev">KEV</span>}</td>
                  <td style={{ fontSize: 13 }}>{k.affected_assets?.slice(0, 3).map((a: any) => a.hostname || a.asset_id).join(", ") || <span className="muted">—</span>}
                    {k.affected_assets?.length > 3 && <span className="muted"> +{k.affected_assets.length - 3}</span>}</td>
                  <td style={{ fontSize: 13 }}>{[...new Set(k.affected_assets?.map((a: any) => `${a.component?.product ?? ""} ${a.component?.version ?? ""}`))].slice(0, 2).join(", ") || "—"}</td>
                  <td><Level l={k.risk?.level} /><div className="muted" style={{ fontSize: 11 }}>{k.risk?.score}</div></td>
                  <td>{k.assignee ?? <span className="muted">—</span>}</td>
                  <td><div className="desc-cell" style={{ maxWidth: 220 }}>{k.plan ?? <span className="muted">—</span>}</div></td>
                  <td>{k.due_date ?? "—"}</td>
                  <td><Status s={k.status} /></td>
                  <td>{k.evidence?.length ?? 0}</td>
                  <td style={{ whiteSpace: "nowrap" }}>{fmtDay(k.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data && data.items.length === 0 && <div className="empty">Chưa có case nào. Accept CVE ở tab Vulnerability News để bắt đầu đánh giá.</div>}
      </div>
      {data && <Pager page={page} size={25} total={data.total} onPage={setPage} />}
    </div>
  );
}
