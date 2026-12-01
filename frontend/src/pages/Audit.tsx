import { Fragment, useEffect, useMemo, useState } from "react";
import { Chips, Loading, Pager } from "../components/ui";
import { api, fmtDate } from "../lib/api";
import { useDebounced, useFetch } from "../lib/hooks";
import { GlitchTitle, useCascade } from "../vfx/components";

const LABELS: Record<string, string> = {
  auth: "Login/Logout", cve_collection: "CVE Collection", cve_update: "CVE Update", triage: "Accept/Not Affected",
  assessment: "Assessment", remediation: "Remediation", verification: "Verification", ai_agent: "AI Agent",
  asset: "Asset Changes", user: "User Activities", settings: "Settings", export: "Export",
};

export default function Audit() {
  const cats = useFetch(() => api.get<string[]>("/audit/categories"), []);
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const [cat, setCat] = useState<string[]>([]);
  const [status, setStatus] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<string | null>(null);
  const params = useMemo(() => ({
    q: dq, category: cat, status, start: start ? new Date(start).toISOString() : undefined,
    end: end ? new Date(end + "T23:59:59").toISOString() : undefined,
  }), [dq, cat, status, start, end]);
  useEffect(() => setPage(1), [params]);
  const { data, loading } = useFetch(() => api.get("/audit", { ...params, page, size: 50 }), [params, page]);
  const ref = useCascade<HTMLDivElement>(data);

  return (
    <div>
      <div className="page-head"><div><div className="sub">監査 · Activity history</div><GlitchTitle text="Audit Trail" /></div></div>
      <div className="panel">
        <div className="filters">
          <input type="search" placeholder="Hành động / người thực hiện / đối tượng…" value={q} onChange={(e) => setQ(e.target.value)} />
          <select value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Mọi kết quả</option><option value="success">success</option><option value="failure">failure</option></select>
          <input type="date" value={start} onChange={(e) => setStart(e.target.value)} />
          <span className="muted">→</span>
          <input type="date" value={end} onChange={(e) => setEnd(e.target.value)} />
        </div>
        <div className="filters"><Chips options={cats.data ?? []} value={cat} onChange={setCat} labels={LABELS} /></div>
        <div className="table-wrap" ref={ref}>
          {loading && !data ? <Loading /> : (
            <table className="data">
              <thead><tr><th>Thời gian</th><th>Người thực hiện</th><th>Nhóm</th><th>Hành động</th><th>Đối tượng</th><th>Kết quả</th><th>IP</th></tr></thead>
              <tbody>
                {data?.items.map((a: any) => (
                  <Fragment key={a.id}>
                    <tr onClick={() => setOpen(open === a.id ? null : a.id)}>
                      <td style={{ whiteSpace: "nowrap" }}>{fmtDate(a.ts)}</td>
                      <td><b>{a.actor}</b></td>
                      <td><span className="badge muted">{LABELS[a.category] ?? a.category}</span></td>
                      <td className="mono">{a.action}</td>
                      <td className="mono">{a.target_type ? `${a.target_type}:${a.target_id}` : "—"}</td>
                      <td><span className={`badge ${a.status === "success" ? "ok" : "lvl-critical"}`}>{a.status}</span></td>
                      <td className="mono muted">{a.ip ?? ""}</td>
                    </tr>
                    {open === a.id && (
                      <tr style={{ cursor: "default" }}>
                        <td colSpan={7}>
                          {a.changes && <><b className="cyan">Nội dung thay đổi</b>
                            <table className="data"><tbody>{Object.entries(a.changes).map(([k, v]: any) => (
                              <tr key={k} style={{ cursor: "default" }}><td className="mono">{k}</td>
                                <td className="mono pink" style={{ fontSize: 12 }}>{JSON.stringify(v?.from)?.slice(0, 400)}</td>
                                <td className="mono cyan" style={{ fontSize: 12 }}>{JSON.stringify(v?.to)?.slice(0, 400)}</td></tr>))}</tbody></table></>}
                          {a.details && <pre className="mono" style={{ whiteSpace: "pre-wrap", fontSize: 12, margin: 0 }}>{JSON.stringify(a.details, null, 2).slice(0, 4000)}</pre>}
                          {!a.changes && !a.details && <span className="muted">Không có chi tiết</span>}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
          {data && data.items.length === 0 && <div className="empty">Không có sự kiện</div>}
        </div>
        {data && <Pager page={page} size={50} total={data.total} onPage={setPage} />}
      </div>
    </div>
  );
}
