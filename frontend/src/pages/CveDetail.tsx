import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Drawer, Loading, PatchBadge, Sev, Status, useToast } from "../components/ui";
import { api, fmtDate, fmtDay, pct } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useFetch } from "../lib/hooks";
import { GlitchTitle } from "../vfx/components";
import { impactFrame, speedBurst } from "../vfx/sakuga";
import { NotAffectedModal } from "./Vuln";

function rangeText(r: any) {
  const parts = [];
  if (r.start_including) parts.push(`≥ ${r.start_including}`);
  if (r.start_excluding) parts.push(`> ${r.start_excluding}`);
  if (r.end_including) parts.push(`≤ ${r.end_including}`);
  if (r.end_excluding) parts.push(`< ${r.end_excluding}`);
  if (r.exact) parts.push(`= ${r.exact}`);
  return parts.join(", ") || r.raw || "all versions";
}

export default function CveDetail({ cveId, onClose }: { cveId: string; onClose: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const [, setSp] = useSearchParams();
  const { data, loading, reload } = useFetch(() => api.get(`/cves/${cveId}`), [cveId]);
  const [notAff, setNotAff] = useState(false);
  const [showSrc, setShowSrc] = useState(false);

  const act = async (fn: () => Promise<unknown>, msg: string, el?: HTMLElement) => {
    speedBurst(el ?? null);
    try {
      await fn();
      toast(msg);
      reload();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };

  if (loading && !data) return <Drawer onClose={onClose}><Loading /></Drawer>;
  if (!data) return <Drawer onClose={onClose}><div className="empty">Không tìm thấy {cveId}</div></Drawer>;
  const c = data.cve;
  const running = data.ai_tasks.find((t: any) => ["queued", "running"].includes(t.status));

  return (
    <Drawer onClose={onClose}>
      <div className="sub muted" style={{ letterSpacing: ".2em", fontSize: 12 }}>CVE DOSSIER · 調査ファイル</div>
      <GlitchTitle as="h2" text={c.cve_id} />
      <div className="flex wrap mt">
        <Sev s={c.severity} />
        <Status s={c.triage_status} />
        {c.kev?.in_kev && <span className="badge kev">CISA KEV</span>}
        {c.exploit?.available && <span className="badge exploit">Exploit: {c.exploit.maturity}</span>}
        <PatchBadge s={c.patch?.status} />
        {!c.authoritative && <span className="badge warn">Chưa có nguồn chính thức</span>}
        <span className="muted" style={{ fontSize: 12 }}>Nguồn: {c.sources?.join(", ")}</span>
      </div>

      <div className="btn-row mt">
        {can("cve:triage") && ["new", "enrichment", "not_affected"].includes(c.triage_status) && (
          <button className="btn green" onClick={(e) => act(() => api.post(`/cves/${cveId}/accept`, {}), "Đã đưa vào danh sách đánh giá", e.currentTarget)}>✓ Accept</button>
        )}
        {can("cve:triage") && ["new", "enrichment"].includes(c.triage_status) && (
          <button className="btn ghost" onClick={() => setNotAff(true)}>Not Affected</button>
        )}
        {data.case && (
          <button className="btn purple" onClick={() => setSp((p) => { p.delete("cve"); p.set("tab", "affected"); p.set("case", data.case.id); return p; })}>
            → Mở case ({data.case.status})
          </button>
        )}
        {can("ai:run") && (
          <button className="btn pink" disabled={!!running}
            onClick={(e) => { impactFrame("var(--neon-purple)"); act(() => api.post(`/cves/${cveId}/ai-research`, {}), "Đã tạo AI Research Task", e.currentTarget); }}>
            {running ? `AI đang chạy… (${running.progress ?? running.status})` : "✦ AI Research"}
          </button>
        )}
        {can("cve:triage") && <button className="btn ghost" onClick={() => act(() => api.post(`/cves/${cveId}/refresh`), "Đã yêu cầu cập nhật từ nguồn")}>↻ Refresh nguồn</button>}
      </div>

      {c.title && <h3 style={{ marginBottom: 0 }}>{c.title}</h3>}
      <div className="section">
        <h4>Description</h4>
        <p style={{ whiteSpace: "pre-wrap", margin: 0 }}>{c.description ?? <i className="muted">Chưa có mô tả</i>}</p>
      </div>

      <div className="section">
        <h4>Scoring & Threat</h4>
        <dl className="kv">
          <dt>CVSS</dt><dd><b>{c.cvss?.score ?? "—"}</b> (v{c.cvss?.version}) <span className="mono muted">{c.cvss?.vector}</span> <small className="muted">· {c.cvss?.source}</small></dd>
          <dt>CWE</dt><dd>{c.cwes?.length ? c.cwes.map((w: string) => <a key={w} href={`https://cwe.mitre.org/data/definitions/${w.split("-")[1]}.html`} target="_blank" rel="noreferrer" style={{ marginRight: 8 }}>{w}</a>) : "—"}</dd>
          <dt>EPSS</dt><dd>{pct(c.epss?.score)} <span className="muted">(percentile {pct(c.epss?.percentile)}, {c.epss?.date ?? "—"})</span></dd>
          <dt>KEV</dt><dd>{c.kev?.in_kev ? <>Thêm ngày {c.kev.date_added} · hạn {c.kev.due_date} · ransomware: {c.kev.ransomware}<br /><span className="muted">{c.kev.required_action}</span></> : "Không"}</dd>
          <dt>Exploit / PoC</dt><dd>{c.exploit?.refs?.length ? <div className="refs">{c.exploit.refs.slice(0, 8).map((u: string) => <a key={u} href={u} target="_blank" rel="noreferrer noopener">{u}</a>)}</div> : (c.exploit?.in_the_wild ? "Khai thác thực tế (KEV)" : "Chưa ghi nhận")}</dd>
          <dt>Published</dt><dd>{fmtDate(c.published)} · cập nhật {fmtDate(c.last_modified)} · thu thập lần đầu {fmtDate(c.first_seen)}</dd>
        </dl>
      </div>

      <div className="section">
        <h4>Affected products & versions</h4>
        {c.affected?.length ? (
          <table className="data">
            <thead><tr><th>Vendor / Ecosystem</th><th>Product / Package</th><th>Affected versions</th><th>Nguồn</th></tr></thead>
            <tbody>
              {c.affected.slice(0, 40).map((a: any, i: number) => (
                <tr key={i} style={{ cursor: "default" }}>
                  <td>{a.vendor ?? a.ecosystem ?? "—"}</td><td>{a.product ?? a.package}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{[...(a.ranges ?? []).map(rangeText), ...(a.versions ?? []).slice(0, 8)].join(" | ") || "unknown"}</td>
                  <td className="muted">{a.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <div className="callout warn">Chưa có thông tin sản phẩm/phiên bản bị ảnh hưởng.</div>}
      </div>

      <div className="section">
        <h4>Đối chiếu Asset Inventory</h4>
        {data.matches.length === 0 ? <div className="muted">Không có tài sản nào khớp sản phẩm bị ảnh hưởng.</div> : (
          <table className="data">
            <thead><tr><th>Asset</th><th>Thành phần</th><th>Kết quả</th><th>Lý do</th><th>Môi trường</th><th>Exposure</th></tr></thead>
            <tbody>
              {data.matches.map((m: any, i: number) => (
                <tr key={i} style={{ cursor: "default" }}>
                  <td><b>{m.hostname ?? m.asset_id}</b><div className="muted" style={{ fontSize: 12 }}>{m.ip}</div></td>
                  <td>{m.component.product} {m.component.version}</td>
                  <td><span className={`badge ${m.result === "potentially_affected" ? "lvl-critical" : m.result === "unknown" ? "warn" : "ok"}`}>
                    {m.result === "potentially_affected" ? "Potentially affected" : m.result === "unknown" ? "Requires review" : "Not affected"}</span></td>
                  <td style={{ fontSize: 13 }}>{m.reason}</td><td>{m.environment}</td><td>{m.exposure}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="section">
        <h4>Patch · Fixed version</h4>
        <dl className="kv">
          <dt>Trạng thái</dt><dd><PatchBadge s={c.patch?.status} /></dd>
          <dt>Fixed versions</dt><dd>{c.patch?.fixed_versions?.length ? c.patch.fixed_versions.slice(0, 20).map((f: any, i: number) => (
            <div key={i}><b>{f.product}</b> <span className="mono">{f.version}</span> <small className="muted">({f.source}{f.inferred ? ", suy ra" : ""})</small></div>)) : "—"}</dd>
          <dt>Patch / Advisory</dt><dd className="refs">{c.patch?.refs?.length ? c.patch.refs.slice(0, 12).map((u: string) => <a key={u} href={u} target="_blank" rel="noreferrer noopener">{u}</a>) : "—"}</dd>
        </dl>
      </div>

      <div className="section">
        <h4>Mitigation</h4>
        {c.mitigation?.items?.length ? (
          <ul className="list">{c.mitigation.items.map((m: any, i: number) => (
            <li key={i}>{m.text} {m.url && <a href={m.url} target="_blank" rel="noreferrer noopener">[link]</a>} <small className="muted">({m.source})</small></li>))}</ul>
        ) : <div className="muted">Chưa có biện pháp giảm thiểu từ nguồn chính thức.</div>}
        {c.mitigation?.ai_items?.length > 0 && (
          <div className="callout mt"><b>Đề xuất từ AI</b> <span className="badge ai">cần chuyên viên xác nhận</span>
            <ul className="list">{c.mitigation.ai_items.map((m: any, i: number) => (
              <li key={i}>{m.text} {m.url && <a href={m.url} target="_blank" rel="noreferrer noopener">[nguồn]</a>} <small className="muted">({m.verification})</small></li>))}</ul>
          </div>
        )}
      </div>

      <AiFindings findings={data.ai_findings} tasks={data.ai_tasks} onChange={reload} />

      <div className="section">
        <h4>References ({c.references?.length ?? 0})</h4>
        <div className="refs">
          {c.references?.slice(0, 60).map((r: any) => (
            <a key={r.url} href={r.url} target="_blank" rel="noreferrer noopener">
              {r.kinds?.filter((k: string) => k !== "reference").map((k: string) => `[${k}] `)}{r.url}
            </a>
          ))}
        </div>
      </div>

      <div className="section">
        <h4>Lịch sử thay đổi & nguồn dữ liệu</h4>
        <div className="timeline">
          {data.history.slice(0, 15).map((h: any) => (
            <div key={h.id} className="ev">
              <b>{h.action}</b> bởi {h.actor} <small>· {fmtDate(h.ts)}</small>
              {h.changed_fields?.length > 0 && <div className="muted" style={{ fontSize: 12 }}>Trường thay đổi: {h.changed_fields.join(", ")}</div>}
            </div>
          ))}
        </div>
        <button className="btn sm ghost" onClick={() => setShowSrc(!showSrc)}>{showSrc ? "Ẩn" : "Xem"} provenance nguồn</button>
        {showSrc && (
          <table className="data mt">
            <thead><tr><th>Nguồn</th><th>Lấy lần đầu</th><th>Cập nhật</th><th>Kiểm tra</th><th>SHA-256 nội dung</th></tr></thead>
            <tbody>{data.sources.map((s: any) => (
              <tr key={s.source} style={{ cursor: "default" }}><td>{s.source}</td><td>{fmtDay(s.first_fetched_at)}</td><td>{fmtDate(s.fetched_at)}</td>
                <td>{fmtDate(s.checked_at)}</td><td className="mono" style={{ fontSize: 11 }}>{s.hash?.slice(0, 16)}…</td></tr>))}</tbody>
          </table>
        )}
      </div>
      {notAff && <NotAffectedModal cveId={cveId} onClose={() => setNotAff(false)} onDone={reload} />}
    </Drawer>
  );
}

function AiFindings({ findings, tasks, onChange }: { findings: any[]; tasks: any[]; onChange: () => void }) {
  const { can } = useAuth();
  const toast = useToast();
  const review = async (id: string, decision: string) => {
    try {
      await api.post(`/ai/findings/${id}/review`, { decision });
      toast(`Finding ${decision}`);
      onChange();
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };
  if (!findings.length && !tasks.length) return null;
  return (
    <div className="section">
      <h4>AI Research ✦</h4>
      <div className="callout warn" style={{ marginBottom: 10 }}>
        Kết quả AI chỉ mang tính tham khảo: luôn kèm nguồn, thời gian thu thập và trạng thái xác minh. Kết luận ảnh hưởng cuối cùng do chuyên viên bảo mật quyết định.
      </div>
      {tasks.slice(0, 5).map((t: any) => (
        <div key={t.id} className="muted" style={{ fontSize: 13 }}>
          Task {t.task_types.join("+")} · <b className={t.status === "failed" ? "pink" : "cyan"}>{t.status}</b> {t.progress && `(${t.progress})`} · {fmtDate(t.created_at)}
          {t.error && <span className="pink"> — {t.error}</span>}
          {t.usage && <span> · {t.usage.calls} calls, {t.usage.web_searches} searches</span>}
        </div>
      ))}
      {findings.map((f: any) => {
        const d = f.data;
        return (
          <div key={f.id} className="panel mt">
            <div className="flex between wrap">
              <div>
                <span className={`badge ${f.verification.status === "approved" || f.verification.status === "validated" ? "ok" : f.verification.status === "rejected" ? "muted" : "warn"}`}>
                  {f.verification.status}</span>{" "}
                <span className="muted">confidence {Math.round((f.verification.confidence ?? 0) * 100)}% · thu thập {fmtDate(f.collected_at)} · {f.model}</span>
              </div>
              {can("ai:run") && !["approved", "rejected"].includes(f.verification.status) && (
                <div className="btn-row">
                  <button className="btn sm green" onClick={() => review(f.id, "approved")}>Approve</button>
                  <button className="btn sm pink" onClick={() => review(f.id, "rejected")}>Reject</button>
                </div>
              )}
            </div>
            {d.summary && <p>{d.summary}</p>}
            {d.exploitation_conditions && <p><b>Điều kiện khai thác:</b> {d.exploitation_conditions}</p>}
            <dl className="kv">
              <dt>Patch</dt><dd>{d.patch.available ? "Có" : "Chưa có / không tìm thấy"} {d.patch.update_instructions && <div className="muted">{d.patch.update_instructions}</div>}</dd>
              <dt>Fixed versions</dt><dd>{d.patch.fixed_versions.map((x: any, i: number) => <div key={i}>{x.vendor} {x.product}: <span className="mono">{x.fixed_version ?? "?"}</span> <small className="muted">(affected {x.affected_versions ?? "?"})</small></div>)}</dd>
              <dt>Mitigations</dt><dd><ul className="list">{d.mitigations.map((m: any, i: number) => <li key={i}>{m.text}</li>)}</ul></dd>
              {d.validation.conflicts?.length > 0 && <><dt>Mâu thuẫn</dt><dd className="pink">{d.validation.conflicts.join("; ")}</dd></>}
              <dt>Nguồn</dt><dd className="refs">{f.sources.map((s: any) => <a key={s.url} href={s.url} target="_blank" rel="noreferrer noopener">{s.is_official ? "★ " : ""}{s.title || s.url}</a>)}</dd>
            </dl>
          </div>
        );
      })}
    </div>
  );
}
