import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { Level, Loading, Status } from "../components/ui";
import { api, pct } from "../lib/api";
import { AXIS, CATEGORICAL, GRID, SEVERITY_COLORS, SEVERITY_ORDER, TOOLTIP } from "../lib/chartTheme";
import { useFetch, useInterval } from "../lib/hooks";
import { CountUp, GlitchTitle, PanelStage } from "../vfx/components";

const STATS: [string, string, string, string, string?][] = [
  ["total_cves", "Tổng CVE thu thập", "accent-cyan", "総"],
  ["new_today", "CVE mới (24h)", "accent-pink", "新", "/vuln?days=1"],
  ["new_week", "CVE mới (7 ngày)", "accent-purple", "週", "/vuln?days=7"],
  ["new_month", "CVE mới (30 ngày)", "accent-purple", "月", "/vuln?days=30"],
  ["pending_review", "Chờ đánh giá", "accent-yellow", "待", "/vuln?tab=affected&status=pending_review"],
  ["affected", "Xác nhận ảnh hưởng", "accent-pink", "影", "/vuln?tab=affected&status=affected"],
  ["in_remediation", "Đang xử lý", "accent-orange", "修", "/vuln?tab=affected&status=remediation&status=verification"],
  ["closed", "Đã khắc phục", "accent-green", "済", "/vuln?tab=affected&status=closed"],
  ["patch_unverified", "Chưa xác minh bản vá", "accent-yellow", "未", "/vuln?patch_status=none&patch_status=ai_unverified"],
  ["kev_total", "CISA KEV", "accent-pink", "危", "/vuln?kev=true"],
];

const WF = ["pending_review", "affected", "remediation", "verification", "closed", "not_affected"];

export default function Dashboard() {
  const [days, setDays] = useState(30);
  const nav = useNavigate();
  const summary = useFetch(() => api.get("/dashboard/summary"), []);
  const charts = useFetch(() => api.get("/dashboard/charts", { days }), [days]);
  const top = useFetch(() => api.get("/dashboard/top-risks"), []);
  useInterval(() => { summary.reload(); charts.reload(); top.reload(); }, 60000);
  const s = summary.data;
  const c = charts.data;

  return (
    <div>
      <div className="page-head">
        <div>
          <div className="sub">総覧 · Security posture overview</div>
          <GlitchTitle text="Threat Dashboard" />
        </div>
        <div className="btn-row">
          {[7, 30, 90, 180].map((d) => (
            <button key={d} className={`chip ${days === d ? "on" : ""}`} onClick={() => setDays(d)}>{d} ngày</button>
          ))}
          {s && <span className="badge ai">AI tasks đang chạy: {s.ai_tasks_running}</span>}
        </div>
      </div>

      {!s ? <Loading /> : (
        <PanelStage className="grid grid-stats" deps={[!!s]}>
          {STATS.map(([k, label, accent, kanji, link]) => (
            <div key={k} className={`panel stat ${accent}`} style={{ cursor: link ? "pointer" : "default" }}
              onClick={() => link && nav(link)}>
              <div className="label">{label}</div>
              <div className="value"><CountUp value={s[k] ?? 0} /></div>
              <div className="kanji">{kanji}</div>
            </div>
          ))}
        </PanelStage>
      )}

      {!c ? <Loading /> : (
        <PanelStage className="grid grid-2 mt" deps={[!!c]}>
          <div className="panel">
            <h3>Risk Trend <span className="jp">open cases by risk level · từ Risk Snapshot</span></h3>
            {c.risk_trend.length < 2 ? <Empty msg="Cần ít nhất 2 snapshot (tạo sau mỗi lần đánh giá/xử lý & hằng ngày)." /> : (
              <ResponsiveContainer width="100%" height={240}>
                <AreaChart data={c.risk_trend} margin={{ left: -10, right: 8 }}>
                  <CartesianGrid {...GRID} vertical={false} />
                  <XAxis dataKey="date" {...AXIS} />
                  <YAxis {...AXIS} allowDecimals={false} />
                  <Tooltip {...TOOLTIP} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  {SEVERITY_ORDER.map((l) => (
                    <Area key={l} type="monotone" dataKey={l} stackId="r" name={l} stroke={SEVERITY_COLORS[l]} strokeWidth={2}
                      fill={SEVERITY_COLORS[l]} fillOpacity={0.25} />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            )}
            {c.risk_trend.length >= 2 && (
              <ResponsiveContainer width="100%" height={110}>
                <LineChart data={c.risk_trend} margin={{ left: -10, right: 8 }}>
                  <CartesianGrid {...GRID} vertical={false} />
                  <XAxis dataKey="date" hide />
                  <YAxis {...AXIS} domain={[0, 100]} />
                  <Tooltip {...TOOLTIP} />
                  <Line type="monotone" dataKey="avg_risk" name="Avg risk score" stroke="#b967ff" strokeWidth={2} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="panel">
            <h3>Vulnerability Trend <span className="jp">CVE công bố theo ngày · theo severity</span></h3>
            {c.trend.length === 0 ? <Empty /> : (
              <ResponsiveContainer width="100%" height={350}>
                <BarChart data={c.trend} margin={{ left: -10, right: 8 }}>
                  <CartesianGrid {...GRID} vertical={false} />
                  <XAxis dataKey="date" {...AXIS} />
                  <YAxis {...AXIS} allowDecimals={false} />
                  <Tooltip {...TOOLTIP} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  {SEVERITY_ORDER.map((l) => (
                    <Bar key={l} dataKey={l} stackId="s" name={l} fill={SEVERITY_COLORS[l]} stroke="#160f2e" strokeWidth={1} />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="panel">
            <h3>Distribution by Technology <span className="jp">số CVE theo công nghệ</span></h3>
            {c.by_technology.length === 0 ? <Empty /> : (
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={c.by_technology} layout="vertical" margin={{ left: 30, right: 20 }}>
                  <CartesianGrid {...GRID} horizontal={false} />
                  <XAxis type="number" {...AXIS} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" {...AXIS} width={120} />
                  <Tooltip {...TOOLTIP} />
                  <Bar dataKey="count" name="CVEs" fill={CATEGORICAL[0]} radius={[0, 4, 4, 0]} barSize={14}
                    label={{ position: "right", fill: "#e9e4ff", fontSize: 11 }} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="panel">
            <h3>CVSS Distribution <span className="jp">phân bố điểm CVSS</span></h3>
            {c.cvss_distribution.length === 0 ? <Empty /> : (
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={c.cvss_distribution} margin={{ left: -10, right: 8 }}>
                  <CartesianGrid {...GRID} vertical={false} />
                  <XAxis dataKey="range" {...AXIS} />
                  <YAxis {...AXIS} allowDecimals={false} />
                  <Tooltip {...TOOLTIP} />
                  <Bar dataKey="count" name="CVEs" fill={CATEGORICAL[1]} radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="panel">
            <h3>Remediation Progress <span className="jp">tiến độ khắc phục</span></h3>
            <div className="flow">
              {WF.map((st) => (
                <div key={st} className={`node ${st === "closed" ? "done" : ""}`} style={{ cursor: "pointer" }}
                  onClick={() => nav(`/vuln?tab=affected&status=${st}`)}>
                  <Status s={st} /> <b style={{ marginLeft: 6 }}>{c.remediation.status[st] ?? 0}</b>
                </div>
              ))}
            </div>
            <Progress status={c.remediation.status} />
            {c.remediation.trend.length > 0 && (
              <ResponsiveContainer width="100%" height={180}>
                <BarChart data={c.remediation.trend} margin={{ left: -10, right: 8 }}>
                  <CartesianGrid {...GRID} vertical={false} />
                  <XAxis dataKey="date" {...AXIS} />
                  <YAxis {...AXIS} allowDecimals={false} />
                  <Tooltip {...TOOLTIP} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="remediation" stackId="x" name="→ remediation" fill={CATEGORICAL[5]} stroke="#160f2e" />
                  <Bar dataKey="verification" stackId="x" name="→ verification" fill={CATEGORICAL[3]} stroke="#160f2e" />
                  <Bar dataKey="closed" stackId="x" name="→ closed" fill={CATEGORICAL[4]} stroke="#160f2e" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="panel">
            <h3>KEV & EPSS Overview <span className="jp">khả năng bị khai thác</span></h3>
            {c.kev_epss.length === 0 ? <Empty /> : (
              <ResponsiveContainer width="100%" height={170}>
                <BarChart data={c.kev_epss} margin={{ left: -10, right: 8 }}>
                  <CartesianGrid {...GRID} vertical={false} />
                  <XAxis dataKey="bucket" {...AXIS} />
                  <YAxis {...AXIS} allowDecimals={false} scale="sqrt" />
                  <Tooltip {...TOOLTIP} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="total" name="CVE (theo EPSS)" fill={CATEGORICAL[0]} radius={[4, 4, 0, 0]} />
                  <Bar dataKey="kev" name="Trong KEV" fill={CATEGORICAL[1]} radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
            <table className="data mt">
              <thead><tr><th>Top EPSS (open)</th><th>EPSS</th><th>CVSS</th><th>KEV</th><th>Assets</th></tr></thead>
              <tbody>
                {c.top_epss.map((x: any) => (
                  <tr key={x.cve_id} onClick={() => nav(`/vuln?cve=${x.cve_id}`)}>
                    <td className="mono">{x.cve_id}</td><td>{pct(x.epss?.score)}</td><td>{x.cvss?.score ?? "—"}</td>
                    <td>{x.kev?.in_kev ? <span className="badge kev">KEV</span> : ""}</td>
                    <td>{x.match_summary?.asset_ids?.length ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </PanelStage>
      )}

      <div className="panel mt">
        <h3>Top Risk Cases <span className="jp">ưu tiên xử lý</span></h3>
        {!top.data ? <Loading /> : top.data.length === 0 ? <Empty msg="Chưa có case nào được Accept." /> : (
          <table className="data">
            <thead><tr><th>CVE</th><th>Risk</th><th>Score</th><th>Status</th><th>Assets</th><th>Assignee</th><th>Due</th></tr></thead>
            <tbody>
              {top.data.map((k: any) => (
                <tr key={k.id} onClick={() => nav(`/vuln?tab=affected&case=${k.id}`)}>
                  <td className="mono">{k.cve_id}</td><td><Level l={k.risk?.level} /></td><td>{k.risk?.score}</td>
                  <td><Status s={k.status} /></td><td>{k.affected_assets?.length ?? 0}</td>
                  <td>{k.assignee ?? <span className="muted">—</span>}</td><td>{k.due_date ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function Progress({ status }: { status: Record<string, number> }) {
  const open = ["pending_review", "affected", "remediation", "verification"].reduce((a, k) => a + (status[k] ?? 0), 0);
  const closed = status.closed ?? 0;
  const total = open + closed;
  const p = total ? Math.round((closed / total) * 100) : 0;
  return (
    <div style={{ margin: "10px 0 14px" }}>
      <div className="flex between" style={{ fontSize: 13 }}><span className="muted">Đã đóng / tổng case ảnh hưởng</span><b>{p}%</b></div>
      <div style={{ height: 10, background: "var(--bg-0)", border: "1px solid var(--line)", marginTop: 4 }}>
        <div style={{ width: `${p}%`, height: "100%", background: "linear-gradient(90deg,#b967ff,#17b25d)", transition: "width 1s" }} />
      </div>
    </div>
  );
}

function Empty({ msg = "Chưa có dữ liệu" }: { msg?: string }) {
  return <div className="empty">{msg}</div>;
}
