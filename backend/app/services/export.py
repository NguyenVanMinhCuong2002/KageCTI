"""Excel export (openpyxl) for CVEs, cases, risk and remediation progress."""
from __future__ import annotations

import io

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

HEADER_FILL = PatternFill("solid", fgColor="1B1035")
HEADER_FONT = Font(bold=True, color="00F0FF")
SEV_FILL = {"CRITICAL": "FF2A6D", "HIGH": "FF8C00", "MEDIUM": "F5D300", "LOW": "05D9E8",
            "critical": "FF2A6D", "high": "FF8C00", "medium": "F5D300", "low": "05D9E8"}


def _sheet(wb: Workbook, title: str, headers: list[str], rows: list[list], sev_col: int | None = None):
    ws = wb.create_sheet(title[:31])
    ws.append(headers)
    for c in ws[1]:
        c.fill, c.font = HEADER_FILL, HEADER_FONT
        c.alignment = Alignment(vertical="center")
    for row in rows:
        ws.append([_cell(v) for v in row])
        if sev_col is not None:
            sev = row[sev_col]
            if sev in SEV_FILL:
                ws.cell(ws.max_row, sev_col + 1).fill = PatternFill("solid", fgColor=SEV_FILL[sev])
    for i, h in enumerate(headers, 1):
        width = max([len(str(h))] + [min(len(str(_cell(r[i - 1]) or "")), 80) for r in rows[:500]])
        ws.column_dimensions[get_column_letter(i)].width = min(max(width + 2, 10), 80)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    return ws


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return "\n".join(str(x) for x in v)
    if hasattr(v, "isoformat"):
        return v.replace(tzinfo=None) if getattr(v, "tzinfo", None) else v
    return v if isinstance(v, (int, float)) else str(v)[:32000]


def _affected_str(cve: dict) -> list[str]:
    out = []
    for a in (cve.get("affected") or [])[:20]:
        rng = "; ".join(
            " ".join(f"{k.replace('_', ' ')} {v}" for k, v in r.items() if k != "raw") for r in a.get("ranges") or [])
        vers = ", ".join((a.get("versions") or [])[:10])
        out.append(f"{a.get('vendor') or a.get('ecosystem') or ''}/{a.get('product')}: {rng or vers or 'n/a'}")
    return out


def cves_workbook(cves: list[dict]) -> bytes:
    wb = Workbook()
    wb.remove(wb.active)
    headers = ["CVE ID", "Severity", "CVSS", "CVSS Vector", "EPSS", "EPSS %ile", "KEV", "Exploit", "Published",
               "Status", "Vendor/Product", "Affected Versions", "CWE", "Patch Status", "Fixed Versions",
               "Mitigation", "Matched Assets", "Description", "References"]
    rows = []
    for c in cves:
        rows.append([
            c["cve_id"], c.get("severity"), (c.get("cvss") or {}).get("score"), (c.get("cvss") or {}).get("vector"),
            (c.get("epss") or {}).get("score"), (c.get("epss") or {}).get("percentile"),
            "YES" if (c.get("kev") or {}).get("in_kev") else "", (c.get("exploit") or {}).get("maturity"),
            c.get("published"), c.get("triage_status"),
            sorted({f"{a.get('vendor') or ''} {a.get('product') or ''}".strip() for a in c.get("affected") or []})[:10],
            _affected_str(c), c.get("cwes"), (c.get("patch") or {}).get("status"),
            [f"{f.get('product')} {f.get('version')}" for f in (c.get("patch") or {}).get("fixed_versions", [])[:15]],
            [m.get("text", "")[:300] for m in (c.get("mitigation") or {}).get("items", [])[:5]],
            len((c.get("match_summary") or {}).get("asset_ids", [])),
            c.get("description"), [r["url"] for r in (c.get("references") or [])[:15]],
        ])
    _sheet(wb, "CVEs", headers, rows, sev_col=1)
    return _save(wb)


def cases_workbook(cases: list[dict], snapshots: list[dict], remediations: list[dict]) -> bytes:
    wb = Workbook()
    wb.remove(wb.active)
    headers = ["CVE ID", "Status", "Risk Level", "Risk Score", "Assignee", "Due Date", "Affected Assets",
               "Technology / Version", "Plan", "Evidence", "Created", "Updated", "Closed"]
    rows = []
    for c in cases:
        rows.append([
            c["cve_id"], c["status"], (c.get("risk") or {}).get("level"), (c.get("risk") or {}).get("score"),
            c.get("assignee"), c.get("due_date"),
            [f"{a.get('hostname') or a['asset_id']} ({a.get('match_result')})" for a in c.get("affected_assets", [])],
            [f"{(a.get('component') or {}).get('product')} {(a.get('component') or {}).get('version')}"
             for a in c.get("affected_assets", [])],
            c.get("plan"), [f"[{e.get('type')}] {e.get('content') or e.get('url')}" for e in c.get("evidence", [])],
            c.get("created_at"), c.get("updated_at"), c.get("closed_at"),
        ])
    _sheet(wb, "Affected Vulnerabilities", headers, rows, sev_col=2)
    _sheet(wb, "Risk Trend", ["Timestamp", "Total Risk", "Avg Risk", "Open Cases", "Critical", "High", "Medium", "Low", "Reason"],
           [[s["ts"], s["total_risk"], s.get("avg_risk"), s["open_cases"], s["by_level"].get("critical"),
             s["by_level"].get("high"), s["by_level"].get("medium"), s["by_level"].get("low"), s.get("reason")]
            for s in snapshots])
    _sheet(wb, "Remediation Progress", ["Timestamp", "CVE", "Step", "From", "By", "Note", "Failed Verification"],
           [[r["ts"], r["cve_id"], r["step"], r.get("from"), r.get("by"), r.get("note"),
             "YES" if r.get("failed_verification") else ""] for r in remediations])
    return _save(wb)


def _save(wb: Workbook) -> bytes:
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
