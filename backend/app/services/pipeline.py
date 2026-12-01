"""Post-processing after a CVE is created/updated: matching, risk, notifications, AI triggers."""
from __future__ import annotations

from datetime import timedelta

from app.core.utils import parse_dt, utcnow
from app.services import ai_tasks
from app.services.config_store import get_config
from app.services.matching import POTENTIAL, UNKNOWN, match_cve
from app.services.notifications import notify
from app.services.risk import score_case


async def post_process(db, cve: dict, diff: dict, created: bool) -> None:
    matches = await match_cve(db, cve)
    cve = await db.cves.find_one({"cve_id": cve["cve_id"]})
    ncfg = await get_config(db, "notifications")
    score = (cve.get("cvss") or {}).get("score") or 0
    potential = [m for m in matches if m["result"] in (POTENTIAL, UNKNOWN)]
    # Backfills (initial sync, KEV catalogue import) must not flood users: only fresh intel notifies.
    published = cve.get("published")
    fresh = published is None or published >= utcnow() - timedelta(days=3)
    kev_added = parse_dt((cve.get("kev") or {}).get("date_added"))
    kev_fresh = kev_added is None or kev_added >= utcnow() - timedelta(days=14)

    if created and fresh and score >= float(ncfg.get("min_cvss_new_cve", 9.0)):
        await notify(db, kind="new_cve", title=f"New {cve.get('severity')} CVE: {cve['cve_id']}",
                     message=(cve.get("description") or "")[:240], severity="high",
                     cve_id=cve["cve_id"], link=f"/vuln?cve={cve['cve_id']}")
    if "kev" in diff and kev_fresh and (cve.get("kev") or {}).get("in_kev"):
        await notify(db, kind="kev", title=f"{cve['cve_id']} added to CISA KEV",
                     message=(cve["kev"].get("vulnerability_name") or "Known exploited vulnerability"),
                     severity="critical", cve_id=cve["cve_id"], link=f"/vuln?cve={cve['cve_id']}",
                     setting_flag="notify_kev")
    if potential and (created or "affected" in diff):
        hosts = ", ".join(sorted({m.get("hostname") or m["asset_id"] for m in potential})[:5])
        await notify(db, kind="asset_match", title=f"{cve['cve_id']} may affect {len(potential)} asset(s)",
                     message=f"Assets: {hosts}", severity="high", cve_id=cve["cve_id"],
                     link=f"/vuln?cve={cve['cve_id']}", setting_flag="notify_asset_match")

    # Keep open case risk in sync with the latest intel.
    case = await db.vulnerability_cases.find_one({"cve_id": cve["cve_id"]})
    if case and case["status"] not in ("closed", "not_affected"):
        old = (case.get("risk") or {}).get("level")
        risk = await score_case(db, case, cve)
        await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$set": {"risk": risk, "updated_at": utcnow()}})
        if old and old != risk["level"]:
            await notify(db, kind="risk_change", title=f"Risk changed for {cve['cve_id']}: {old} → {risk['level']}",
                         message=f"Score {risk['score']}", severity="medium", cve_id=cve["cve_id"],
                         link="/vuln?tab=affected", setting_flag="notify_risk_change")

    if await ai_tasks.should_auto_research(db, cve):
        await ai_tasks.create_task(db, cve, trigger="auto")
