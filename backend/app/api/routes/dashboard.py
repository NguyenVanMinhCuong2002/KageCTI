from datetime import timedelta

from fastapi import APIRouter, Depends, Query

from app.core.deps import CurrentUser, require
from app.core.utils import jsonable, utcnow
from app.db.mongo import get_db

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary")
async def summary(_: CurrentUser = Depends(require("dashboard:read"))):
    db = get_db()
    now = utcnow()
    c = db.cves.count_documents
    k = db.vulnerability_cases.count_documents
    return {
        "total_cves": await c({}),
        # "new" = newly published (first_seen would count every backfilled record as new)
        "new_today": await c({"published": {"$gte": now - timedelta(days=1)}}),
        "new_week": await c({"published": {"$gte": now - timedelta(days=7)}}),
        "new_month": await c({"published": {"$gte": now - timedelta(days=30)}}),
        "pending_review": await k({"status": "pending_review"}),
        "affected": await k({"status": "affected"}),
        "in_remediation": await k({"status": {"$in": ["remediation", "verification"]}}),
        "closed": await k({"status": "closed"}),
        "not_affected": await k({"status": "not_affected"}),
        "patch_unverified": await c({"patch.status": {"$in": ["none", "ai_unverified"]},
                                     "triage_status": {"$nin": ["not_affected", "closed"]}}),
        "kev_total": await c({"kev.in_kev": True}),
        "matched_assets_cves": await c({"match_summary.asset_ids.0": {"$exists": True},
                                        "triage_status": {"$in": ["new", "enrichment"]}}),
        "ai_tasks_running": await db.ai_tasks.count_documents({"status": {"$in": ["queued", "running"]}}),
        "assets": await db.assets.count_documents({}),
    }


@router.get("/charts")
async def charts(days: int = Query(30, ge=7, le=365), _: CurrentUser = Depends(require("dashboard:read"))):
    db = get_db()
    since = utcnow() - timedelta(days=days)

    async def agg(coll, pipeline):
        return [r async for r in await db[coll].aggregate(pipeline)]

    by_tech = await agg("vulnerability_cases", [
        {"$match": {"status": {"$nin": ["not_affected"]}}},
        {"$unwind": "$affected_assets"},
        {"$group": {"_id": {"$ifNull": ["$affected_assets.component.product", "unknown"]},
                    "cases": {"$addToSet": "$cve_id"}}},
        {"$project": {"name": "$_id", "count": {"$size": "$cases"}, "_id": 0}},
        {"$sort": {"count": -1}}, {"$limit": 12}])
    if not by_tech:   # no cases yet: fall back to collected CVEs by vendor
        by_tech = await agg("cves", [
            {"$match": {"first_seen": {"$gte": since}}}, {"$unwind": "$affected"},
            {"$group": {"_id": {"$ifNull": ["$affected.vendor", "$affected.ecosystem"]}, "c": {"$addToSet": "$cve_id"}}},
            {"$match": {"_id": {"$ne": None}}},
            {"$project": {"name": "$_id", "count": {"$size": "$c"}, "_id": 0}}, {"$sort": {"count": -1}}, {"$limit": 12}])

    trend = await agg("cves", [
        {"$match": {"published": {"$gte": since}}},
        {"$group": {"_id": {"d": {"$dateToString": {"format": "%Y-%m-%d", "date": "$published"}}, "s": "$severity"},
                    "n": {"$sum": 1}}},
        {"$sort": {"_id.d": 1}}])
    trend_rows: dict[str, dict] = {}
    for r in trend:
        row = trend_rows.setdefault(r["_id"]["d"], {"date": r["_id"]["d"]})
        row[(r["_id"]["s"] or "UNKNOWN").lower()] = r["n"]

    cvss = await agg("cves", [
        {"$match": {"cvss.score": {"$ne": None}}},
        {"$bucket": {"groupBy": "$cvss.score", "boundaries": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10.01],
                     "default": "other", "output": {"count": {"$sum": 1}}}}])
    cvss_dist = [{"range": f"{int(b['_id'])}-{min(int(b['_id']) + 1, 10)}", "count": b["count"]}
                 for b in cvss if b["_id"] != "other"]

    snaps = [s async for s in db.risk_snapshots.find({"ts": {"$gte": since}}).sort("ts", 1)]
    # one point per day (last snapshot of the day) to keep the chart readable
    risk_by_day: dict[str, dict] = {}
    for s in snaps:
        d = s["ts"].strftime("%Y-%m-%d")
        risk_by_day[d] = {"date": d, "total_risk": s["total_risk"], "avg_risk": s.get("avg_risk", 0),
                          "open_cases": s["open_cases"], **s["by_level"]}

    if len(risk_by_day) < 2:   # young deployment: show each snapshot instead of daily points
        risk_by_day = {str(i): {"date": s["ts"].strftime("%m-%d %H:%M"), "total_risk": s["total_risk"],
                                "avg_risk": s.get("avg_risk", 0), "open_cases": s["open_cases"], **s["by_level"]}
                       for i, s in enumerate(snaps[-60:])}

    status_counts = {r["_id"]: r["n"] for r in await agg("vulnerability_cases", [
        {"$group": {"_id": "$status", "n": {"$sum": 1}}}])}
    closed_trend = await agg("remediations", [
        {"$match": {"ts": {"$gte": since}}},
        {"$group": {"_id": {"d": {"$dateToString": {"format": "%Y-%m-%d", "date": "$ts"}}, "s": "$step"},
                    "n": {"$sum": 1}}}, {"$sort": {"_id.d": 1}}])
    rem_rows: dict[str, dict] = {}
    for r in closed_trend:
        row = rem_rows.setdefault(r["_id"]["d"], {"date": r["_id"]["d"]})
        row[r["_id"]["s"]] = r["n"]

    kev_epss = await agg("cves", [
        {"$match": {"epss.score": {"$ne": None}}},
        {"$bucket": {"groupBy": "$epss.score", "boundaries": [0, 0.01, 0.1, 0.3, 0.5, 0.7, 1.01],
                     "default": "other",
                     "output": {"total": {"$sum": 1}, "kev": {"$sum": {"$cond": ["$kev.in_kev", 1, 0]}}}}}])
    labels = {0: "<1%", 0.01: "1-10%", 0.1: "10-30%", 0.3: "30-50%", 0.5: "50-70%", 0.7: "≥70%"}
    top_epss = [jsonable(c) async for c in db.cves.find(
        {"triage_status": {"$nin": ["not_affected", "closed"]}, "epss.score": {"$ne": None}},
        {"cve_id": 1, "epss": 1, "kev.in_kev": 1, "cvss.score": 1, "match_summary.asset_ids": 1}
    ).sort("epss.score", -1).limit(10)]

    return {
        "by_technology": by_tech,
        "trend": list(trend_rows.values()),
        "cvss_distribution": cvss_dist,
        "risk_trend": list(risk_by_day.values()),
        "remediation": {"status": status_counts, "trend": list(rem_rows.values())},
        "kev_epss": [{"bucket": labels.get(b["_id"], str(b["_id"])), "total": b["total"], "kev": b["kev"]}
                     for b in kev_epss if b["_id"] != "other"],
        "top_epss": top_epss,
    }


@router.get("/top-risks")
async def top_risks(_: CurrentUser = Depends(require("dashboard:read"))):
    db = get_db()
    items = [c async for c in db.vulnerability_cases.find(
        {"status": {"$nin": ["closed", "not_affected"]}}, {"history": 0}).sort("risk.score", -1).limit(8)]
    return jsonable(items)
