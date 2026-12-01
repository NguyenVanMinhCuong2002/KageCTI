"""Risk Engine: configurable weighted score 0-100 per (CVE, asset) and per case."""
from __future__ import annotations

from app.core.utils import utcnow
from app.services.config_store import get_config

LEVELS = ["critical", "high", "medium", "low"]


def score_asset_risk(cve: dict, asset: dict | None, cfg: dict) -> dict:
    w = cfg["weights"]
    total_w = sum(w.values()) or 1.0
    cvss = ((cve.get("cvss") or {}).get("score") or 0) / 10.0
    epss = ((cve.get("epss") or {}).get("score") or 0.0)
    kev = 1.0 if (cve.get("kev") or {}).get("in_kev") else 0.0
    asset = asset or {}
    crit = cfg["criticality_map"].get((asset.get("criticality") or "medium").lower(), 0.5)
    expo = cfg["exposure_map"].get((asset.get("exposure") or "internal").lower(), 0.4)
    biz = cfg["business_impact_map"].get((asset.get("business_impact") or "medium").lower(), 0.5)
    factors = {"cvss": cvss, "epss": epss, "kev": kev, "criticality": crit, "exposure": expo, "business_impact": biz}
    score = sum(w.get(k, 0) * v for k, v in factors.items()) / total_w * 100
    if (cve.get("exploit") or {}).get("available") and not kev:
        score += cfg.get("exploit_bonus", 0)
    score = round(min(100.0, max(0.0, score)), 1)
    return {"score": score, "level": level_for(score, cfg), "factors": {k: round(v, 3) for k, v in factors.items()}}


def level_for(score: float, cfg: dict) -> str:
    t = cfg["thresholds"]
    if score >= t["critical"]:
        return "critical"
    if score >= t["high"]:
        return "high"
    if score >= t["medium"]:
        return "medium"
    return "low"


async def score_case(db, case: dict, cve: dict | None = None) -> dict:
    cfg = await get_config(db, "risk_scoring")
    cve = cve or await db.cves.find_one({"cve_id": case["cve_id"]}) or {}
    asset_ids = [a["asset_id"] for a in case.get("affected_assets", [])]
    assets = [a async for a in db.assets.find({"asset_id": {"$in": asset_ids}})] if asset_ids else []
    per_asset = [{"asset_id": a["asset_id"], **score_asset_risk(cve, a, cfg)} for a in assets]
    if per_asset:
        top = max(per_asset, key=lambda r: r["score"])
        risk = {"score": top["score"], "level": top["level"], "factors": top["factors"], "per_asset": per_asset}
    else:
        base = score_asset_risk(cve, None, cfg)
        risk = {**base, "per_asset": []}
    if case.get("risk_override"):
        risk["override"] = case["risk_override"]
        risk["level"] = case["risk_override"].get("level", risk["level"])
    risk["computed_at"] = utcnow()
    return risk


OPEN_STATUSES = ["pending_review", "affected", "remediation", "verification"]


async def take_snapshot(db, reason: str = "scheduled", actor: str = "system") -> dict:
    by_level = {lvl: 0 for lvl in LEVELS}
    by_status: dict[str, int] = {}
    total = 0.0
    open_cases = 0
    async for c in db.vulnerability_cases.find({}, {"status": 1, "risk": 1}):
        by_status[c["status"]] = by_status.get(c["status"], 0) + 1
        if c["status"] in OPEN_STATUSES:
            open_cases += 1
            lvl = (c.get("risk") or {}).get("level", "low")
            by_level[lvl] = by_level.get(lvl, 0) + 1
            total += (c.get("risk") or {}).get("score", 0)
    snap = {
        "ts": utcnow(), "reason": reason, "actor": actor,
        "total_risk": round(total, 1), "open_cases": open_cases,
        "avg_risk": round(total / open_cases, 1) if open_cases else 0.0,
        "by_level": by_level, "by_status": by_status,
    }
    await db.risk_snapshots.insert_one(snap)
    return snap
