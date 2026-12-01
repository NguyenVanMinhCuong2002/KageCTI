"""Workflow Engine for the vulnerability lifecycle.

CVE:  new → enrichment → pending_review → affected | not_affected
Case: pending_review → affected → remediation → verification → closed
                     ↘ not_affected            verification ✗ → remediation
"""
from __future__ import annotations

from fastapi import HTTPException

from app.core.utils import utcnow
from app.services.audit import audit
from app.services.matching import NOT_AFFECTED, match_cve
from app.services.notifications import notify
from app.services.risk import score_case, take_snapshot

TRANSITIONS: dict[str, dict[str, str]] = {
    # from_status: {to_status: required_permission}
    "pending_review": {"affected": "case:write", "not_affected": "case:write"},
    "affected": {"remediation": "case:write", "not_affected": "case:write"},
    "remediation": {"verification": "case:write", "affected": "case:write"},
    "verification": {"closed": "case:verify", "remediation": "case:verify"},
    "not_affected": {"pending_review": "case:write"},
    "closed": {"remediation": "case:verify"},
}
REQUIRES_EVIDENCE = {"not_affected", "verification", "closed"}
REQUIRES_REASON = {"not_affected"}
CATEGORY = {"affected": "assessment", "not_affected": "assessment", "pending_review": "triage",
            "remediation": "remediation", "verification": "verification", "closed": "verification"}


async def accept_cve(db, cve_id: str, user, note: str | None = None, ip: str | None = None) -> dict:
    cve = await db.cves.find_one({"cve_id": cve_id})
    if not cve:
        raise HTTPException(404, "CVE not found")
    existing = await db.vulnerability_cases.find_one({"cve_id": cve_id})
    if existing and existing["status"] != "not_affected":
        raise HTTPException(409, f"Case already exists with status {existing['status']}")
    matches = await match_cve(db, cve)
    affected_assets = [_asset_entry(m) for m in matches if m["result"] != NOT_AFFECTED]
    now = utcnow()
    hist = {"ts": now, "from": existing["status"] if existing else "new", "to": "pending_review",
            "by": user.username, "note": note}
    if existing:
        await db.vulnerability_cases.update_one({"_id": existing["_id"]}, {
            "$set": {"status": "pending_review", "affected_assets": affected_assets, "updated_at": now},
            "$push": {"history": hist}})
        case = await db.vulnerability_cases.find_one({"_id": existing["_id"]})
    else:
        case = {
            "cve_id": cve_id, "status": "pending_review", "affected_assets": affected_assets,
            "assignee": None, "plan": None, "due_date": None, "evidence": [], "history": [hist],
            "created_by": user.username, "created_at": now, "updated_at": now,
            "cve_snapshot": {"severity": cve.get("severity"), "cvss": cve.get("cvss"),
                             "description": (cve.get("description") or "")[:500]},
        }
        res = await db.vulnerability_cases.insert_one(case)
        case["_id"] = res.inserted_id
    risk = await score_case(db, case, cve)
    await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$set": {"risk": risk}})
    await db.cves.update_one({"cve_id": cve_id}, {"$set": {
        "triage_status": "pending_review", "case_id": str(case["_id"]),
        "triage": {"decision": "accepted", "by": user.username, "at": now, "note": note}}})
    await audit(db, action="cve_accepted", category="triage", actor=user.username, actor_id=user.id,
                target_type="cve", target_id=cve_id, ip=ip,
                details={"assets": len(affected_assets), "risk": risk["level"], "note": note})
    await take_snapshot(db, reason=f"accept {cve_id}", actor=user.username)
    return await db.vulnerability_cases.find_one({"_id": case["_id"]})


async def mark_not_affected_from_news(db, cve_id: str, user, reason: str, evidence: list[dict],
                                      ip: str | None = None) -> dict:
    if not reason.strip():
        raise HTTPException(400, "Reason is required")
    cve = await db.cves.find_one({"cve_id": cve_id})
    if not cve:
        raise HTTPException(404, "CVE not found")
    case = await db.vulnerability_cases.find_one({"cve_id": cve_id})
    if case:
        return await transition(db, case, "not_affected", user, reason=reason, evidence=evidence, ip=ip)
    now = utcnow()
    case = {
        "cve_id": cve_id, "status": "not_affected", "affected_assets": [], "assignee": None,
        "evidence": [_ev(e, user) for e in evidence], "resolution": {"reason": reason, "by": user.username, "at": now},
        "history": [{"ts": now, "from": "new", "to": "not_affected", "by": user.username, "note": reason}],
        "created_by": user.username, "created_at": now, "updated_at": now,
        "risk": {"score": 0, "level": "low"},
        "cve_snapshot": {"severity": cve.get("severity"), "cvss": cve.get("cvss")},
    }
    res = await db.vulnerability_cases.insert_one(case)
    await db.assessments.insert_one({"case_id": str(res.inserted_id), "cve_id": cve_id, "ts": now,
                                     "result": "not_affected", "by": user.username, "reason": reason,
                                     "evidence": case["evidence"]})
    await db.cves.update_one({"cve_id": cve_id}, {"$set": {
        "triage_status": "not_affected", "case_id": str(res.inserted_id),
        "triage": {"decision": "not_affected", "by": user.username, "at": now, "reason": reason}}})
    await audit(db, action="cve_not_affected", category="triage", actor=user.username, actor_id=user.id,
                target_type="cve", target_id=cve_id, ip=ip, details={"reason": reason, "evidence": len(evidence)})
    return await db.vulnerability_cases.find_one({"_id": res.inserted_id})


async def transition(db, case: dict, to: str, user, *, reason: str | None = None, evidence: list[dict] | None = None,
                     ip: str | None = None, extra: dict | None = None) -> dict:
    frm = case["status"]
    allowed = TRANSITIONS.get(frm, {})
    if to not in allowed:
        raise HTTPException(400, f"Transition {frm} → {to} is not allowed")
    if not user.can(allowed[to]):
        raise HTTPException(403, f"Missing permission: {allowed[to]}")
    evidence = evidence or []
    if to in REQUIRES_REASON and not (reason or "").strip():
        raise HTTPException(400, "A reason is required")
    if to in REQUIRES_EVIDENCE and not evidence and not case.get("evidence"):
        raise HTTPException(400, "Evidence is required for this step")

    now = utcnow()
    ev = [_ev(e, user) for e in evidence]
    sets: dict = {"status": to, "updated_at": now}
    if extra:
        sets.update(extra)
    if to == "closed":
        sets["closed_at"] = now
    if to == "not_affected":
        sets["resolution"] = {"reason": reason, "by": user.username, "at": now}
    update = {"$set": sets, "$push": {"history": {"ts": now, "from": frm, "to": to, "by": user.username,
                                                    "note": reason}}}
    if ev:
        update["$push"]["evidence"] = {"$each": ev}
    await db.vulnerability_cases.update_one({"_id": case["_id"]}, update)

    case_id = str(case["_id"])
    if to in ("affected", "not_affected"):
        await db.assessments.insert_one({"case_id": case_id, "cve_id": case["cve_id"], "ts": now, "result": to,
                                         "by": user.username, "reason": reason, "evidence": ev})
    if to in ("remediation", "verification", "closed") or (frm == "verification" and to == "remediation"):
        await db.remediations.insert_one({"case_id": case_id, "cve_id": case["cve_id"], "ts": now,
                                          "step": to, "from": frm, "by": user.username, "note": reason,
                                          "evidence": ev, "passed": None if to != "closed" else True,
                                          "failed_verification": frm == "verification" and to == "remediation"})
    await db.cves.update_one({"cve_id": case["cve_id"]}, {"$set": {"triage_status": to}})

    new_case = await db.vulnerability_cases.find_one({"_id": case["_id"]})
    if to not in ("closed", "not_affected"):
        risk = await score_case(db, new_case)
        await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$set": {"risk": risk}})
    await audit(db, action=f"case_{to}", category=CATEGORY.get(to, "assessment"), actor=user.username,
                actor_id=user.id, target_type="case", target_id=case["cve_id"], ip=ip,
                changes={"status": {"from": frm, "to": to}}, details={"reason": reason, "evidence": len(ev)})
    if frm == "verification" and to == "remediation":
        await notify(db, kind="task", title=f"Verification failed: {case['cve_id']}",
                     message=reason or "Returned to remediation", severity="high", cve_id=case["cve_id"],
                     user=new_case.get("assignee"), link="/vuln?tab=affected")
    await take_snapshot(db, reason=f"{case['cve_id']} {frm}→{to}", actor=user.username)
    return await db.vulnerability_cases.find_one({"_id": case["_id"]})


def _asset_entry(m: dict) -> dict:
    return {"asset_id": m["asset_id"], "hostname": m.get("hostname"), "ip": m.get("ip"),
            "component": m.get("component"), "match_result": m["result"], "reason": m.get("reason"),
            "environment": m.get("environment"), "criticality": m.get("criticality")}


def _ev(e: dict, user) -> dict:
    return {"type": e.get("type", "note"), "content": (e.get("content") or "")[:5000], "url": e.get("url"),
            "added_by": user.username, "added_at": utcnow()}
