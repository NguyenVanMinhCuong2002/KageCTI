import re
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api.routes.cves import EvidenceIn
from app.core.deps import CurrentUser, client_ip, require
from app.core.utils import diff_dicts, jsonable, oid, utcnow
from app.db.mongo import get_db
from app.services import workflow
from app.services.audit import audit
from app.services.export import cases_workbook
from app.services.notifications import notify
from app.services.risk import score_case

router = APIRouter(prefix="/api/cases", tags=["cases"])

SORTS = {"risk": "risk.score", "updated": "updated_at", "created": "created_at", "due": "due_date", "cve": "cve_id"}


def _query(q: str | None, status: list[str] | None, risk: list[str] | None, assignee: str | None,
           asset: str | None) -> dict:
    query: dict = {}
    if q:
        query["$or"] = [{"cve_id": {"$regex": re.escape(q.strip().upper())}},
                        {"affected_assets.hostname": {"$regex": re.escape(q), "$options": "i"}},
                        {"plan": {"$regex": re.escape(q), "$options": "i"}}]
    if status:
        query["status"] = {"$in": status}
    if risk:
        query["risk.level"] = {"$in": risk}
    if assignee:
        query["assignee"] = assignee
    if asset:
        query["affected_assets.asset_id"] = asset
    return query


def _filters(q: str | None = None, status: list[str] | None = Query(None), risk: list[str] | None = Query(None),
             assignee: str | None = None, asset: str | None = None):
    return _query(q, status, risk, assignee, asset)


@router.get("")
async def list_cases(query: dict = Depends(_filters), sort: str = "risk", order: str = "desc",
                     page: int = Query(1, ge=1), size: int = Query(25, le=200),
                     _: CurrentUser = Depends(require("case:read"))):
    db = get_db()
    total = await db.vulnerability_cases.count_documents(query)
    cursor = db.vulnerability_cases.find(query, {"history": 0}).sort(SORTS.get(sort, "risk.score"),
                                                                    -1 if order == "desc" else 1) \
        .skip((page - 1) * size).limit(size)
    items = [c async for c in cursor]
    cves = {c["cve_id"]: c async for c in get_db().cves.find(
        {"cve_id": {"$in": [i["cve_id"] for i in items]}},
        {"cve_id": 1, "severity": 1, "cvss": 1, "kev.in_kev": 1, "epss": 1, "patch.status": 1,
         "patch.latest_fixed": 1, "description": 1})}
    for i in items:
        i["cve"] = cves.get(i["cve_id"])
    return {"total": total, "page": page, "size": size, "items": jsonable(items)}


@router.get("/export")
async def export_cases(request: Request, query: dict = Depends(_filters),
                       user: CurrentUser = Depends(require("cve:export"))):
    db = get_db()
    cases = [c async for c in db.vulnerability_cases.find(query).sort("risk.score", -1).limit(20000)]
    snaps = [s async for s in db.risk_snapshots.find().sort("ts", -1).limit(1000)]
    rems = [r async for r in db.remediations.find().sort("ts", -1).limit(5000)]
    data = cases_workbook(cases, snaps, rems)
    await audit(db, action="export_cases", category="export", actor=user.username, actor_id=user.id,
                ip=client_ip(request), details={"rows": len(cases)})
    return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f"attachment; filename=affected-{utcnow():%Y%m%d-%H%M}.xlsx"})


@router.get("/{case_id}")
async def get_case(case_id: str, _: CurrentUser = Depends(require("case:read"))):
    db = get_db()
    case = await db.vulnerability_cases.find_one({"_id": oid(case_id)})
    if not case:
        raise HTTPException(404, "Case not found")
    cve = await db.cves.find_one({"cve_id": case["cve_id"]})
    assessments = [a async for a in db.assessments.find({"case_id": case_id}).sort("ts", -1)]
    rems = [r async for r in db.remediations.find({"case_id": case_id}).sort("ts", -1)]
    return jsonable({"case": case, "cve": cve, "assessments": assessments, "remediations": rems,
                     "transitions": workflow.TRANSITIONS.get(case["status"], {})})


class CasePatch(BaseModel):
    assignee: str | None = None
    plan: str | None = Field(None, max_length=10000)
    due_date: date | None = None
    risk_override: dict | None = None      # {"level": "high", "reason": "..."}
    affected_assets: list[dict] | None = None


@router.patch("/{case_id}")
async def update_case(case_id: str, body: CasePatch, request: Request,
                      user: CurrentUser = Depends(require("case:write"))):
    db = get_db()
    case = await db.vulnerability_cases.find_one({"_id": oid(case_id)})
    if not case:
        raise HTTPException(404, "Case not found")
    changes = body.model_dump(exclude_unset=True)
    if "due_date" in changes and changes["due_date"]:
        changes["due_date"] = changes["due_date"].isoformat()
    if "assignee" in changes and changes["assignee"] and not await db.users.find_one({"username": changes["assignee"]}):
        raise HTTPException(400, "Unknown assignee")
    if (ro := changes.get("risk_override")) and ro.get("level") not in ("critical", "high", "medium", "low"):
        raise HTTPException(400, "Invalid risk override level")
    diff = diff_dicts({k: case.get(k) for k in changes}, changes)
    changes["updated_at"] = utcnow()
    await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$set": changes})
    updated = await db.vulnerability_cases.find_one({"_id": case["_id"]})
    if {"risk_override", "affected_assets"} & set(changes):
        risk = await score_case(db, updated)
        await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$set": {"risk": risk}})
    await audit(db, action="case_updated", category="remediation" if "plan" in changes else "assessment",
                actor=user.username, actor_id=user.id, target_type="case", target_id=case["cve_id"],
                ip=client_ip(request), changes=diff)
    if changes.get("assignee") and changes["assignee"] != case.get("assignee"):
        await notify(db, kind="task", title=f"Assigned: {case['cve_id']}", user=changes["assignee"],
                     message=f"{user.username} assigned you to {case['cve_id']}", link="/vuln?tab=affected",
                     cve_id=case["cve_id"])
    return jsonable(await db.vulnerability_cases.find_one({"_id": case["_id"]}))


class TransitionIn(BaseModel):
    to: str
    reason: str | None = Field(None, max_length=5000)
    evidence: list[EvidenceIn] = []


@router.post("/{case_id}/transition")
async def transition(case_id: str, body: TransitionIn, request: Request,
                     user: CurrentUser = Depends(require("case:read"))):
    db = get_db()
    case = await db.vulnerability_cases.find_one({"_id": oid(case_id)})
    if not case:
        raise HTTPException(404, "Case not found")
    updated = await workflow.transition(db, case, body.to, user, reason=body.reason,
                                        evidence=[e.model_dump() for e in body.evidence], ip=client_ip(request))
    return jsonable(updated)


@router.post("/{case_id}/evidence")
async def add_evidence(case_id: str, body: EvidenceIn, request: Request,
                       user: CurrentUser = Depends(require("case:write"))):
    db = get_db()
    case = await db.vulnerability_cases.find_one({"_id": oid(case_id)})
    if not case:
        raise HTTPException(404, "Case not found")
    ev = workflow._ev(body.model_dump(), user)
    await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$push": {"evidence": ev},
                                                                   "$set": {"updated_at": utcnow()}})
    await audit(db, action="evidence_added", category="verification" if case["status"] == "verification" else "assessment",
                actor=user.username, actor_id=user.id, target_type="case", target_id=case["cve_id"],
                ip=client_ip(request), details={"type": body.type})
    return jsonable(ev)
