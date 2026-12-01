"""Notifications, global search and AI finding review."""
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.core.deps import CurrentUser, client_ip, get_current_user, require
from app.core.utils import jsonable, oid, utcnow
from app.db.mongo import get_db
from app.services.audit import audit
from app.services.cve_store import rebuild_cve

router = APIRouter(prefix="/api", tags=["misc"])


def _visible(user: CurrentUser) -> dict:
    return {"$or": [{"user": None}, {"user": user.username}]}


@router.get("/notifications")
async def notifications(unread: bool = False, limit: int = Query(30, le=200),
                        user: CurrentUser = Depends(get_current_user)):
    db = get_db()
    q = _visible(user)
    if unread:
        q = {"$and": [q, {"read_by": {"$ne": user.username}}]}
    items = [n async for n in db.notifications.find(q).sort("created_at", -1).limit(limit)]
    for n in items:
        n["read"] = user.username in n.get("read_by", [])
        n.pop("read_by", None)
    count = await db.notifications.count_documents({"$and": [_visible(user), {"read_by": {"$ne": user.username}}]})
    return {"unread": count, "items": jsonable(items)}


@router.post("/notifications/read")
async def mark_read(ids: list[str] | None = None, user: CurrentUser = Depends(get_current_user)):
    q = _visible(user)
    if ids:
        q = {"$and": [q, {"_id": {"$in": [oid(i) for i in ids]}}]}
    await get_db().notifications.update_many(q, {"$addToSet": {"read_by": user.username}})
    return {"ok": True}


@router.get("/search")
async def search(q: str = Query(min_length=2, max_length=100), user: CurrentUser = Depends(get_current_user)):
    db = get_db()
    rx = {"$regex": re.escape(q), "$options": "i"}
    out: dict = {"cves": [], "assets": [], "cases": []}
    if user.can("cve:read"):
        cq = {"cve_id": {"$regex": "^" + re.escape(q.upper())}} if q.upper().startswith("CVE-") else {"$text": {"$search": q}}
        out["cves"] = jsonable([c async for c in db.cves.find(cq, {"cve_id": 1, "severity": 1, "cvss.score": 1,
                                                                   "title": 1, "description": 1}).limit(8)])
        for c in out["cves"]:
            c["description"] = (c.get("description") or "")[:140]
    if user.can("asset:read"):
        out["assets"] = jsonable([a async for a in db.assets.find(
            {"$or": [{"asset_id": rx}, {"hostname": rx}, {"ip": rx}, {"product": rx}]},
            {"asset_id": 1, "hostname": 1, "ip": 1, "product": 1, "version": 1}).limit(6)])
    if user.can("case:read"):
        out["cases"] = jsonable([c async for c in db.vulnerability_cases.find(
            {"$or": [{"cve_id": rx}, {"affected_assets.hostname": rx}]},
            {"cve_id": 1, "status": 1, "risk.level": 1}).limit(6)])
    return out


class FindingReview(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")
    note: str | None = Field(None, max_length=2000)


@router.post("/ai/findings/{finding_id}/review")
async def review_finding(finding_id: str, body: FindingReview, request: Request,
                         user: CurrentUser = Depends(require("ai:run"))):
    db = get_db()
    f = await db.ai_findings.find_one({"_id": oid(finding_id)})
    if not f:
        raise HTTPException(404, "Finding not found")
    await db.ai_findings.update_one({"_id": f["_id"]}, {"$set": {
        "verification.status": body.decision, "verification.by": user.username, "verification.at": utcnow(),
        "verification.note": body.note}})
    await rebuild_cve(db, f["cve_id"], actor=user.username)
    await audit(db, action=f"ai_finding_{body.decision}", category="ai_agent", actor=user.username, actor_id=user.id,
                target_type="cve", target_id=f["cve_id"], ip=client_ip(request), details={"finding": finding_id})
    return {"ok": True}


@router.get("/ai/tasks")
async def ai_tasks(status: str | None = None, cve_id: str | None = None,
                   _: CurrentUser = Depends(require("cve:read"))):
    q: dict = {}
    if status:
        q["status"] = status
    if cve_id:
        q["cve_id"] = cve_id.upper()
    return jsonable([t async for t in get_db().ai_tasks.find(q).sort("created_at", -1).limit(100)])
