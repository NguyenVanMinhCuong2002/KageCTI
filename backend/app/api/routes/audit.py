import re
from datetime import datetime

from fastapi import APIRouter, Depends, Query

from app.core.deps import CurrentUser, require
from app.core.utils import jsonable
from app.db.mongo import get_db

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
async def list_audit(q: str | None = None, category: list[str] | None = Query(None), actor: str | None = None,
                     status: str | None = None, target_id: str | None = None, start: datetime | None = None,
                     end: datetime | None = None, page: int = Query(1, ge=1), size: int = Query(50, le=500),
                     _: CurrentUser = Depends(require("audit:read"))):
    db = get_db()
    query: dict = {}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"action": rx}, {"actor": rx}, {"target_id": rx}]
    if category:
        query["category"] = {"$in": category}
    if actor:
        query["actor"] = actor
    if status:
        query["status"] = status
    if target_id:
        query["target_id"] = target_id
    if start or end:
        query["ts"] = {**({"$gte": start} if start else {}), **({"$lte": end} if end else {})}
    total = await db.audit_logs.count_documents(query)
    items = [a async for a in db.audit_logs.find(query).sort("ts", -1).skip((page - 1) * size).limit(size)]
    return {"total": total, "page": page, "size": size, "items": jsonable(items)}


@router.get("/categories")
async def categories(_: CurrentUser = Depends(require("audit:read"))):
    from app.services.audit import CATEGORIES
    return sorted(CATEGORIES)
