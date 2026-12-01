import csv
import io
import re

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field

from app.core.deps import CurrentUser, client_ip, require
from app.core.utils import diff_dicts, jsonable, utcnow
from app.db.mongo import get_db
from app.services.audit import audit
from app.services.matching import component_keys

router = APIRouter(prefix="/api/assets", tags=["assets"])

ENVIRONMENTS = ["production", "staging", "development", "test", "dr"]
LEVELS = ["low", "medium", "high", "critical"]
EXPOSURES = ["isolated", "internal", "dmz", "internet"]


class ComponentIn(BaseModel):
    vendor: str | None = Field(None, max_length=120)
    product: str | None = Field(None, max_length=200)
    version: str | None = Field(None, max_length=80)
    ecosystem: str | None = Field(None, max_length=40)   # PyPI, npm, Maven, Go, NuGet ...
    package: str | None = Field(None, max_length=200)
    cpe: str | None = Field(None, max_length=300)
    kind: str = "application"                           # application | os | library | firmware


class AssetIn(BaseModel):
    asset_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{2,80}$")
    name: str | None = None
    hostname: str | None = None
    ip: str | None = None
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    os: str | None = None
    os_version: str | None = None
    environment: str = "production"
    criticality: str = "medium"
    business_impact: str = "medium"
    exposure: str = "internal"
    owner: str | None = None
    tags: list[str] = []
    notes: str | None = None
    components: list[ComponentIn] = []

    def validate_enums(self):
        for field, allowed in (("environment", ENVIRONMENTS), ("criticality", LEVELS),
                               ("business_impact", LEVELS), ("exposure", EXPOSURES)):
            if getattr(self, field) not in allowed:
                raise HTTPException(400, f"{field} must be one of {allowed}")


def _components(body: AssetIn) -> list[dict]:
    comps = [c.model_dump() for c in body.components]
    if body.product:
        comps.insert(0, {"vendor": body.vendor, "product": body.product, "version": body.version, "kind": "application",
                         "primary": True})
    if body.os:
        os_vendor = {"windows": "microsoft", "ubuntu": "canonical", "rhel": "redhat", "red hat": "redhat",
                     "debian": "debian", "centos": "centos", "macos": "apple"}
        v = next((vv for k, vv in os_vendor.items() if k in body.os.lower()), None)
        comps.append({"vendor": v, "product": body.os, "version": body.os_version, "kind": "os"})
    return [c for c in comps if c.get("product") or c.get("package") or c.get("cpe")]


async def _save_components(db, asset_id: str, comps: list[dict]):
    await db.asset_components.delete_many({"asset_id": asset_id})
    docs = [{**c, **component_keys(c), "asset_id": asset_id, "updated_at": utcnow()} for c in comps]
    if docs:
        await db.asset_components.insert_many(docs)


def _rematch(asset_id: str):
    from app.workers.celery_app import celery_app
    celery_app.send_task("cti.rematch_for_asset", kwargs={"asset_id": asset_id})


@router.get("")
async def list_assets(q: str | None = None, environment: str | None = None, criticality: str | None = None,
                      exposure: str | None = None, owner: str | None = None, page: int = Query(1, ge=1),
                      size: int = Query(50, le=500), sort: str = "asset_id",
                      _: CurrentUser = Depends(require("asset:read"))):
    db = get_db()
    query: dict = {}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"asset_id": rx}, {"hostname": rx}, {"ip": rx}, {"name": rx}, {"product": rx}, {"vendor": rx}]
    for k, v in (("environment", environment), ("criticality", criticality), ("exposure", exposure), ("owner", owner)):
        if v:
            query[k] = v
    total = await db.assets.count_documents(query)
    items = [a async for a in db.assets.find(query).sort(sort, 1).skip((page - 1) * size).limit(size)]
    # attach open vulnerability counts
    ids = [a["asset_id"] for a in items]
    counts: dict[str, int] = {}
    async for row in await db.cves.aggregate([
        {"$match": {"match_summary.asset_ids": {"$in": ids}, "triage_status": {"$nin": ["not_affected", "closed"]}}},
        {"$unwind": "$match_summary.asset_ids"}, {"$match": {"match_summary.asset_ids": {"$in": ids}}},
        {"$group": {"_id": "$match_summary.asset_ids", "n": {"$sum": 1}}}]):
        counts[row["_id"]] = row["n"]
    for a in items:
        a["open_vulns"] = counts.get(a["asset_id"], 0)
    return {"total": total, "items": jsonable(items), "page": page, "size": size}


@router.get("/meta")
async def meta(_: CurrentUser = Depends(require("asset:read"))):
    return {"environments": ENVIRONMENTS, "levels": LEVELS, "exposures": EXPOSURES}


@router.get("/technologies")
async def inventory_technologies(_: CurrentUser = Depends(require("asset:read"))):
    """Distinct technologies in the inventory, in the CVE technology-filter format."""
    seen: dict[str, dict] = {}
    async for c in get_db().asset_components.find({}, {"vendor": 1, "product": 1, "ecosystem": 1, "package": 1,
                                                        "asset_id": 1}):
        if c.get("ecosystem") and c.get("package"):
            value, label = f"pkg:{c['ecosystem']}/{c['package']}", f"{c['package']} ({c['ecosystem']})"
        elif c.get("product"):
            value = f"{c.get('vendor') or ''}:{c['product']}"
            label = " ".join(x for x in (c.get("vendor"), c["product"]) if x)
        else:
            continue
        e = seen.setdefault(value, {"value": value, "label": label, "assets": set()})
        e["assets"].add(c["asset_id"])
    return sorted(({**e, "assets": len(e["assets"])} for e in seen.values()), key=lambda e: -e["assets"])


@router.get("/{asset_id}")
async def get_asset(asset_id: str, _: CurrentUser = Depends(require("asset:read"))):
    db = get_db()
    a = await db.assets.find_one({"asset_id": asset_id})
    if not a:
        raise HTTPException(404, "Asset not found")
    comps = [c async for c in db.asset_components.find({"asset_id": asset_id})]
    cves = [c async for c in db.cves.find({"match_summary.asset_ids": asset_id},
                                          {"cve_id": 1, "severity": 1, "cvss": 1, "kev.in_kev": 1, "triage_status": 1,
                                           "patch.latest_fixed": 1}).sort("cvss.score", -1).limit(500)]
    return jsonable({"asset": a, "components": comps, "cves": cves})


@router.post("")
async def create_asset(body: AssetIn, request: Request, user: CurrentUser = Depends(require("asset:write"))):
    body.validate_enums()
    db = get_db()
    if await db.assets.find_one({"asset_id": body.asset_id}):
        raise HTTPException(409, "Asset ID exists")
    doc = {**body.model_dump(exclude={"components"}), "created_at": utcnow(), "updated_at": utcnow(),
           "created_by": user.username}
    await db.assets.insert_one(doc)
    await _save_components(db, body.asset_id, _components(body))
    await audit(db, action="asset_created", category="asset", actor=user.username, actor_id=user.id,
                target_type="asset", target_id=body.asset_id, ip=client_ip(request))
    _rematch(body.asset_id)
    return jsonable(doc)


@router.put("/{asset_id}")
async def update_asset(asset_id: str, body: AssetIn, request: Request,
                       user: CurrentUser = Depends(require("asset:write"))):
    body.validate_enums()
    db = get_db()
    before = await db.assets.find_one({"asset_id": asset_id})
    if not before:
        raise HTTPException(404, "Asset not found")
    after = {**body.model_dump(exclude={"components"}), "asset_id": asset_id}
    diff = diff_dicts({k: before.get(k) for k in after}, after)
    old_comps = [{k: c.get(k) for k in ("vendor", "product", "version", "package", "ecosystem")}
                 async for c in db.asset_components.find({"asset_id": asset_id})]
    new_comps = _components(body)
    if old_comps != [{k: c.get(k) for k in ("vendor", "product", "version", "package", "ecosystem")} for c in new_comps]:
        diff["components"] = {"from": old_comps, "to": new_comps}
    await db.assets.update_one({"asset_id": asset_id}, {"$set": {**after, "updated_at": utcnow()}})
    await _save_components(db, asset_id, new_comps)
    await audit(db, action="asset_updated", category="asset", actor=user.username, actor_id=user.id,
                target_type="asset", target_id=asset_id, ip=client_ip(request), changes=diff)
    _rematch(asset_id)
    return jsonable(await db.assets.find_one({"asset_id": asset_id}))


@router.delete("/{asset_id}")
async def delete_asset(asset_id: str, request: Request, user: CurrentUser = Depends(require("asset:write"))):
    db = get_db()
    a = await db.assets.find_one({"asset_id": asset_id})
    if not a:
        raise HTTPException(404, "Asset not found")
    await db.assets.delete_one({"asset_id": asset_id})
    await db.asset_components.delete_many({"asset_id": asset_id})
    await audit(db, action="asset_deleted", category="asset", actor=user.username, actor_id=user.id,
                target_type="asset", target_id=asset_id, ip=client_ip(request), details={"snapshot": a})
    _rematch(asset_id)
    return {"ok": True}


@router.get("/{asset_id}/components")
async def components(asset_id: str, _: CurrentUser = Depends(require("asset:read"))):
    return jsonable([c async for c in get_db().asset_components.find({"asset_id": asset_id})])


@router.post("/import")
async def import_assets(request: Request, file: UploadFile = File(...),
                        user: CurrentUser = Depends(require("asset:write"))):
    """CSV columns: asset_id,name,hostname,ip,vendor,product,version,os,os_version,environment,criticality,
    business_impact,exposure,owner,tags (tags separated by ';')"""
    raw = await file.read()
    if len(raw) > 5_000_000:
        raise HTTPException(413, "File too large")
    db = get_db()
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    created, updated, errors = 0, 0, []
    for i, row in enumerate(reader, start=2):
        try:
            row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
            row["tags"] = [t for t in row.get("tags", "").split(";") if t]
            body = AssetIn(**{k: v for k, v in row.items() if v not in ("", None)})
            body.validate_enums()
            exists = await db.assets.find_one({"asset_id": body.asset_id})
            await db.assets.update_one({"asset_id": body.asset_id},
                                       {"$set": {**body.model_dump(exclude={"components"}), "updated_at": utcnow()},
                                        "$setOnInsert": {"created_at": utcnow(), "created_by": user.username}},
                                       upsert=True)
            await _save_components(db, body.asset_id, _components(body))
            updated += bool(exists)
            created += not exists
        except Exception as e:
            errors.append({"line": i, "error": str(e)[:200]})
    await audit(db, action="asset_import", category="asset", actor=user.username, actor_id=user.id,
                ip=client_ip(request), details={"created": created, "updated": updated, "errors": len(errors)})
    from app.workers.celery_app import celery_app
    celery_app.send_task("cti.rematch_all")
    return {"created": created, "updated": updated, "errors": errors[:100]}
