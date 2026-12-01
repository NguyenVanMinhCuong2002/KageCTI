import re
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.core.deps import CurrentUser, client_ip, require
from app.core.utils import jsonable, norm, utcnow
from app.db.mongo import get_db
from app.services import ai_tasks, workflow
from app.services.audit import audit
from app.services.export import cves_workbook
from app.services.matching import match_cve, product_key

router = APIRouter(prefix="/api/cves", tags=["cves"])

SORTS = {"published": "published", "modified": "last_modified", "cvss": "cvss.score", "epss": "epss.score",
         "first_seen": "first_seen", "cve_id": "cve_id"}
LIST_FIELDS = {"cve_id": 1, "title": 1, "description": 1, "published": 1, "last_modified": 1, "first_seen": 1,
               "cvss": 1, "severity": 1, "epss": 1, "kev": 1, "exploit.available": 1, "exploit.maturity": 1,
               "patch.status": 1, "patch.latest_fixed": 1, "mitigation.status": 1, "triage_status": 1,
               "match_summary": 1, "cwes": 1, "affected": {"$slice": 5}, "sources": 1, "authoritative": 1,
               "completeness": 1}


def tech_clause(tech: str) -> dict | None:
    """One technology filter term → condition on the CVE's affected[] entries.

    Formats:  "pkg:<ecosystem>/<package>"  exact package (OSV/GHSA ecosystems)
              "<vendor>:<product>"        vendor/product (vendor may be empty: ":product")
              "<free text>"               substring of vendor or product name
    """
    tech = tech.strip()
    if not tech:
        return None
    if tech.lower().startswith("pkg:") and "/" in tech:
        eco, _, pkg = tech[4:].partition("/")
        return {"affected": {"$elemMatch": {
            "ecosystem": {"$regex": f"^{re.escape(eco)}$", "$options": "i"},
            "package": {"$regex": f"^{re.escape(pkg)}$", "$options": "i"}}}}
    if ":" in tech:
        vendor, _, product = tech.partition(":")
        cond: dict = {}
        if product.strip():
            cond["product_norm"] = {"$in": sorted({norm(product), product_key(vendor, product)} - {""})}
        if vendor.strip():
            cond["vendor_norm"] = norm(vendor)
        return {"affected": {"$elemMatch": cond}} if cond else None
    n = re.escape(norm(tech))
    return {"affected": {"$elemMatch": {"$or": [{"vendor_norm": {"$regex": n}}, {"product_norm": {"$regex": n}}]}}}


def build_query(q: str | None, severity: list[str] | None, kev: bool | None, exploit: bool | None,
                patch_status: list[str] | None, status: list[str] | None, vendor: str | None, product: str | None,
                matched: bool | None, days: int | None, min_cvss: float | None, min_epss: float | None,
                source: str | None, tech: list[str] | None = None, tech_mode: str = "any") -> dict:
    query: dict = {}
    clauses = [c for c in (tech_clause(t) for t in (tech or [])[:50]) if c]
    if clauses:
        query["$and"] = [{"$or": clauses}] if tech_mode != "all" else clauses
    if q:
        q = q.strip()
        if re.fullmatch(r"(?i)cve-\d{4}-\d+", q):
            query["cve_id"] = q.upper()
        elif re.fullmatch(r"(?i)cve-[\d-]*", q):
            query["cve_id"] = {"$regex": "^" + re.escape(q.upper())}
        else:
            query["$text"] = {"$search": q}
    if severity:
        query["severity"] = {"$in": [s.upper() for s in severity]}
    if kev is not None:
        query["kev.in_kev"] = kev
    if exploit is not None:
        query["exploit.available"] = exploit
    if patch_status:
        query["patch.status"] = {"$in": patch_status}
    if status:
        query["triage_status"] = {"$in": status}
    if vendor:
        query["affected.vendor_norm"] = {"$regex": re.escape(vendor.lower().replace(" ", "_"))}
    if product:
        query["affected.product_norm"] = {"$regex": re.escape(product.lower().replace(" ", "_"))}
    if matched is True:
        query["match_summary.asset_ids.0"] = {"$exists": True}
    elif matched is False:
        query["match_summary.asset_ids.0"] = {"$exists": False}
    if days:
        query["published"] = {"$gte": utcnow() - timedelta(days=days)}
    if min_cvss is not None:
        query["cvss.score"] = {"$gte": min_cvss}
    if min_epss is not None:
        query["epss.score"] = {"$gte": min_epss}
    if source:
        query["sources"] = source
    return query


def _filters(
    q: str | None = None, severity: list[str] | None = Query(None), kev: bool | None = None,
    exploit: bool | None = None, patch_status: list[str] | None = Query(None), status: list[str] | None = Query(None),
    vendor: str | None = None, product: str | None = None, matched: bool | None = None, days: int | None = None,
    min_cvss: float | None = None, min_epss: float | None = None, source: str | None = None,
    tech: list[str] | None = Query(None, description="Technology filter, repeatable (OR by default)"),
    tech_mode: str = Query("any", pattern="^(any|all)$"),
):
    return build_query(q, severity, kev, exploit, patch_status, status, vendor, product, matched, days, min_cvss,
                       min_epss, source, tech, tech_mode)


@router.get("")
async def list_cves(query: dict = Depends(_filters), sort: str = "published", order: str = "desc",
                    page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=200),
                    _: CurrentUser = Depends(require("cve:read"))):
    db = get_db()
    total = await db.cves.count_documents(query)
    cursor = db.cves.find(query, LIST_FIELDS).sort(SORTS.get(sort, "published"), -1 if order == "desc" else 1) \
        .skip((page - 1) * size).limit(size)
    return {"total": total, "page": page, "size": size, "items": [jsonable(c) async for c in cursor]}


@router.get("/technologies")
async def technologies(q: str = Query("", max_length=60), limit: int = Query(20, le=50),
                       _: CurrentUser = Depends(require("cve:read"))):
    """Autocomplete for the technology filter: vendor/product pairs seen in collected CVEs."""
    db = get_db()
    n = norm(q)
    match: dict = {"affected.0": {"$exists": True}}
    if n:
        rx = {"$regex": re.escape(n)}
        match = {"$or": [{"affected.vendor_norm": rx}, {"affected.product_norm": rx}]}
    pipeline = [
        {"$match": match}, {"$project": {"affected": 1}}, {"$unwind": "$affected"},
        *([{"$match": {"$or": [{"affected.vendor_norm": {"$regex": re.escape(n)}},
                               {"affected.product_norm": {"$regex": re.escape(n)}}]}}] if n else []),
        {"$group": {"_id": {"v": "$affected.vendor_norm", "p": "$affected.product_norm",
                            "e": "$affected.ecosystem", "pkg": "$affected.package"},
                    "vendor": {"$first": "$affected.vendor"}, "product": {"$first": "$affected.product"},
                    "cves": {"$sum": 1}}},
        {"$sort": {"cves": -1}}, {"$limit": limit},
    ]
    out = []
    async for r in await db.cves.aggregate(pipeline):
        k = r["_id"]
        if k.get("e") and k.get("pkg"):
            value, label = f"pkg:{k['e']}/{k['pkg']}", f"{k['pkg']} ({k['e']})"
        else:
            value = f"{k.get('v') or ''}:{k.get('p') or ''}"
            label = " ".join(x for x in (r.get("vendor"), r.get("product")) if x) or value
        out.append({"value": value, "label": label, "cves": r["cves"]})
    return out


@router.get("/export")
async def export_cves(request: Request, query: dict = Depends(_filters), limit: int = Query(5000, le=20000),
                      user: CurrentUser = Depends(require("cve:export"))):
    db = get_db()
    cves = [c async for c in db.cves.find(query).sort("published", -1).limit(limit)]
    data = cves_workbook(cves)
    await audit(db, action="export_cves", category="export", actor=user.username, actor_id=user.id,
                ip=client_ip(request), details={"rows": len(cves), "filters": jsonable(query)})
    return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f"attachment; filename=cves-{utcnow():%Y%m%d-%H%M}.xlsx"})


@router.get("/{cve_id}")
async def get_cve(cve_id: str, _: CurrentUser = Depends(require("cve:read"))):
    db = get_db()
    cve_id = cve_id.upper()
    cve = await db.cves.find_one({"cve_id": cve_id})
    if not cve:
        raise HTTPException(404, "CVE not found")
    matches = await match_cve(db, cve, persist=False)
    history = [jsonable(h) async for h in db.cve_history.find({"cve_id": cve_id}).sort("ts", -1).limit(50)]
    sources = [jsonable({k: v for k, v in s.items() if k != "raw"})
               async for s in db.cve_sources.find({"cve_id": cve_id}, {"fragment": 0})]
    findings = [jsonable(f) async for f in db.ai_findings.find({"cve_id": cve_id}).sort("created_at", -1).limit(10)]
    tasks = [jsonable(t) async for t in db.ai_tasks.find({"cve_id": cve_id}).sort("created_at", -1).limit(10)]
    case = await db.vulnerability_cases.find_one({"cve_id": cve_id})
    return {"cve": jsonable(cve), "matches": jsonable(matches), "history": history, "sources": sources,
            "ai_findings": findings, "ai_tasks": tasks, "case": jsonable(case) if case else None}


class EvidenceIn(BaseModel):
    type: str = "note"          # note | scan | config | screenshot_url | ticket
    content: str | None = Field(None, max_length=5000)
    url: str | None = None


class AcceptIn(BaseModel):
    note: str | None = None


class NotAffectedIn(BaseModel):
    reason: str = Field(min_length=3, max_length=2000)
    evidence: list[EvidenceIn] = []


@router.post("/{cve_id}/accept")
async def accept(cve_id: str, body: AcceptIn, request: Request, user: CurrentUser = Depends(require("cve:triage"))):
    case = await workflow.accept_cve(get_db(), cve_id.upper(), user, body.note, client_ip(request))
    return jsonable(case)


@router.post("/{cve_id}/not-affected")
async def not_affected(cve_id: str, body: NotAffectedIn, request: Request,
                       user: CurrentUser = Depends(require("cve:triage"))):
    case = await workflow.mark_not_affected_from_news(get_db(), cve_id.upper(), user, body.reason,
                                                      [e.model_dump() for e in body.evidence], client_ip(request))
    return jsonable(case)


@router.post("/{cve_id}/refresh")
async def refresh(cve_id: str, request: Request, user: CurrentUser = Depends(require("cve:triage"))):
    from app.workers.celery_app import celery_app
    celery_app.send_task("cti.collect_specific", kwargs={"cve_ids": [cve_id.upper()], "actor": user.username})
    await audit(get_db(), action="cve_refresh_requested", category="cve_update", actor=user.username,
                target_type="cve", target_id=cve_id.upper(), ip=client_ip(request))
    return {"queued": True}


class ResearchIn(BaseModel):
    task_types: list[str] = Field(default_factory=lambda: list(ai_tasks.TASK_TYPES))


@router.post("/{cve_id}/ai-research")
async def research(cve_id: str, body: ResearchIn, user: CurrentUser = Depends(require("ai:run"))):
    db = get_db()
    cve = await db.cves.find_one({"cve_id": cve_id.upper()})
    if not cve:
        raise HTTPException(404, "CVE not found")
    if bad := set(body.task_types) - set(ai_tasks.TASK_TYPES):
        raise HTTPException(400, f"Unknown task types {bad}")
    task = await ai_tasks.create_task(db, cve, body.task_types, trigger="manual", actor=user.username)
    if not task:
        raise HTTPException(409, "AI agent is disabled")
    return jsonable(task)
