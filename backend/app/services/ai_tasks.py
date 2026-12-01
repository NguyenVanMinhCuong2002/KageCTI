"""AI Task Manager.

Creates idempotent AI research tasks, dispatches them to the ``ai`` queue
(consumed by the isolated ai-agent service), and validates + stores the
JSON results the agent sends back.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from pydantic import BaseModel, Field, HttpUrl, ValidationError

from app.core.utils import utcnow
from app.services.audit import audit
from app.services.config_store import get_config
from app.services.enrichment import needs_ai_research
from app.services.notifications import notify

log = logging.getLogger(__name__)

TASK_TYPES = ["cve_research", "patch_research", "mitigation"]


# ---------- Result contract (what the agent must return) ----------
class Source(BaseModel):
    url: HttpUrl
    title: str | None = None
    publisher: str | None = None
    retrieved_at: str | None = None
    is_official: bool = False


class AffectedItem(BaseModel):
    vendor: str | None = None
    product: str
    affected_versions: str | None = None
    fixed_version: str | None = None


class PatchInfo(BaseModel):
    available: bool = False
    fixed_versions: list[AffectedItem] = Field(default_factory=list)
    advisory_urls: list[str] = Field(default_factory=list)
    update_instructions: str | None = None


class Mitigation(BaseModel):
    text: str
    url: str | None = None
    type: str | None = None  # config, network, workaround, detection


class Exploit(BaseModel):
    url: str
    description: str | None = None
    maturity: str | None = None


class Validation(BaseModel):
    status: str  # validated | partially_validated | unverified | conflicting
    confidence: float = Field(ge=0, le=1)
    conflicts: list[str] = Field(default_factory=list)
    notes: str | None = None


class AIResult(BaseModel):
    cve_id: str
    summary: str | None = None
    affected: list[AffectedItem] = Field(default_factory=list)
    exploitation_conditions: str | None = None
    exploits: list[Exploit] = Field(default_factory=list)
    patch: PatchInfo = Field(default_factory=PatchInfo)
    mitigations: list[Mitigation] = Field(default_factory=list)
    sources: list[Source] = Field(min_length=1)
    validation: Validation
    collected_at: str
    model: str | None = None


# ---------- Task creation ----------
async def ai_task_budget_left(db) -> int:
    cfg = await get_config(db, "ai_agent")
    since = utcnow() - timedelta(days=1)
    used = await db.ai_tasks.count_documents({"created_at": {"$gte": since}, "trigger": "auto"})
    return max(0, int(cfg.get("max_tasks_per_day", 50)) - used)


async def should_auto_research(db, cve: dict) -> bool:
    cfg = await get_config(db, "ai_agent")
    if not (cfg.get("enabled") and cfg.get("auto_trigger")):
        return False
    if cve.get("triage_status") in ("not_affected", "closed"):
        return False
    score = (cve.get("cvss") or {}).get("score") or 0
    in_kev = (cve.get("kev") or {}).get("in_kev")
    matched = bool((cve.get("match_summary") or {}).get("asset_ids"))
    if cfg.get("only_when_assets_match") and not matched:
        return False
    published = cve.get("published")
    if not matched and published and published < utcnow() - timedelta(days=int(cfg.get("max_age_days", 30))):
        return False  # don't spend AI budget on historical backfill unless it hits our assets
    return matched or score >= float(cfg.get("min_cvss", 7.0)) or (in_kev and cfg.get("include_kev", True))


async def create_task(db, cve: dict, task_types: list[str] | None = None, trigger: str = "auto",
                      actor: str = "system") -> dict | None:
    cfg = await get_config(db, "ai_agent")
    if not cfg.get("enabled"):
        return None
    task_types = task_types or needs_ai_research(cve)
    if not task_types:
        return None
    cooldown = timedelta(hours=int(cfg.get("retry_cooldown_hours", 24)))
    # Idempotency: one task per CVE per cooldown window (manual triggers get their own key).
    window = int(utcnow().timestamp() // cooldown.total_seconds())
    key = f"{cve['cve_id']}:{trigger}:{window}" if trigger == "auto" else f"{cve['cve_id']}:manual:{utcnow().timestamp()}"
    if trigger == "auto":
        import os
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return None  # don't burn the daily budget on tasks that can only fail
        if await ai_task_budget_left(db) <= 0:
            return None
        if await db.ai_tasks.find_one({"cve_id": cve["cve_id"], "status": {"$in": ["queued", "running"]}}):
            return None
    task = {
        "idempotency_key": key, "cve_id": cve["cve_id"], "task_types": task_types,
        "agents": [a for a, on in cfg.get("agents", {}).items() if on],
        "status": "queued", "trigger": trigger, "requested_by": actor, "attempts": 0,
        "created_at": utcnow(), "updated_at": utcnow(),
    }
    try:
        res = await db.ai_tasks.insert_one(task)
    except Exception:  # duplicate key: already created for this window
        return None
    task["_id"] = res.inserted_id
    await db.cves.update_one({"cve_id": cve["cve_id"], "triage_status": "new"},
                             {"$set": {"triage_status": "enrichment"}})
    dispatch(task, cve)
    await audit(db, action="ai_task_created", category="ai_agent", actor=actor, target_type="cve",
                target_id=cve["cve_id"], details={"task_types": task_types, "trigger": trigger})
    return task


def build_context(cve: dict) -> dict:
    """Minimal, size-bounded CVE context sent to the agent (no internal asset data)."""
    return {
        "cve_id": cve["cve_id"],
        "description": (cve.get("description") or "")[:4000],
        "cvss": cve.get("cvss"),
        "cwes": cve.get("cwes", [])[:10],
        "affected": [{k: a.get(k) for k in ("vendor", "product", "package", "ecosystem", "ranges", "versions")}
                     for a in (cve.get("affected") or [])[:20]],
        "known_fixed_versions": (cve.get("patch") or {}).get("fixed_versions", [])[:20],
        "references": [r["url"] for r in (cve.get("references") or [])[:40]],
        "kev": cve.get("kev"),
    }


def dispatch(task: dict, cve: dict) -> None:
    from app.workers.celery_app import celery_app
    celery_app.send_task(
        "ai.research",
        kwargs={"task_id": str(task["_id"]), "task_types": task["task_types"], "agents": task["agents"],
                "context": build_context(cve)},
        queue="ai",
    )


# ---------- Result ingestion (called by backend worker) ----------
async def ingest_result(db, task_id: str, payload: dict) -> dict:
    from bson import ObjectId

    from app.services.cve_store import rebuild_cve

    task = await db.ai_tasks.find_one({"_id": ObjectId(task_id)})
    if not task:
        return {"ok": False, "error": "unknown task"}
    if task["status"] == "completed":           # idempotent: duplicate delivery
        return {"ok": True, "duplicate": True}

    if payload.get("error"):
        await db.ai_tasks.update_one({"_id": task["_id"]}, {"$set": {
            "status": "failed", "error": str(payload["error"])[:2000], "updated_at": utcnow(),
            "usage": payload.get("usage")}})
        await audit(db, action="ai_task_failed", category="ai_agent", actor="ai-agent", target_type="cve",
                    target_id=task["cve_id"], status="failure", details={"error": str(payload["error"])[:500]})
        await _reset_enrichment(db, task["cve_id"])
        return {"ok": False, "error": payload["error"]}

    try:
        result = AIResult.model_validate(payload.get("result") or {})
        if result.cve_id.upper() != task["cve_id"]:
            raise ValueError(f"result CVE {result.cve_id} does not match task CVE {task['cve_id']}")
    except (ValidationError, ValueError) as e:
        await db.ai_tasks.update_one({"_id": task["_id"]}, {"$set": {
            "status": "failed", "error": f"schema validation failed: {e}"[:2000], "updated_at": utcnow()}})
        await audit(db, action="ai_result_rejected", category="ai_agent", actor="ai-agent", target_type="cve",
                    target_id=task["cve_id"], status="failure", details={"reason": str(e)[:500]})
        await _reset_enrichment(db, task["cve_id"])
        return {"ok": False, "error": "invalid result"}

    data = result.model_dump(mode="json")
    v = data["validation"]
    verification_status = "validated" if v["status"] == "validated" and v["confidence"] >= 0.7 else (
        "conflicting" if v["status"] == "conflicting" else "unverified")
    finding = {
        "task_id": str(task["_id"]), "cve_id": task["cve_id"], "created_at": utcnow(),
        "collected_at": data["collected_at"], "model": data.get("model"), "data": data,
        "sources": data["sources"],
        # Human-in-the-loop: AI never decides final impact; analysts approve/reject findings.
        "verification": {"status": verification_status, "confidence": v["confidence"],
                         "by": "validation_agent", "at": utcnow(), "conflicts": v["conflicts"]},
    }
    ins = await db.ai_findings.insert_one(finding)
    await db.ai_tasks.update_one({"_id": task["_id"]}, {"$set": {
        "status": "completed", "finding_id": str(ins.inserted_id), "updated_at": utcnow(),
        "usage": payload.get("usage"), "duration_s": payload.get("duration_s")}})
    await db.cves.update_one({"cve_id": task["cve_id"]},
                             {"$set": {"ai.last_task_id": str(task["_id"]), "ai.last_finding_id": str(ins.inserted_id),
                                       "ai.updated_at": utcnow()}})
    await rebuild_cve(db, task["cve_id"], actor="ai-agent")
    await _reset_enrichment(db, task["cve_id"])
    await audit(db, action="ai_task_completed", category="ai_agent", actor="ai-agent", target_type="cve",
                target_id=task["cve_id"], details={"verification": verification_status,
                                                   "confidence": v["confidence"], "sources": len(data["sources"])})
    await notify(db, kind="ai_result", title=f"AI research done: {task['cve_id']}",
                 message=f"Patch available: {data['patch']['available']} · {len(data['mitigations'])} mitigation(s) · "
                         f"validation {verification_status} ({v['confidence']:.0%})",
                 cve_id=task["cve_id"], link=f"/vuln?cve={task['cve_id']}", setting_flag="notify_ai_results")
    return {"ok": True}


async def _reset_enrichment(db, cve_id: str) -> None:
    await db.cves.update_one({"cve_id": cve_id, "triage_status": "enrichment"}, {"$set": {"triage_status": "new"}})
