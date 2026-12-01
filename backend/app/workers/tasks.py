"""Background tasks: collection, matching, risk snapshots, AI sweep, AI result ingestion."""
from __future__ import annotations

import asyncio
import logging
import time

from app.core.redis import new_redis
from app.core.utils import utcnow
from app.db.mongo import task_db
from app.services.audit import audit
from app.services.config_store import get_config
from app.workers.celery_app import celery_app

log = logging.getLogger(__name__)


def run(coro):
    return asyncio.run(coro)


async def _locked(name: str, ttl: int, fn):
    """Idempotency guard: never run two instances of the same job concurrently."""
    r = new_redis()
    try:
        if not await r.set(f"lock:{name}", "1", nx=True, ex=ttl):
            return {"skipped": "already running"}
        try:
            return await fn()
        finally:
            await r.delete(f"lock:{name}")
    finally:
        await r.aclose()


COLLECTORS = {
    "nvd": "app.collectors.nvd", "cve_program": "app.collectors.cve_program", "kev": "app.collectors.kev",
    "epss": "app.collectors.epss", "osv": "app.collectors.osv", "ghsa": "app.collectors.ghsa",
    "vendor_feeds": "app.collectors.vendor_feeds", "telegram": "app.collectors.telegram",
}
SOURCE_CFG_KEY = {"kev": "cisa_kev"}


async def _collect(source: str, actor: str = "scheduler"):
    import importlib

    async with task_db() as db:
        cfg = await get_config(db, "cti_sources")
        if not cfg.get(SOURCE_CFG_KEY.get(source, source), {}).get("enabled", True):
            return {"skipped": "source disabled"}
        mod = importlib.import_module(COLLECTORS[source])
        started = time.monotonic()
        try:
            stats = await mod.collect(db)
            await audit(db, action=f"collect_{source}", category="cve_collection", actor=actor,
                        details={**stats, "duration_s": round(time.monotonic() - started, 1)})
            return stats
        except Exception as e:
            log.exception("collector %s failed", source)
            await audit(db, action=f"collect_{source}", category="cve_collection", actor=actor, status="failure",
                        details={"error": str(e)[:1000]})
            raise


def _make_collect_task(source: str):
    @celery_app.task(name=f"cti.collect_{source}", bind=True, max_retries=3, default_retry_delay=300)
    def _task(self, actor: str = "scheduler"):
        try:
            return run(_locked(f"collect:{source}", 3600, lambda: _collect(source, actor)))
        except Exception as e:
            raise self.retry(exc=e)
    return _task


for _src in COLLECTORS:
    globals()[f"collect_{_src}"] = _make_collect_task(_src)


@celery_app.task(name="cti.collect_specific")
def collect_specific(cve_ids: list[str], actor: str = "system"):
    """Fetch specific CVEs from authoritative sources (used by Telegram/vendor mentions and manual refresh)."""
    async def go():
        from app.collectors import cve_program, epss, nvd, osv
        async with task_db() as db:
            out = {}
            for name, coro in (("nvd", nvd.collect(db, cve_ids=cve_ids)),
                               ("cve_program", cve_program.collect(db, cve_ids=cve_ids)),
                               ("osv", osv.collect(db, cve_ids=cve_ids)),
                               ("epss", epss.collect(db, cve_ids=cve_ids))):
                try:
                    out[name] = await coro
                except Exception as e:
                    out[name] = {"error": str(e)[:300]}
            await audit(db, action="collect_specific", category="cve_collection", actor=actor,
                        details={"cve_ids": cve_ids[:50], "results": out})
            return out
    return run(go())


@celery_app.task(name="cti.backfill_cve_program")
def backfill_cve_program(cve_ids: list[str]):
    async def go():
        from app.collectors import cve_program
        async with task_db() as db:
            return await cve_program.collect(db, cve_ids=cve_ids)
    return run(go())


@celery_app.task(name="cti.rematch_all")
def rematch_all(cve_ids: list[str] | None = None):
    async def go():
        from app.services.matching import match_cve
        from app.services.pipeline import post_process
        async with task_db() as db:
            q = {"cve_id": {"$in": cve_ids}} if cve_ids else {"affected.0": {"$exists": True}}
            n = 0
            async for cve in db.cves.find(q).sort("published", -1).limit(50000):
                before = (cve.get("match_summary") or {}).get("asset_ids", [])
                await match_cve(db, cve)
                after = ((await db.cves.find_one({"cve_id": cve["cve_id"]}, {"match_summary": 1}))
                         .get("match_summary") or {}).get("asset_ids", [])
                if set(after) - set(before):
                    await post_process(db, cve, {"affected": True}, False)
                n += 1
            return {"rematched": n}
    return run(_locked("rematch", 3600, go))


@celery_app.task(name="cti.rematch_for_asset")
def rematch_for_asset(asset_id: str):
    async def go():
        async with task_db() as db:
            comps = [c async for c in db.asset_components.find({"asset_id": asset_id})]
            prods = list({c.get("product_norm") for c in comps} - {None, ""})
            ids = [d["cve_id"] async for d in db.cves.find(
                {"$or": [{"affected.product_norm": {"$in": prods}}, {"affected.package": {"$in": [c["package"] for c in comps if c.get("package")]}},
                         {"match_summary.asset_ids": asset_id}]}, {"cve_id": 1}).limit(20000)]
        rematch_all.delay(ids)
        return {"queued": len(ids)}
    return run(go())


@celery_app.task(name="cti.risk_snapshot")
def risk_snapshot(reason: str = "scheduled"):
    async def go():
        from app.services.risk import score_case, take_snapshot
        async with task_db() as db:
            async for case in db.vulnerability_cases.find({"status": {"$nin": ["closed", "not_affected"]}}):
                risk = await score_case(db, case)
                await db.vulnerability_cases.update_one({"_id": case["_id"]}, {"$set": {"risk": risk}})
            snap = await take_snapshot(db, reason=reason)
            snap.pop("_id", None)
            return {"total_risk": snap["total_risk"], "open_cases": snap["open_cases"]}
    return run(go())


@celery_app.task(name="cti.ai_sweep")
def ai_sweep():
    """Create AI research tasks for relevant CVEs whose patch/mitigation data is still missing."""
    async def go():
        from app.services import ai_tasks
        async with task_db() as db:
            created = 0
            q = {"triage_status": {"$in": ["new", "pending_review", "affected", "remediation"]},
                 "$or": [{"completeness.has_patch": False}, {"completeness.has_mitigation": False}]}
            async for cve in db.cves.find(q).sort([("kev.in_kev", -1), ("cvss.score", -1)]).limit(200):
                if await ai_tasks.ai_task_budget_left(db) <= 0:
                    break
                if await ai_tasks.should_auto_research(db, cve) and await ai_tasks.create_task(db, cve):
                    created += 1
            # recover tasks stuck in "running"/"queued" for too long
            stale = utcnow().timestamp() - 3 * 3600
            async for t in db.ai_tasks.find({"status": {"$in": ["queued", "running"]}}):
                if t["updated_at"].timestamp() < stale:
                    await db.ai_tasks.update_one({"_id": t["_id"]}, {"$set": {"status": "failed",
                                                 "error": "timed out", "updated_at": utcnow()}})
            return {"created": created}
    return run(go())


@celery_app.task(name="cti.ai_result", bind=True, max_retries=5, default_retry_delay=30)
def ai_result(self, task_id: str, payload: dict):
    """Receives the agent's JSON output; validates and persists it (backend owns the DB)."""
    async def go():
        from app.services.ai_tasks import ingest_result
        async with task_db() as db:
            return await ingest_result(db, task_id, payload)
    try:
        return run(go())
    except Exception as e:
        raise self.retry(exc=e)


@celery_app.task(name="cti.ai_status")
def ai_status(task_id: str, status: str, detail: str | None = None):
    async def go():
        from bson import ObjectId
        async with task_db() as db:
            await db.ai_tasks.update_one({"_id": ObjectId(task_id), "status": {"$ne": "completed"}},
                                         {"$set": {"status": status, "progress": detail, "updated_at": utcnow()},
                                          "$inc": {"attempts": 1 if status == "running" else 0}})
    run(go())


JOB_TASKS = {
    "collect_nvd": "cti.collect_nvd", "collect_cve_program": "cti.collect_cve_program",
    "collect_kev": "cti.collect_kev", "collect_epss": "cti.collect_epss", "collect_osv": "cti.collect_osv",
    "collect_ghsa": "cti.collect_ghsa", "collect_vendor_feeds": "cti.collect_vendor_feeds",
    "collect_telegram": "cti.collect_telegram", "rematch_all": "cti.rematch_all",
    "risk_snapshot": "cti.risk_snapshot", "ai_sweep": "cti.ai_sweep",
}


@celery_app.task(name="cti.scheduler_tick")
def scheduler_tick():
    async def go():
        r = new_redis()
        try:
            async with task_db() as db:
                jobs = (await get_config(db, "scheduler"))["jobs"]
            now = time.time()
            due = []
            for name, job in jobs.items():
                if not job.get("enabled") or name not in JOB_TASKS:
                    continue
                last = float(await r.get(f"sched:last:{name}") or 0)
                if now - last >= int(job.get("interval_minutes", 60)) * 60:
                    await r.set(f"sched:last:{name}", now)
                    celery_app.send_task(JOB_TASKS[name])
                    due.append(name)
            return {"dispatched": due}
        finally:
            await r.aclose()
    return run(go())
