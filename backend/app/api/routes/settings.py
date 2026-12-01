from fastapi import APIRouter, Depends, HTTPException, Request

from app.core.deps import CurrentUser, client_ip, require
from app.core.utils import diff_dicts, jsonable
from app.db.mongo import get_db
from app.services.audit import audit
from app.services.config_store import DEFAULTS, get_config_masked, set_config
from app.services.notifications import send_telegram

router = APIRouter(prefix="/api/settings", tags=["settings"])

EDITABLE = set(DEFAULTS)


@router.get("")
async def all_settings(_: CurrentUser = Depends(require("settings:read"))):
    db = get_db()
    out = {k: await get_config_masked(db, k) for k in EDITABLE}
    states = {d["key"].split(":", 1)[1]: d.get("value", {})
              async for d in db.system_configs.find({"key": {"$regex": "^sync_state:"}})}
    out["sync_state"] = jsonable(states)
    out["env"] = _env_status()
    return out


def _env_status() -> dict:
    """Which secrets are provided via environment (values never returned)."""
    import os
    return {k: bool(os.environ.get(k)) for k in ("NVD_API_KEY", "GITHUB_TOKEN", "TELEGRAM_BOT_TOKEN", "ANTHROPIC_API_KEY",
                                                 "SECRETS_ENCRYPTION_KEY")}


@router.put("/{key}")
async def update_setting(key: str, value: dict, request: Request, user: CurrentUser = Depends(require("settings:write"))):
    if key not in EDITABLE:
        raise HTTPException(404, "Unknown setting")
    _validate(key, value)
    db = get_db()
    before, after = await set_config(db, key, value, user.username)
    diff = diff_dicts(before, after)
    for k in list(diff):
        if "token" in k or "secret" in k:
            diff[k] = {"from": "***", "to": "***"}
    await audit(db, action="settings_updated", category="settings", actor=user.username, actor_id=user.id,
                target_type="config", target_id=key, ip=client_ip(request), changes=diff)
    return await get_config_masked(db, key)


def _validate(key: str, value: dict) -> None:
    if key == "risk_scoring":
        w = value.get("weights", {})
        if any(not isinstance(v, (int, float)) or v < 0 for v in w.values()):
            raise HTTPException(400, "Weights must be non-negative numbers")
        t = value.get("thresholds", {})
        if t and not (t.get("critical", 80) > t.get("high", 60) > t.get("medium", 35) >= 0):
            raise HTTPException(400, "Thresholds must satisfy critical > high > medium")
    if key == "scheduler":
        for name, job in value.get("jobs", {}).items():
            if int(job.get("interval_minutes", 60)) < 5:
                raise HTTPException(400, f"{name}: minimum interval is 5 minutes")
    if key == "cti_sources":
        for f in value.get("vendor_feeds", {}).get("feeds", []):
            if not str(f.get("url", "")).startswith("https://"):
                raise HTTPException(400, "Vendor feed URLs must use https://")
    if key == "ai_agent" and int(value.get("max_tasks_per_day", 50)) > 1000:
        raise HTTPException(400, "max_tasks_per_day too high")


@router.post("/jobs/{name}/run")
async def run_job(name: str, request: Request, user: CurrentUser = Depends(require("settings:write"))):
    from app.workers.celery_app import celery_app
    from app.workers.tasks import JOB_TASKS
    if name not in JOB_TASKS:
        raise HTTPException(404, "Unknown job")
    kwargs = {"actor": user.username} if name.startswith("collect_") else {}
    res = celery_app.send_task(JOB_TASKS[name], kwargs=kwargs)
    await audit(get_db(), action="job_triggered", category="settings", actor=user.username, actor_id=user.id,
                target_type="job", target_id=name, ip=client_ip(request))
    return {"queued": True, "task_id": res.id}


@router.post("/telegram/test")
async def telegram_test(user: CurrentUser = Depends(require("settings:write"))):
    ok = await send_telegram(get_db(), f"✅ CTI platform test message from {user.username}")
    if not ok:
        raise HTTPException(400, "Telegram send failed: check bot token / chat id")
    return {"ok": True}


@router.get("/ai-tasks")
async def ai_task_list(_: CurrentUser = Depends(require("settings:read"))):
    db = get_db()
    return jsonable([t async for t in db.ai_tasks.find().sort("created_at", -1).limit(100)])
