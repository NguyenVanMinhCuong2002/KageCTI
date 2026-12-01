"""Audit logger: every security-relevant action ends up in ``audit_logs``."""
import logging

from app.core.utils import jsonable, utcnow

log = logging.getLogger("audit")

CATEGORIES = {
    "auth", "cve_collection", "cve_update", "triage", "assessment", "remediation",
    "verification", "ai_agent", "asset", "user", "settings", "export",
}


async def audit(db, *, action: str, category: str, actor: str = "system", actor_id: str | None = None,
                target_type: str | None = None, target_id: str | None = None,
                changes: dict | None = None, details: dict | None = None,
                ip: str | None = None, status: str = "success") -> None:
    doc = {
        "ts": utcnow(),
        "action": action,
        "category": category,
        "actor": actor,
        "actor_id": actor_id,
        "target_type": target_type,
        "target_id": target_id,
        "changes": jsonable(changes) if changes else None,
        "details": jsonable(details) if details else None,
        "ip": ip,
        "status": status,
    }
    try:
        await db.audit_logs.insert_one(doc)
    except Exception:  # auditing must never break the business action, but must be visible
        log.exception("failed to write audit log: %s", doc)
