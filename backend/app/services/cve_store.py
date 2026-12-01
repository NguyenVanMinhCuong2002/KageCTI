"""Deduplicated, idempotent CVE persistence with change history.

save_fragment() upserts one source's normalised view of a CVE into
``cve_sources`` (keyed by cve_id+source, skipped when the content hash is
unchanged), then rebuild_cve() re-merges all fragments into ``cves`` and
records a field-level diff into ``cve_history``.
"""
from __future__ import annotations

import logging

from app.core.utils import content_hash, diff_dicts, utcnow
from app.services.enrichment import merge_fragments

log = logging.getLogger(__name__)

HISTORY_IGNORE = {"updated_at", "match_summary", "first_seen", "triage_status", "triage", "ai", "case_id"}
SIGNIFICANT = {"cvss", "kev", "patch", "affected", "description", "exploit", "severity"}


async def save_fragment(db, cve_id: str, source: str, fragment: dict, raw: dict | None = None) -> bool:
    """Returns True when the fragment changed (new or different content)."""
    cve_id = cve_id.upper()
    h = content_hash(fragment)
    prev = await db.cve_sources.find_one({"cve_id": cve_id, "source": source}, {"hash": 1})
    if prev and prev.get("hash") == h:
        await db.cve_sources.update_one({"_id": prev["_id"]}, {"$set": {"checked_at": utcnow()}})
        return False
    await db.cve_sources.update_one(
        {"cve_id": cve_id, "source": source},
        {"$set": {"fragment": fragment, "hash": h, "fetched_at": utcnow(), "checked_at": utcnow(),
                  # provenance: keep a bounded copy of the raw record for integrity review
                  "raw": _truncate(raw) if raw is not None else None},
         "$setOnInsert": {"first_fetched_at": utcnow()}},
        upsert=True,
    )
    return True


def _truncate(raw: dict, limit: int = 200_000) -> dict | None:
    import json
    s = json.dumps(raw, default=str)
    return raw if len(s) <= limit else {"truncated": True, "size": len(s)}


async def rebuild_cve(db, cve_id: str, actor: str = "collector") -> tuple[dict | None, dict, bool]:
    """Re-merge fragments. Returns (cve_doc, diff, created)."""
    cve_id = cve_id.upper()
    fragments = {d["source"]: d["fragment"] async for d in db.cve_sources.find({"cve_id": cve_id})}
    if not fragments:
        return None, {}, False
    # A CVE known only from social/vendor chatter without any authoritative record is still kept,
    # but flagged so analysts know it is not yet in NVD/CVE Program.
    findings = [f async for f in db.ai_findings.find({"cve_id": cve_id, "verification.status": {"$ne": "rejected"}})
                .sort("created_at", -1).limit(5)]
    merged = merge_fragments(fragments, findings)
    merged["authoritative"] = bool({"nvd", "cve_program", "ghsa", "osv"} & set(fragments))

    before = await db.cves.find_one({"cve_id": cve_id})
    now = utcnow()
    diff = diff_dicts({k: before.get(k) for k in merged} if before else {}, merged, HISTORY_IGNORE)
    created = before is None
    if not created and not diff:
        return before, {}, False

    update = {"$set": {**merged, "updated_at": now},
              "$setOnInsert": {"cve_id": cve_id, "first_seen": now, "triage_status": "new"}}
    await db.cves.update_one({"cve_id": cve_id}, update, upsert=True)
    await db.cve_history.insert_one({
        "cve_id": cve_id, "ts": now, "actor": actor,
        "action": "created" if created else "updated",
        "changed_fields": sorted(diff.keys()),
        "diff": {k: v for k, v in diff.items() if k not in ("cvss_all", "references", "cpes")} if not created else None,
    })
    doc = await db.cves.find_one({"cve_id": cve_id})
    return doc, diff, created


async def ingest(db, items: list[tuple[str, str, dict, dict | None]], actor: str = "collector") -> dict:
    """Bulk helper used by collectors: items = [(cve_id, source, fragment, raw)]."""
    from app.services.pipeline import post_process

    stats = {"received": len(items), "changed": 0, "created": 0, "updated": 0}
    for cve_id, source, fragment, raw in items:
        try:
            if not await save_fragment(db, cve_id, source, fragment, raw):
                continue
            stats["changed"] += 1
            doc, diff, created = await rebuild_cve(db, cve_id, actor=f"{actor}:{source}")
            if doc is None or (not diff and not created):
                continue
            stats["created" if created else "updated"] += 1
            await post_process(db, doc, diff, created)
        except Exception:
            log.exception("ingest failed for %s from %s", cve_id, source)
    return stats
