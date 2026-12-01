"""CISA Known Exploited Vulnerabilities catalogue."""
from __future__ import annotations

from app.collectors.base import fetch, http_client, log, set_state
from app.core.utils import content_hash, parse_dt, utcnow
from app.services.cve_store import ingest

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's official GitHub mirror of the same catalogue (used when cisa.gov rejects the request).
MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


def normalize(v: dict) -> dict:
    return {
        "cve_id": v["cveID"],
        "kev": {
            "vendor": v.get("vendorProject"), "product": v.get("product"),
            "vulnerability_name": v.get("vulnerabilityName"),
            "date_added": v.get("dateAdded"), "due_date": v.get("dueDate"),
            "required_action": v.get("requiredAction"),
            "ransomware": v.get("knownRansomwareCampaignUse"), "notes": v.get("notes"),
        },
        "description": v.get("shortDescription"),
        "published": parse_dt(v.get("dateAdded")),
        "references": [{"url": u.strip(), "tags": ["kev-note"]} for u in (v.get("notes") or "").split(";")
                       if u.strip().startswith("http")],
        "cwes": v.get("cwes", []),
    }


async def collect(db) -> dict:
    source_url = FEED
    async with http_client() as client:
        r = await fetch(client, "GET", FEED, retries=2)
        if r.status_code != 200:
            log.warning("KEV primary feed HTTP %s, using CISA GitHub mirror", r.status_code)
            source_url = MIRROR
            r = await fetch(client, "GET", MIRROR)
        r.raise_for_status()
        data = r.json()
    if not isinstance(data.get("vulnerabilities"), list) or not data.get("catalogVersion"):
        raise ValueError("KEV feed failed integrity check (unexpected structure)")
    items = [(v["cveID"], "cisa_kev", normalize(v), v) for v in data.get("vulnerabilities", [])]
    stats = await ingest(db, items)
    await set_state(db, "cisa_kev", source_url=source_url, catalog_version=data.get("catalogVersion"), count=data.get("count"),
                    feed_hash=content_hash(data.get("vulnerabilities", [])), last_run=utcnow().isoformat())
    # KEV entries carry no affected-version data: backfill authoritative CNA records for them.
    ids = [i[0] for i in items]
    have = {d["cve_id"] async for d in db.cve_sources.find({"cve_id": {"$in": ids}, "source": "cve_program"}, {"cve_id": 1})}
    missing = [c for c in ids if c not in have]
    if missing:
        from app.workers.celery_app import celery_app
        for i in range(0, len(missing), 200):
            celery_app.send_task("cti.backfill_cve_program", kwargs={"cve_ids": missing[i:i + 200]}, queue="collect")
    stats["backfill_queued"] = len(missing)
    log.info("KEV sync: %s", stats)
    return stats
