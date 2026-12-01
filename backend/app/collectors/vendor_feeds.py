"""Vendor Security Advisories via RSS/Atom feeds.

Advisory items mentioning CVE IDs are attached to those CVEs as vendor
advisory references (and treated as an authoritative patch/advisory source).
"""
from __future__ import annotations

import feedparser

from app.collectors.base import fetch, http_client, log, set_state
from app.core.utils import CVE_RE, utcnow
from app.services.config_store import get_config
from app.services.cve_store import ingest


async def collect(db) -> dict:
    cfg = (await get_config(db, "cti_sources"))["vendor_feeds"]
    per_cve: dict[str, dict] = {}
    errors = []
    async with http_client() as client:
        for feed in cfg.get("feeds", []):
            try:
                r = await fetch(client, "GET", feed["url"], retries=2)
                if r.status_code != 200:
                    errors.append(f"{feed['name']}: HTTP {r.status_code}")
                    continue
                parsed = feedparser.parse(r.content)
            except Exception as e:  # one broken feed must not stop the others
                errors.append(f"{feed['name']}: {e}")
                continue
            for entry in parsed.entries[:300]:
                text = " ".join([entry.get("title", ""), entry.get("summary", "")])
                for cid in {m.upper() for m in CVE_RE.findall(text)}:
                    frag = per_cve.setdefault(cid, {"cve_id": cid, "references": [], "advisories": []})
                    if entry.get("link"):
                        frag["references"].append({"url": entry["link"], "tags": ["Vendor Advisory", feed["name"]]})
                    frag["advisories"].append({"feed": feed["name"], "title": entry.get("title"),
                                               "published": entry.get("published")})
    # Only attach to CVEs we know (or will learn) from authoritative sources; keep unknown ones as stubs
    items = [(cid, "vendor_feeds", frag, None) for cid, frag in per_cve.items()]
    stats = await ingest(db, items)
    stats["errors"] = errors
    unknown = [cid for cid in per_cve if not await db.cve_sources.find_one({"cve_id": cid, "source": "nvd"})]
    if unknown:
        from app.workers.celery_app import celery_app
        celery_app.send_task("cti.collect_specific", kwargs={"cve_ids": unknown[:100]}, queue="collect")
    await set_state(db, "vendor_feeds", last_run=utcnow().isoformat(), errors=errors)
    log.info("Vendor feeds sync: %s", stats)
    return stats
