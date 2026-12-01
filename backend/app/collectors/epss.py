"""FIRST EPSS scores for CVEs already in the database (batched API calls)."""
from __future__ import annotations

from datetime import timedelta

from app.collectors.base import fetch, http_client, log, set_state
from app.core.utils import utcnow
from app.services.config_store import get_config
from app.services.cve_store import ingest

API = "https://api.first.org/data/v1/epss"


async def collect(db, cve_ids: list[str] | None = None) -> dict:
    cfg = (await get_config(db, "cti_sources"))["epss"]
    batch, max_per_run = int(cfg.get("batch_size", 100)), int(cfg.get("max_per_run", 3000))
    if not cve_ids:
        stale = (utcnow() - timedelta(hours=20)).date().isoformat()
        cursor = db.cves.find({"$or": [{"epss": None}, {"epss.date": {"$lt": stale}}]}, {"cve_id": 1}) \
            .sort("published", -1).limit(max_per_run)
        cve_ids = [d["cve_id"] async for d in cursor]
    items = []
    async with http_client() as client:
        for i in range(0, len(cve_ids), batch):
            chunk = cve_ids[i:i + batch]
            r = await fetch(client, "GET", API, params={"cve": ",".join(chunk)})
            if r.status_code != 200:
                continue
            for row in r.json().get("data", []):
                frag = {"cve_id": row["cve"], "epss": {"score": float(row["epss"]),
                                                      "percentile": float(row["percentile"]), "date": row.get("date")}}
                items.append((row["cve"], "epss", frag, None))
    # EPSS has no record of its own for unknown CVEs; only enrich existing ones.
    existing = {d["cve_id"] async for d in db.cves.find({"cve_id": {"$in": [i[0] for i in items]}}, {"cve_id": 1})}
    stats = await ingest(db, [i for i in items if i[0] in existing])
    await set_state(db, "epss", last_run=utcnow().isoformat(), last_count=len(items))
    log.info("EPSS sync: %s", stats)
    return stats
