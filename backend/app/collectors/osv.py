"""OSV.dev collector.

1. Inventory sweep: query OSV for every package component in the asset
   inventory (ecosystem + package + version) — finds library CVEs that are
   directly relevant to the organisation.
2. Gap filling: look up CVEs lacking fixed-version data by ID.
"""
from __future__ import annotations

from app.collectors.base import fetch, http_client, log, set_state
from app.core.utils import parse_dt, utcnow
from app.services.config_store import get_config
from app.services.cve_store import ingest

QUERY_BATCH = "https://api.osv.dev/v1/querybatch"
VULN = "https://api.osv.dev/v1/vulns/{}"
REF_TAGS = {"FIX": "Patch", "ADVISORY": "Vendor Advisory", "EVIDENCE": "Exploit", "REPORT": "Issue Tracking",
            "PACKAGE": "Product", "ARTICLE": "Third Party Advisory"}


def cve_ids_of(v: dict) -> list[str]:
    ids = [v["id"]] if v["id"].startswith("CVE-") else []
    ids += [a for a in v.get("aliases", []) if a.startswith("CVE-")]
    return sorted(set(ids))


def normalize(v: dict, cve_id: str) -> dict:
    affected, fixed = [], []
    for a in v.get("affected", []):
        pkg = a.get("package", {})
        ranges = []
        for rg in a.get("ranges", []):
            if rg.get("type") == "GIT":
                continue
            cur: dict = {}
            for ev in rg.get("events", []):
                if "introduced" in ev:
                    if cur:
                        ranges.append(cur)
                    cur = {} if ev["introduced"] == "0" else {"start_including": ev["introduced"]}
                elif "fixed" in ev:
                    cur.update(end_excluding=ev["fixed"], fixed=ev["fixed"])
                    fixed.append({"product": pkg.get("name"), "version": ev["fixed"], "ecosystem": pkg.get("ecosystem")})
                    ranges.append(cur)
                    cur = {}
                elif "last_affected" in ev:
                    cur.update(end_including=ev["last_affected"])
                    ranges.append(cur)
                    cur = {}
            if cur:
                cur.setdefault("raw", "open-ended")
                ranges.append(cur)
        affected.append({"vendor": None, "product": pkg.get("name"), "package": pkg.get("name"),
                         "ecosystem": pkg.get("ecosystem"), "purl": pkg.get("purl"),
                         "ranges": ranges, "versions": (a.get("versions") or [])[:200]})
    refs = [{"url": r["url"], "tags": [REF_TAGS.get(r.get("type"), r.get("type", "").title())]}
            for r in v.get("references", []) if r.get("url")]
    refs.append({"url": f"https://osv.dev/vulnerability/{v['id']}", "tags": ["Third Party Advisory"]})
    cvss = [{"version": s["score"].split("/")[0].replace("CVSS:", ""), "vector": s["score"], "score": None,
             "source": "osv"} for s in v.get("severity", []) if s.get("type", "").startswith("CVSS")]
    return {
        "cve_id": cve_id, "title": v.get("summary"), "description": v.get("details") or v.get("summary"),
        "published": parse_dt(v.get("published")), "last_modified": parse_dt(v.get("modified")),
        "affected": affected, "fixed_versions": fixed, "references": refs, "cvss": cvss,
        "cwes": (v.get("database_specific") or {}).get("cwe_ids", []), "aliases": [v["id"], *v.get("aliases", [])],
    }


async def collect(db, cve_ids: list[str] | None = None) -> dict:
    cfg = (await get_config(db, "cti_sources"))["osv"]
    max_per_run = int(cfg.get("max_per_run", 300))
    osv_ids: set[str] = set()
    async with http_client() as client:
        if cve_ids is None:
            comps = [c async for c in db.asset_components.find(
                {"ecosystem": {"$nin": [None, ""]}, "package": {"$nin": [None, ""]}})]
            for i in range(0, len(comps), 500):
                chunk = comps[i:i + 500]
                q = {"queries": [{"package": {"name": c["package"], "ecosystem": c["ecosystem"]},
                                  **({"version": c["version"]} if c.get("version") else {})} for c in chunk]}
                r = await fetch(client, "POST", QUERY_BATCH, json=q)
                if r.status_code == 200:
                    for res in r.json().get("results", []):
                        osv_ids.update(v["id"] for v in res.get("vulns", []) or [])
            # gap filling: recent CVEs that have no fixed version yet
            cursor = db.cves.find({"completeness.has_fixed_version": False, "severity": {"$in": ["CRITICAL", "HIGH"]}},
                                  {"cve_id": 1}).sort("published", -1).limit(max_per_run // 2)
            osv_ids.update([d["cve_id"] async for d in cursor])
        else:
            osv_ids.update(cve_ids)
        items = []
        for oid in list(osv_ids)[:max_per_run]:
            r = await fetch(client, "GET", VULN.format(oid))
            if r.status_code != 200:
                continue
            v = r.json()
            for cid in cve_ids_of(v):
                items.append((cid, "osv", normalize(v, cid), v))
    stats = await ingest(db, items)
    await set_state(db, "osv", last_run=utcnow().isoformat(), queried=len(osv_ids))
    log.info("OSV sync: %s", stats)
    return stats
