"""NVD CVE API 2.0 collector (incremental by lastModified, paginated, rate-limited)."""
from __future__ import annotations

import asyncio
from datetime import timedelta

from app.collectors.base import CollectorError, fetch, get_state, http_client, iso, log, set_state
from app.core.config import get_settings
from app.core.utils import parse_dt, utcnow
from app.services.cve_store import ingest

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=119)   # NVD limits date ranges to 120 days


def normalize(item: dict) -> dict:
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), None)
    cvss = []
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for m in c.get("metrics", {}).get(key, []):
            d = m.get("cvssData", {})
            cvss.append({"version": d.get("version", ver), "score": d.get("baseScore"), "vector": d.get("vectorString"),
                         "severity": d.get("baseSeverity") or m.get("baseSeverity"), "source": m.get("source"),
                         "type": m.get("type")})
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    affected, cpes = [], set()
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                crit = m.get("criteria", "")
                cpes.add(crit)
                parts = crit.split(":")
                if len(parts) < 6:
                    continue
                vendor, product, version = parts[3], parts[4], parts[5]
                rng = {k2: m.get(k1) for k1, k2 in (("versionStartIncluding", "start_including"),
                                                    ("versionStartExcluding", "start_excluding"),
                                                    ("versionEndIncluding", "end_including"),
                                                    ("versionEndExcluding", "end_excluding")) if m.get(k1)}
                entry = {"vendor": vendor, "product": product, "cpe": crit, "ranges": [], "versions": []}
                if rng:
                    entry["ranges"].append(rng)
                elif version not in ("*", "-"):
                    entry["versions"].append(version)
                affected.append(entry)
    refs = [{"url": r["url"], "tags": r.get("tags", [])} for r in c.get("references", [])]
    frag = {
        "cve_id": c["id"], "description": desc, "published": parse_dt(c.get("published")),
        "last_modified": parse_dt(c.get("lastModified")), "status": c.get("vulnStatus"),
        "cvss": cvss, "cwes": cwes, "cpes": sorted(cpes), "affected": _merge_same_product(affected),
        "references": refs,
    }
    if c.get("cisaExploitAdd"):
        frag["exploits"] = [{"url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "type": "kev"}]
    return frag


def _merge_same_product(entries: list[dict]) -> list[dict]:
    out: dict[tuple, dict] = {}
    for e in entries:
        k = (e["vendor"], e["product"])
        if k not in out:
            out[k] = {"vendor": e["vendor"], "product": e["product"], "cpe": e["cpe"], "ranges": [], "versions": []}
        out[k]["ranges"] += [r for r in e["ranges"] if r not in out[k]["ranges"]]
        out[k]["versions"] += [v for v in e["versions"] if v not in out[k]["versions"]]
    for v in out.values():
        v["versions"] = v["versions"][:200]
    return list(out.values())


async def collect(db, since=None, until=None, cve_ids: list[str] | None = None) -> dict:
    s = get_settings()
    headers = {"apiKey": s.nvd_api_key} if s.nvd_api_key else {}
    delay = 0.7 if s.nvd_api_key else 6.5         # 50 vs 5 requests per rolling 30s
    state = await get_state(db, "nvd")
    now = utcnow()
    if cve_ids:
        windows = [None]
    else:
        start = since or parse_dt(state.get("last_mod_end")) or now - timedelta(days=s.nvd_initial_days)
        end = until or now
        windows = []
        while start < end:
            w_end = min(start + MAX_WINDOW, end)
            windows.append((start, w_end))
            start = w_end
    totals = {"received": 0, "changed": 0, "created": 0, "updated": 0, "requests": 0}
    async with http_client(headers=headers) as client:
        for w in windows:
            targets = cve_ids or [None]
            for cid in targets:
                index = 0
                while True:
                    params = {"resultsPerPage": PAGE, "startIndex": index}
                    if cid:
                        params = {"cveId": cid}
                    else:
                        params.update(lastModStartDate=iso(w[0]), lastModEndDate=iso(w[1]))
                    r = await fetch(client, "GET", API, params=params)
                    totals["requests"] += 1
                    if r.status_code == 404:
                        break
                    if r.status_code != 200:
                        raise CollectorError(f"NVD HTTP {r.status_code}: {r.text[:200]}")
                    data = r.json()
                    vulns = data.get("vulnerabilities", [])
                    items = [(v["cve"]["id"], "nvd", normalize(v), None) for v in vulns
                             if v.get("cve", {}).get("vulnStatus") != "Rejected"]
                    st = await ingest(db, items)
                    for k in ("received", "changed", "created", "updated"):
                        totals[k] += st[k]
                    index += len(vulns)
                    await asyncio.sleep(delay)
                    if cid or not vulns or index >= data.get("totalResults", 0):
                        break
            if w:
                await set_state(db, "nvd", last_mod_end=w[1].isoformat(), last_run=utcnow().isoformat())
    log.info("NVD sync: %s", totals)
    return totals
