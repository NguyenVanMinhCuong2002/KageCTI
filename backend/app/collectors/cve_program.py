"""CVE Program collector (CVE JSON 5 records from CVEProject/cvelistV5).

Uses the repository's ``deltaLog.json`` for incremental updates, and the
CVE Services API for single-ID lookups.
"""
from __future__ import annotations

from app.collectors.base import fetch, get_state, http_client, log, set_state
from app.core.utils import parse_dt, utcnow
from app.services.config_store import get_config
from app.services.cve_store import ingest

DELTA_LOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
CVE_API = "https://cveawg.mitre.org/api/cve/{}"
RAW_RECORD = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"


def _cvss_from_metrics(metrics: list[dict], source: str) -> list[dict]:
    out = []
    for m in metrics or []:
        for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
            if key in m:
                d = m[key]
                out.append({"version": d.get("version", ver), "score": d.get("baseScore"),
                            "vector": d.get("vectorString"), "severity": d.get("baseSeverity"), "source": source})
    return out


def _affected(entries: list[dict], source: str) -> tuple[list[dict], list[dict], list[str]]:
    affected, fixed, cpes = [], [], []
    for a in entries or []:
        vendor, product = a.get("vendor"), a.get("product") or a.get("packageName")
        if not product or product.lower() in ("n/a", "unknown"):
            continue
        cpes += a.get("cpes", []) or []
        ranges, versions = [], []
        default_affected = a.get("defaultStatus") == "affected"
        for v in a.get("versions", []) or []:
            ver = (v.get("version") or "").strip()
            status = v.get("status")
            if status == "affected":
                if v.get("lessThan") or v.get("lessThanOrEqual"):
                    r = {}
                    if ver and ver not in ("0", "*", "n/a"):
                        r["start_including"] = ver
                    if v.get("lessThan") and v["lessThan"] != "*":
                        r["end_excluding"] = v["lessThan"]
                    if v.get("lessThanOrEqual") and v["lessThanOrEqual"] != "*":
                        r["end_including"] = v["lessThanOrEqual"]
                    if r:
                        ranges.append(r)
                elif ver and ver.lower() not in ("n/a", "unspecified"):
                    versions.append(ver)
            elif status == "unaffected" and ver and ver not in ("0", "*"):
                if v.get("lessThan") == "*" or v.get("lessThanOrEqual") == "*" or not (v.get("lessThan") or v.get("lessThanOrEqual")):
                    fixed.append({"product": product, "version": ver})
        entry = {"vendor": vendor, "product": product, "ranges": ranges, "versions": versions[:200],
                 "default_status": a.get("defaultStatus")}
        if a.get("collectionURL") and a.get("packageName"):
            entry["package"] = a["packageName"]
        if ranges or versions or default_affected:
            affected.append(entry)
    return affected, fixed, cpes


def normalize(rec: dict) -> dict | None:
    meta = rec.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    cna = rec.get("containers", {}).get("cna", {})
    adps = rec.get("containers", {}).get("adp", []) or []
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), None)
    cvss = _cvss_from_metrics(cna.get("metrics"), cna.get("providerMetadata", {}).get("shortName") or "cna")
    cwes = {d.get("cweId") for p in cna.get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")}
    affected, fixed, cpes = _affected(cna.get("affected"), "cna")
    refs = [{"url": r["url"], "tags": r.get("tags", [])} for r in cna.get("references", [])]
    kev_flag = False
    for adp in adps:
        short = adp.get("providerMetadata", {}).get("shortName", "adp")
        cvss += _cvss_from_metrics(adp.get("metrics"), short)
        cwes |= {d.get("cweId") for p in adp.get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")}
        refs += [{"url": r["url"], "tags": r.get("tags", [])} for r in adp.get("references", [])]
        for m in adp.get("metrics", []) or []:
            if (m.get("other") or {}).get("type") == "kev":
                kev_flag = True
        a2, f2, c2 = _affected(adp.get("affected"), short)
        if not affected:
            affected = a2
        fixed += f2
        cpes += c2
    mitig = [{"text": w["value"], "type": "workaround"} for w in cna.get("workarounds", []) or [] if w.get("value")]
    mitig += [{"text": s["value"], "type": "solution"} for s in cna.get("solutions", []) or [] if s.get("value")]
    frag = {
        "cve_id": meta["cveId"], "title": cna.get("title"), "description": desc,
        "published": parse_dt(meta.get("datePublished")), "last_modified": parse_dt(meta.get("dateUpdated")),
        "status": meta.get("state"), "cvss": cvss, "cwes": sorted(c for c in cwes if c), "cpes": sorted(set(cpes)),
        "affected": affected, "fixed_versions": fixed, "references": refs, "mitigations": mitig[:20],
        "assigner": meta.get("assignerShortName"),
    }
    if kev_flag:
        frag["exploits"] = [{"url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "type": "kev"}]
    return frag


def raw_url(cve_id: str) -> str:
    _, year, num = cve_id.split("-")
    return RAW_RECORD.format(year=year, bucket=num[:-3] or "0", cve=cve_id)


async def collect(db, cve_ids: list[str] | None = None) -> dict:
    cfg = (await get_config(db, "cti_sources"))["cve_program"]
    state = await get_state(db, "cve_program")
    last = parse_dt(state.get("last_fetch_time"))
    urls: dict[str, str] = {}
    newest = last
    async with http_client() as client:
        if cve_ids:
            urls = {c: CVE_API.format(c) for c in cve_ids}
        else:
            r = await fetch(client, "GET", DELTA_LOG)
            r.raise_for_status()
            for delta in r.json():
                ft = parse_dt(delta.get("fetchTime"))
                if last and ft and ft <= last:
                    continue
                newest = max(filter(None, [newest, ft]), default=ft)
                for kind in ("new", "updated"):
                    for e in delta.get(kind, []):
                        urls[e["cveId"]] = e.get("githubLink") or raw_url(e["cveId"])
        limit = int(cfg.get("max_records_per_run", 400))
        items = []
        for cve_id, url in list(urls.items())[:None if cve_ids else limit]:
            rr = await fetch(client, "GET", url)
            if rr.status_code != 200:
                continue
            rec = rr.json()
            frag = normalize(rec)
            if frag:
                items.append((cve_id, "cve_program", frag, rec))
    stats = await ingest(db, items)
    if not cve_ids and newest:
        await set_state(db, "cve_program", last_fetch_time=newest.isoformat(), last_run=utcnow().isoformat())
    stats["candidates"] = len(urls)
    log.info("CVE Program sync: %s", stats)
    return stats
