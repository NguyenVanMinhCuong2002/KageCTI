"""GitHub Security Advisories (global advisory database, REST API, Link-header pagination)."""
from __future__ import annotations

import re
from datetime import timedelta

from app.collectors.base import CollectorError, fetch, get_state, http_client, log, set_state
from app.core.config import get_settings
from app.core.utils import parse_dt, utcnow
from app.services.cve_store import ingest
from app.services.versioning import parse_range_expression

API = "https://api.github.com/advisories"
NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def normalize(a: dict) -> dict:
    affected, fixed = [], []
    for v in a.get("vulnerabilities", []) or []:
        pkg = v.get("package") or {}
        r = parse_range_expression(v.get("vulnerable_version_range") or "")
        if v.get("first_patched_version"):
            r.fixed = v["first_patched_version"]
            fixed.append({"product": pkg.get("name"), "version": r.fixed, "ecosystem": pkg.get("ecosystem")})
        affected.append({"vendor": None, "product": pkg.get("name"), "package": pkg.get("name"),
                         "ecosystem": _eco(pkg.get("ecosystem")), "ranges": [r.to_dict()], "versions": []})
    cvss = []
    for key in ("cvss_v4", "cvss_v3"):
        c = (a.get("cvss_severities") or {}).get(key) or (a.get("cvss") if key == "cvss_v3" else None)
        if c and c.get("score"):
            cvss.append({"version": "4.0" if key == "cvss_v4" else "3.1", "score": c["score"],
                         "vector": c.get("vector_string"), "source": "github"})
    refs = [{"url": u, "tags": []} for u in a.get("references", []) or []]
    refs.append({"url": a.get("html_url"), "tags": ["Third Party Advisory"]})
    if a.get("source_code_location"):
        refs.append({"url": a["source_code_location"], "tags": ["Product"]})
    return {
        "cve_id": a["cve_id"], "title": a.get("summary"), "description": a.get("description"),
        "published": parse_dt(a.get("published_at")), "last_modified": parse_dt(a.get("updated_at")),
        "affected": affected, "fixed_versions": fixed, "cvss": cvss,
        "cwes": [c["cwe_id"] for c in a.get("cwes", []) or []], "references": [r for r in refs if r["url"]],
        "aliases": [a.get("ghsa_id")],
    }


def _eco(e: str | None) -> str | None:
    # GitHub ecosystem names → OSV names, so package matching is uniform.
    return {"pip": "PyPI", "npm": "npm", "maven": "Maven", "nuget": "NuGet", "go": "Go", "composer": "Packagist",
            "rubygems": "RubyGems", "rust": "crates.io", "erlang": "Hex", "pub": "Pub", "swift": "SwiftURL"}.get(
        (e or "").lower(), e)


async def collect(db) -> dict:
    s = get_settings()
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if s.github_token:
        headers["Authorization"] = f"Bearer {s.github_token}"
    state = await get_state(db, "ghsa")
    since = parse_dt(state.get("last_modified")) or utcnow() - timedelta(days=s.nvd_initial_days)
    url = API
    params = {"type": "reviewed", "per_page": 100, "sort": "updated", "direction": "asc",
              "modified": f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"}
    totals = {"received": 0, "changed": 0, "created": 0, "updated": 0}
    newest = since
    pages = 0
    async with http_client(headers=headers) as client:
        while url and pages < 50:
            r = await fetch(client, "GET", url, params=params)
            if r.status_code != 200:
                raise CollectorError(f"GHSA HTTP {r.status_code}: {r.text[:200]}")
            advisories = r.json()
            items = [(a["cve_id"], "ghsa", normalize(a), a) for a in advisories if a.get("cve_id")]
            st = await ingest(db, items)
            for k in totals:
                totals[k] += st[k]
            for a in advisories:
                m = parse_dt(a.get("updated_at"))
                if m and m > newest:
                    newest = m
            m = NEXT_RE.search(r.headers.get("link", ""))
            url, params = (m.group(1), None) if m else (None, None)
            pages += 1
    await set_state(db, "ghsa", last_modified=newest.isoformat(), last_run=utcnow().isoformat())
    log.info("GHSA sync: %s", totals)
    return totals
