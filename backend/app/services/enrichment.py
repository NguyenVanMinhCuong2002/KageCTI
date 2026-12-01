"""CVE Enrichment: merge per-source fragments into one normalised CVE record.

Every collector writes a *fragment* (same normalised shape, one per source)
into ``cve_sources``. ``merge_fragments`` combines them deterministically with
source precedence, classifies references into patch / exploit / mitigation,
and computes data completeness that drives the AI Task Manager.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from app.core.utils import norm, severity_from_score
from app.services.versioning import max_version

# Lower index = more authoritative for that field.
DESC_PRECEDENCE = ["cve_program", "nvd", "ghsa", "osv", "vendor_feeds", "telegram"]
CVSS_PRECEDENCE = ["nvd", "cve_program", "ghsa", "osv"]
AUTHORITATIVE_PATCH_SOURCES = {"nvd", "cve_program", "ghsa", "osv", "cisa_kev", "vendor_feeds"}

EXPLOIT_HOSTS = ("exploit-db.com", "packetstormsecurity.com", "packetstorm.news", "metasploit", "nuclei-templates",
                 "seclists.org/fulldisclosure", "vulncheck.com")
PATCH_PATTERNS = (re.compile(r"github\.com/[^/]+/[^/]+/(commit|pull)/"), re.compile(r"gitlab\.[^/]+/.+/-/(commit|merge_requests)/"),
                  re.compile(r"/security[-_/]?(advisor|bulletin|update)", re.I), re.compile(r"releases?/tag/", re.I))
POC_PATTERN = re.compile(r"github\.com/[^/]+/[^/]*(cve-\d{4}-\d+|poc|exploit)[^/]*", re.I)


def _tags(ref: dict) -> set[str]:
    return {t.lower() for t in ref.get("tags", []) or []}


def classify_reference(ref: dict) -> set[str]:
    url = ref.get("url", "")
    host = urlparse(url).netloc.lower()
    tags = _tags(ref)
    kinds = set()
    if "patch" in tags or any(p.search(url) for p in PATCH_PATTERNS):
        kinds.add("patch")
    if tags & {"vendor advisory", "vendor-advisory", "advisory", "release notes", "release-notes"}:
        kinds.add("advisory")
    if tags & {"exploit", "poc"} or any(h in url.lower() for h in EXPLOIT_HOSTS) or POC_PATTERN.search(url):
        kinds.add("exploit")
    if tags & {"mitigation", "workaround"}:
        kinds.add("mitigation")
    if not kinds and host:
        kinds.add("reference")
    return kinds


def _pick_by_precedence(fragments: dict[str, dict], field: str, order: list[str]):
    for src in order + [s for s in fragments if s not in order]:
        v = fragments.get(src, {}).get(field)
        if v:
            return v, src
    return None, None


def merge_fragments(fragments: dict[str, dict], ai_findings: list[dict] | None = None) -> dict:
    """Return the merged (derived) part of a CVE document."""
    ai_findings = ai_findings or []
    out: dict = {"sources": sorted(fragments.keys())}

    out["description"], out["description_source"] = _pick_by_precedence(fragments, "description", DESC_PRECEDENCE)
    out["title"], _ = _pick_by_precedence(fragments, "title", ["cve_program", "ghsa", "osv", "vendor_feeds"])
    out["published"] = min((f["published"] for f in fragments.values() if f.get("published")), default=None)
    out["last_modified"] = max((f["last_modified"] for f in fragments.values() if f.get("last_modified")), default=None)
    out["source_status"] = fragments.get("nvd", {}).get("status") or fragments.get("cve_program", {}).get("status")

    # ---- CVSS ----
    cvss_all = []
    for src, f in fragments.items():
        for c in f.get("cvss", []) or []:
            cvss_all.append({**c, "source": c.get("source") or src, "origin": src})
    best = None
    for src in CVSS_PRECEDENCE + list(fragments):
        cands = [c for c in cvss_all if c["origin"] == src and c.get("score") is not None]
        if cands:
            # Prefer the newest CVSS version, then the primary scorer.
            cands.sort(key=lambda c: (str(c.get("version", "")), c.get("type") == "Primary"), reverse=True)
            best = cands[0]
            break
    out["cvss_all"] = cvss_all
    out["cvss"] = ({"score": best["score"], "vector": best.get("vector"), "version": best.get("version"),
                    "source": best.get("source")} if best else None)
    out["severity"] = severity_from_score(best["score"] if best else None)

    # ---- CWE / CPE ----
    out["cwes"] = sorted({c for f in fragments.values() for c in f.get("cwes", []) or []
                          if c and c.upper().startswith("CWE-")})
    out["cpes"] = sorted({c for f in fragments.values() for c in f.get("cpes", []) or []})[:500]

    # ---- Affected products ----
    affected, seen = [], set()
    for src, f in fragments.items():
        for a in f.get("affected", []) or []:
            key = (norm(a.get("vendor")), norm(a.get("product") or a.get("package")), a.get("ecosystem"),
                   repr(a.get("ranges")), repr(a.get("versions")))
            if key in seen:
                continue
            seen.add(key)
            affected.append({**a, "vendor_norm": norm(a.get("vendor")),
                             "product_norm": norm(a.get("product") or a.get("package")), "source": src})
    out["affected"] = affected

    # ---- References ----
    refs: dict[str, dict] = {}
    for src, f in fragments.items():
        for r in f.get("references", []) or []:
            url = (r.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            cur = refs.setdefault(url, {"url": url, "tags": set(), "sources": set()})
            cur["tags"].update(r.get("tags", []) or [])
            cur["sources"].add(src)
    references = []
    for r in refs.values():
        r = {"url": r["url"], "tags": sorted(r["tags"]), "sources": sorted(r["sources"])}
        r["kinds"] = sorted(classify_reference(r))
        references.append(r)
    out["references"] = references

    # ---- KEV / EPSS ----
    kev = fragments.get("cisa_kev", {}).get("kev")
    out["kev"] = {"in_kev": True, **kev} if kev else {"in_kev": False}
    out["epss"] = fragments.get("epss", {}).get("epss")

    # ---- Exploit ----
    exploit_refs = [r["url"] for r in references if "exploit" in r["kinds"]]
    for src, f in fragments.items():
        exploit_refs += [e["url"] for e in f.get("exploits", []) or [] if e.get("url")]
    ai_exploits = [e for fnd in ai_findings for e in (fnd.get("data", {}).get("exploits") or [])]
    out["exploit"] = {
        "available": bool(exploit_refs) or bool(kev),
        "in_the_wild": bool(kev),
        "refs": sorted(set(exploit_refs))[:50],
        "ai_refs": ai_exploits[:20],
        "maturity": "active" if kev else ("poc" if exploit_refs else ("ai_reported" if ai_exploits else "none")),
    }

    # ---- Patch / fixed versions ----
    fixed = []
    for src, f in fragments.items():
        for fv in f.get("fixed_versions", []) or []:
            fixed.append({**fv, "source": src})
    for a in affected:
        for r in a.get("ranges", []) or []:
            if r.get("fixed"):
                fixed.append({"product": a.get("product") or a.get("package"), "version": r["fixed"],
                              "source": a["source"]})
            elif r.get("end_excluding"):
                fixed.append({"product": a.get("product") or a.get("package"), "version": r["end_excluding"],
                              "source": a["source"], "inferred": True})
    fixed = _dedupe(fixed, ("product", "version"))
    patch_refs = [r for r in references if r["kinds"] and ({"patch", "advisory"} & set(r["kinds"]))]
    authoritative = bool(fixed) or any(set(r["sources"]) & AUTHORITATIVE_PATCH_SOURCES for r in patch_refs
                                       if "patch" in r["kinds"])

    validated_ai = [f for f in ai_findings if f.get("verification", {}).get("status") in ("validated", "approved")]
    unverified_ai = [f for f in ai_findings if f.get("verification", {}).get("status") not in ("validated", "approved", "rejected")]
    ai_patch = [f for f in validated_ai + unverified_ai if (f.get("data", {}).get("patch") or {}).get("available")]
    if authoritative:
        patch_status = "verified"
    elif any(f in validated_ai for f in ai_patch):
        patch_status = "ai_validated"
    elif ai_patch:
        patch_status = "ai_unverified"
    else:
        patch_status = "none"
    out["patch"] = {
        "status": patch_status,
        "fixed_versions": fixed[:100],
        "refs": [r["url"] for r in patch_refs][:50],
        "ai": [f.get("data", {}).get("patch") for f in ai_patch][:5],
        "latest_fixed": max_version([f["version"] for f in fixed]),
    }

    # ---- Mitigation ----
    mitig = []
    if kev and kev.get("required_action"):
        mitig.append({"text": kev["required_action"], "source": "cisa_kev"})
    for src, f in fragments.items():
        for m in f.get("mitigations", []) or []:
            mitig.append({**m, "source": src})
    for r in references:
        if "mitigation" in r["kinds"]:
            mitig.append({"text": "See reference", "url": r["url"], "source": ",".join(r["sources"])})
    ai_mitig = []
    for fnd in validated_ai + unverified_ai:
        for m in fnd.get("data", {}).get("mitigations") or []:
            ai_mitig.append({**m, "source": "ai", "verification": fnd.get("verification", {}).get("status")})
    out["mitigation"] = {
        "items": _dedupe(mitig, ("text", "url"))[:30],
        "ai_items": ai_mitig[:20],
        "status": "available" if mitig else ("ai_suggested" if ai_mitig else "none"),
    }

    out["completeness"] = {
        "has_cvss": bool(best),
        "has_cwe": bool(out["cwes"]),
        "has_affected_versions": any(a.get("ranges") or a.get("versions") for a in affected),
        "has_patch": patch_status == "verified",
        "has_fixed_version": bool(fixed),
        "has_mitigation": bool(mitig),
        "has_epss": bool(out["epss"]),
    }
    return out


def needs_ai_research(cve: dict) -> list[str]:
    """Which research types are needed for this CVE (empty list = complete)."""
    c = cve.get("completeness", {})
    needed = []
    if not c.get("has_affected_versions"):
        needed.append("cve_research")
    if not (c.get("has_patch") or c.get("has_fixed_version")):
        needed.append("patch_research")
    if not c.get("has_mitigation") and not c.get("has_patch"):
        needed.append("mitigation")
    return needed


def _dedupe(items: list[dict], keys: tuple[str, ...]) -> list[dict]:
    seen, out = set(), []
    for i in items:
        k = tuple(str(i.get(x, "")).lower() for x in keys)
        if k in seen:
            continue
        seen.add(k)
        out.append(i)
    return out
