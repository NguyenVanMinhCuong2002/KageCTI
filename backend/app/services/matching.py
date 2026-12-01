"""Vulnerability Matching: affected products/versions vs Asset Inventory.

Result per (CVE, asset component):
  * potentially_affected – product matches and version falls in an affected range
  * not_affected         – product matches but version is outside every range
  * unknown              – product matches but versions can't be decided (requires review)
"""
from __future__ import annotations

from app.core.utils import norm, utcnow
from app.services.versioning import in_range

POTENTIAL, NOT_AFFECTED, UNKNOWN = "potentially_affected", "not_affected", "unknown"


def product_key(vendor: str | None, product: str | None) -> str:
    v, p = norm(vendor), norm(product)
    if v and p.startswith(v + "_"):
        p = p[len(v) + 1:]
    return p


def parse_cpe(cpe: str) -> dict:
    # cpe:2.3:a:vendor:product:version:update:...
    parts = (cpe or "").split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return {}
    unesc = lambda s: s.replace("\\", "")  # noqa: E731
    return {"part": parts[2], "vendor": unesc(parts[3]), "product": unesc(parts[4]), "version": unesc(parts[5])}


def component_keys(comp: dict) -> dict:
    vendor, product = comp.get("vendor"), comp.get("product")
    if comp.get("cpe") and not product:
        c = parse_cpe(comp["cpe"])
        vendor, product = vendor or c.get("vendor"), c.get("product")
    return {
        "vendor_norm": norm(vendor),
        "product_norm": product_key(vendor, product),
        "package_norm": norm(comp.get("package")) if comp.get("package") else None,
        "ecosystem": (comp.get("ecosystem") or "").lower() or None,
    }


def names_match(comp: dict, aff: dict) -> bool:
    ck = component_keys(comp) if "product_norm" not in comp else comp
    if aff.get("ecosystem") and aff.get("package") and ck.get("package_norm"):
        return (ck.get("ecosystem") == aff["ecosystem"].lower() and ck["package_norm"] == norm(aff["package"]))
    a_vendor = norm(aff.get("vendor"))
    a_prod = product_key(aff.get("vendor"), aff.get("product") or aff.get("package"))
    if not a_prod or not ck.get("product_norm"):
        return False
    if a_prod != ck["product_norm"]:
        return False
    # Product names like "server" are ambiguous: require vendor agreement when both are known.
    if a_vendor and ck.get("vendor_norm") and a_vendor != ck["vendor_norm"]:
        return False
    return True


def evaluate_version(version: str | None, aff: dict) -> tuple[str, str]:
    ranges = aff.get("ranges") or []
    exact = aff.get("versions") or []
    if not version:
        return UNKNOWN, "Asset version not recorded"
    if not ranges and not exact:
        return UNKNOWN, "Advisory lists no version information"
    decisions = []
    for v in exact:
        decisions.append(in_range(version, {"exact": v}))
    for r in ranges:
        decisions.append(in_range(version, r))
    if any(d is True for d in decisions):
        return POTENTIAL, f"Version {version} is within an affected range"
    if decisions and all(d is False for d in decisions):
        return NOT_AFFECTED, f"Version {version} is outside all affected ranges"
    return UNKNOWN, f"Could not compare version {version} with advisory ranges"


def match_component(comp: dict, affected: list[dict]) -> dict | None:
    best = None
    rank = {POTENTIAL: 3, UNKNOWN: 2, NOT_AFFECTED: 1}
    for aff in affected:
        if not names_match(comp, aff):
            continue
        result, reason = evaluate_version(comp.get("version"), aff)
        if best is None or rank[result] > rank[best["result"]]:
            best = {"result": result, "reason": reason,
                    "affected_entry": {k: aff.get(k) for k in ("vendor", "product", "package", "ecosystem", "ranges",
                                                                 "versions", "source")}}
    return best


async def match_cve(db, cve: dict, persist: bool = True) -> list[dict]:
    affected = cve.get("affected") or []
    products = {product_key(a.get("vendor"), a.get("product") or a.get("package")) for a in affected} - {""}
    packages = {norm(a["package"]) for a in affected if a.get("package")}
    results: list[dict] = []
    if products or packages:
        query = {"$or": [{"product_norm": {"$in": list(products)}}, {"package_norm": {"$in": list(packages)}}]}
        comps = [c async for c in db.asset_components.find(query)]
        asset_ids = list({c["asset_id"] for c in comps})
        assets = {a["asset_id"]: a async for a in db.assets.find({"asset_id": {"$in": asset_ids}})}
        for comp in comps:
            m = match_component(comp, affected)
            if not m:
                continue
            a = assets.get(comp["asset_id"], {})
            results.append({
                "asset_id": comp["asset_id"], "asset_name": a.get("name"), "hostname": a.get("hostname"),
                "ip": a.get("ip"), "environment": a.get("environment"), "criticality": a.get("criticality"),
                "exposure": a.get("exposure"), "business_impact": a.get("business_impact"), "owner": a.get("owner"),
                "component": {"vendor": comp.get("vendor"), "product": comp.get("product"),
                              "version": comp.get("version"), "package": comp.get("package")},
                **m,
            })
    if persist:
        summary = {
            "potentially_affected": sum(r["result"] == POTENTIAL for r in results),
            "unknown": sum(r["result"] == UNKNOWN for r in results),
            "not_affected": sum(r["result"] == NOT_AFFECTED for r in results),
            "asset_ids": sorted({r["asset_id"] for r in results if r["result"] != NOT_AFFECTED}),
            "computed_at": utcnow(),
        }
        await db.cves.update_one({"cve_id": cve["cve_id"]}, {"$set": {"match_summary": summary}})
    return results
