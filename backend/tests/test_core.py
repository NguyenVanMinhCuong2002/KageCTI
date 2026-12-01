from app.collectors import cve_program, ghsa, nvd, osv
from app.services.config_store import DEFAULTS
from app.services.enrichment import classify_reference, merge_fragments, needs_ai_research
from app.services.matching import NOT_AFFECTED, POTENTIAL, UNKNOWN, match_component
from app.services.risk import score_asset_risk
from app.services.versioning import compare, in_range, parse_range_expression


def test_compare():
    assert compare("1.2.10", "1.2.9") == 1
    assert compare("2.4.58", "2.4.58") == 0
    assert compare("1.1.1w", "1.1.1") == 1
    assert compare("1.1.1w", "1.1.1k") == 1
    assert compare("7.4.3-build2", "7.4.2") == 1
    assert compare("1.0", "1.0.0") == 0
    assert compare("*", "1.0") is None


def test_in_range():
    assert in_range("2.4.57", {"end_excluding": "2.4.58"}) is True
    assert in_range("2.4.58", {"end_excluding": "2.4.58"}) is False
    assert in_range("1.5", {"start_including": "2.0", "end_excluding": "3.0"}) is False
    assert in_range("2.0", {"start_including": "2.0", "end_including": "2.0"}) is True
    assert in_range("1.0", {"fixed": "1.2"}) is True
    assert in_range("1.0", {"exact": "1.0"}) is True
    assert in_range("1.0", {}) is None
    r = parse_range_expression(">= 1.0, < 1.4.2")
    assert r.start_including == "1.0" and r.end_excluding == "1.4.2"


def test_matching():
    affected = [{"vendor": "apache", "product": "http_server", "ranges": [{"start_including": "2.4.0", "end_excluding": "2.4.59"}]}]
    comp = {"vendor": "Apache", "product": "Apache HTTP Server", "version": "2.4.57"}
    assert match_component(comp, affected)["result"] == POTENTIAL
    assert match_component({**comp, "version": "2.4.62"}, affected)["result"] == NOT_AFFECTED
    assert match_component({**comp, "version": None}, affected)["result"] == UNKNOWN
    assert match_component({"vendor": "nginx", "product": "nginx", "version": "1.0"}, affected) is None
    pkg = [{"product": "requests", "package": "requests", "ecosystem": "PyPI", "ranges": [{"end_excluding": "2.32.0"}]}]
    assert match_component({"package": "requests", "ecosystem": "pypi", "version": "2.31.0"}, pkg)["result"] == POTENTIAL


def test_risk():
    cfg = DEFAULTS["risk_scoring"]
    cve = {"cvss": {"score": 9.8}, "epss": {"score": 0.9}, "kev": {"in_kev": True}}
    hi = score_asset_risk(cve, {"criticality": "critical", "exposure": "internet", "business_impact": "critical"}, cfg)
    lo = score_asset_risk({"cvss": {"score": 4.0}}, {"criticality": "low", "exposure": "isolated",
                                                    "business_impact": "low"}, cfg)
    assert hi["level"] == "critical" and hi["score"] > 90
    assert lo["level"] == "low"


def test_reference_classification():
    assert "patch" in classify_reference({"url": "https://github.com/foo/bar/commit/abc"})
    assert "exploit" in classify_reference({"url": "https://www.exploit-db.com/exploits/1"})
    assert "exploit" in classify_reference({"url": "https://github.com/someone/CVE-2024-1234-poc"})


NVD_ITEM = {"cve": {
    "id": "CVE-2024-0001", "published": "2024-01-01T00:00:00.000", "lastModified": "2024-01-02T00:00:00.000",
    "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "Buffer overflow in Foo"}],
    "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                   "cvssData": {"version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N",
                                                "baseSeverity": "CRITICAL"}}]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:foo:*:*:*:*:*:*:*:*",
                                                 "versionEndExcluding": "3.2.1"}]}]}],
    "references": [{"url": "https://acme.example/advisory", "tags": ["Vendor Advisory", "Patch"]}],
}}


def test_nvd_normalize_and_merge():
    frag = nvd.normalize(NVD_ITEM)
    assert frag["affected"][0]["ranges"] == [{"end_excluding": "3.2.1"}]
    merged = merge_fragments({"nvd": frag, "epss": {"epss": {"score": 0.5, "percentile": 0.9, "date": "2024-01-03"}}})
    assert merged["severity"] == "CRITICAL"
    assert merged["patch"]["status"] == "verified"
    assert merged["patch"]["latest_fixed"] == "3.2.1"
    assert merged["epss"]["score"] == 0.5
    assert "mitigation" in needs_ai_research({"completeness": {**merged["completeness"], "has_patch": False,
                                                               "has_fixed_version": False}})


def test_cve5_normalize():
    rec = {"cveMetadata": {"cveId": "CVE-2024-0002", "state": "PUBLISHED", "datePublished": "2024-02-01T00:00:00Z"},
           "containers": {"cna": {
               "descriptions": [{"lang": "en", "value": "X"}],
               "affected": [{"vendor": "Acme", "product": "Bar", "defaultStatus": "unaffected",
                             "versions": [{"version": "1.0", "status": "affected", "lessThan": "1.4", "versionType": "semver"},
                                          {"version": "1.4", "status": "unaffected", "lessThan": "*"}]}],
               "references": [{"url": "https://x.example"}]}}}
    f = cve_program.normalize(rec)
    assert f["affected"][0]["ranges"] == [{"start_including": "1.0", "end_excluding": "1.4"}]
    assert f["fixed_versions"][0]["version"] == "1.4"


def test_osv_and_ghsa_normalize():
    v = {"id": "GHSA-xxxx", "aliases": ["CVE-2024-0003"], "affected": [{"package": {"ecosystem": "PyPI", "name": "foo"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}], "references": []}
    assert osv.cve_ids_of(v) == ["CVE-2024-0003"]
    f = osv.normalize(v, "CVE-2024-0003")
    assert f["affected"][0]["ranges"] == [{"end_excluding": "2.0", "fixed": "2.0"}]
    g = ghsa.normalize({"cve_id": "CVE-2024-0004", "ghsa_id": "GHSA-1", "html_url": "https://github.com/advisories/GHSA-1",
                        "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "foo"},
                                             "vulnerable_version_range": "< 1.2", "first_patched_version": "1.2"}]})
    assert g["affected"][0]["ecosystem"] == "PyPI" and g["fixed_versions"][0]["version"] == "1.2"


def test_tech_filter_query():
    from app.api.routes.cves import build_query, tech_clause
    assert tech_clause("apache:http_server") == {"affected": {"$elemMatch": {
        "product_norm": {"$in": ["http_server"]}, "vendor_norm": "apache"}}}
    # vendor prefix in the product name is also accepted
    c = tech_clause("Apache:Apache HTTP Server")["affected"]["$elemMatch"]
    assert set(c["product_norm"]["$in"]) == {"apache_http_server", "http_server"}
    assert tech_clause("pkg:PyPI/jinja2")["affected"]["$elemMatch"]["package"]["$regex"] == "^jinja2$"
    assert "$or" in tech_clause("openssl")["affected"]["$elemMatch"]
    q_any = build_query(None, None, None, None, None, None, None, None, None, None, None, None, None,
                        ["openssl", "nginx:nginx"], "any")
    assert len(q_any["$and"]) == 1 and len(q_any["$and"][0]["$or"]) == 2
    q_all = build_query(None, None, None, None, None, None, None, None, None, None, None, None, None,
                        ["openssl", "nginx:nginx"], "all")
    assert len(q_all["$and"]) == 2
