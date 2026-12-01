import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        try:
            dt = datetime.strptime(value[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


_NORM_RE = re.compile(r"[^a-z0-9]+")
# Common vendor/product spelling variants seen across NVD CPEs, CNA records and inventories.
ALIASES = {
    "microsoft_corporation": "microsoft", "microsoft_corp": "microsoft",
    "apache_software_foundation": "apache", "the_apache_software_foundation": "apache",
    "oracle_corporation": "oracle", "google_llc": "google", "cisco_systems": "cisco",
    "fortinet_inc": "fortinet", "vmware_inc": "vmware", "broadcom_vmware": "vmware",
    "palo_alto_networks": "paloaltonetworks", "palo_alto": "paloaltonetworks",
    "f5_networks": "f5", "red_hat": "redhat", "red_hat_inc": "redhat",
    "nodejs": "node_js", "node": "node_js", "http_server": "http_server",
    "httpd": "http_server", "openssl_project": "openssl",
}


def norm(name: str | None) -> str:
    if not name:
        return ""
    n = _NORM_RE.sub("_", name.lower()).strip("_")
    return ALIASES.get(n, n)


def jsonable(obj: Any) -> Any:
    if isinstance(obj, ObjectId):
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {("id" if k == "_id" else k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [jsonable(v) for v in obj]
    return obj


def content_hash(data: Any) -> str:
    return hashlib.sha256(json.dumps(jsonable(data), sort_keys=True, default=str).encode()).hexdigest()


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def diff_dicts(before: dict | None, after: dict, ignore: set[str] | None = None) -> dict:
    """Shallow field-level diff {field: {"from": x, "to": y}}."""
    before = before or {}
    ignore = ignore or set()
    out = {}
    for k in set(before) | set(after):
        if k in ignore or k == "_id":
            continue
        if jsonable(before.get(k)) != jsonable(after.get(k)):
            out[k] = {"from": jsonable(before.get(k)), "to": jsonable(after.get(k))}
    return out


def oid(value: str) -> ObjectId:
    from fastapi import HTTPException
    try:
        return ObjectId(value)
    except Exception:
        raise HTTPException(400, "Invalid id")
