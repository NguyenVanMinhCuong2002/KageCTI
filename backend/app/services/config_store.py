"""Runtime configuration stored in ``system_configs`` with typed defaults.

Secrets inside configs (fields listed in SECRET_FIELDS) are encrypted at rest
and masked when returned by the API.
"""
from copy import deepcopy

from app.core.config import get_settings
from app.core.security import decrypt_secret, encrypt_secret, mask_secret
from app.core.utils import utcnow

DEFAULTS: dict[str, dict] = {
    "cti_sources": {
        "nvd": {"enabled": True, "label": "NVD API 2.0"},
        "cve_program": {"enabled": True, "label": "CVE Program (cvelistV5)", "max_records_per_run": 400},
        "cisa_kev": {"enabled": True, "label": "CISA KEV"},
        "epss": {"enabled": True, "label": "FIRST EPSS", "batch_size": 100, "max_per_run": 3000},
        "osv": {"enabled": True, "label": "OSV.dev", "max_per_run": 300},
        "ghsa": {"enabled": True, "label": "GitHub Security Advisories"},
        "vendor_feeds": {
            "enabled": True,
            "label": "Vendor Security Advisories (RSS/Atom)",
            "feeds": [
                {"name": "Ubuntu Security Notices", "url": "https://ubuntu.com/security/notices/rss.xml"},
                {"name": "Microsoft MSRC", "url": "https://api.msrc.microsoft.com/update-guide/rss"},
                {"name": "Cisco PSIRT", "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"},
            ],
        },
        "telegram": {"enabled": False, "label": "Telegram channels/groups (bot must be a member)"},
    },
    "telegram": {"bot_token": "", "notify_chat_id": "", "allowed_chat_ids": []},
    "ai_agent": {
        "enabled": True,
        "auto_trigger": True,
        "min_cvss": 7.0,
        "include_kev": True,
        "only_when_assets_match": False,
        "max_tasks_per_day": 50,
        "max_age_days": 30,
        "retry_cooldown_hours": 24,
        "agents": {"cve_research": True, "patch_research": True, "mitigation": True, "validation": True},
    },
    "risk_scoring": {
        "weights": {"cvss": 0.35, "epss": 0.20, "kev": 0.15, "criticality": 0.15, "exposure": 0.10, "business_impact": 0.05},
        "criticality_map": {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0},
        "exposure_map": {"isolated": 0.1, "internal": 0.4, "dmz": 0.8, "internet": 1.0},
        "business_impact_map": {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0},
        "exploit_bonus": 5,
        "thresholds": {"critical": 80, "high": 60, "medium": 35},
    },
    "notifications": {
        "in_app": True,
        "telegram": False,
        "min_cvss_new_cve": 9.0,
        "notify_kev": True,
        "notify_asset_match": True,
        "notify_ai_results": True,
        "notify_risk_change": True,
    },
    "scheduler": {
        "jobs": {
            "collect_nvd": {"enabled": True, "interval_minutes": 60, "label": "NVD incremental sync"},
            "collect_cve_program": {"enabled": True, "interval_minutes": 60, "label": "CVE Program delta"},
            "collect_kev": {"enabled": True, "interval_minutes": 360, "label": "CISA KEV"},
            "collect_epss": {"enabled": True, "interval_minutes": 1440, "label": "EPSS refresh"},
            "collect_osv": {"enabled": True, "interval_minutes": 720, "label": "OSV (inventory packages)"},
            "collect_ghsa": {"enabled": True, "interval_minutes": 120, "label": "GitHub Advisories"},
            "collect_vendor_feeds": {"enabled": True, "interval_minutes": 180, "label": "Vendor advisories"},
            "collect_telegram": {"enabled": False, "interval_minutes": 10, "label": "Telegram"},
            "rematch_all": {"enabled": True, "interval_minutes": 720, "label": "Re-match CVEs vs inventory"},
            "risk_snapshot": {"enabled": True, "interval_minutes": 1440, "label": "Daily risk snapshot"},
            "ai_sweep": {"enabled": True, "interval_minutes": 120, "label": "Create AI tasks for incomplete CVEs"},
        }
    },
}

SECRET_FIELDS = {("telegram", "bot_token")}


async def get_config(db, key: str, decrypt: bool = True) -> dict:
    doc = await db.system_configs.find_one({"key": key})
    value = deepcopy(DEFAULTS.get(key, {}))
    if doc:
        _deep_merge(value, doc.get("value", {}))
    if decrypt:
        for k, f in SECRET_FIELDS:
            if k == key and value.get(f):
                value[f] = decrypt_secret(value[f])
    # environment overrides for secrets
    s = get_settings()
    if key == "telegram":
        value["bot_token"] = value.get("bot_token") or s.telegram_bot_token
        value["notify_chat_id"] = value.get("notify_chat_id") or s.telegram_chat_id
    return value


async def get_config_masked(db, key: str) -> dict:
    v = await get_config(db, key)
    for k, f in SECRET_FIELDS:
        if k == key and v.get(f):
            v[f] = mask_secret(v[f])
    return v


async def set_config(db, key: str, value: dict, actor: str) -> tuple[dict, dict]:
    before = await get_config(db, key, decrypt=False)
    stored = deepcopy(value)
    for k, f in SECRET_FIELDS:
        if k == key and f in stored:
            if "•" in (stored[f] or ""):           # masked value echoed back: keep old
                stored[f] = before.get(f, "")
            elif stored[f]:
                stored[f] = encrypt_secret(stored[f])
    await db.system_configs.update_one(
        {"key": key},
        {"$set": {"value": stored, "updated_at": utcnow(), "updated_by": actor}},
        upsert=True,
    )
    return before, stored


def _deep_merge(base: dict, override: dict) -> None:
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
