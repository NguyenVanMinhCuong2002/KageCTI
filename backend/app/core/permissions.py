"""RBAC permission catalogue and default roles."""

PERMISSIONS: dict[str, str] = {
    "dashboard:read": "View dashboard",
    "cve:read": "View CVEs",
    "cve:triage": "Accept / mark Not Affected",
    "cve:export": "Export Excel",
    "case:read": "View vulnerability cases",
    "case:write": "Assess, assign, remediate cases",
    "case:verify": "Verify and close cases",
    "asset:read": "View asset inventory",
    "asset:write": "Manage asset inventory",
    "audit:read": "View audit log",
    "ai:run": "Trigger AI research / review AI findings",
    "settings:read": "View settings",
    "settings:write": "Change settings, sources, scheduler",
    "user:manage": "Manage users, roles and API keys",
}

DEFAULT_ROLES = [
    {"name": "admin", "description": "Full access", "permissions": ["*"], "builtin": True},
    {
        "name": "analyst",
        "description": "Security analyst: triage, assessment, remediation tracking",
        "permissions": ["dashboard:read", "cve:read", "cve:triage", "cve:export", "case:read", "case:write",
                        "case:verify", "asset:read", "audit:read", "ai:run", "settings:read"],
        "builtin": True,
    },
    {
        "name": "asset_manager",
        "description": "Maintains the technology inventory",
        "permissions": ["dashboard:read", "cve:read", "case:read", "asset:read", "asset:write"],
        "builtin": True,
    },
    {
        "name": "viewer",
        "description": "Read-only",
        "permissions": ["dashboard:read", "cve:read", "case:read", "asset:read"],
        "builtin": True,
    },
]


def has_permission(granted: set[str], needed: str) -> bool:
    if "*" in granted or needed in granted:
        return True
    prefix = needed.split(":")[0] + ":*"
    return prefix in granted
