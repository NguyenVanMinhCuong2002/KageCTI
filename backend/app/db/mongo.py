"""MongoDB access (PyMongo async API) and index management.

The API process keeps one long-lived client. Celery tasks open a short-lived
client per task via ``task_db()`` because an async client is bound to the
event loop it was created on.
"""
from contextlib import asynccontextmanager

from pymongo import ASCENDING, DESCENDING, AsyncMongoClient, IndexModel

from app.core.config import get_settings

COLLECTIONS = [
    "users", "roles", "cves", "cve_sources", "cve_history", "assets",
    "asset_components", "vulnerability_cases", "assessments", "remediations",
    "ai_tasks", "ai_findings", "risk_snapshots", "notifications", "audit_logs",
    "system_configs",
]

_client: AsyncMongoClient | None = None


def get_client() -> AsyncMongoClient:
    global _client
    if _client is None:
        s = get_settings()
        _client = AsyncMongoClient(s.mongo_uri, tz_aware=True, serverSelectionTimeoutMS=10000)
    return _client


def get_db():
    return get_client()[get_settings().mongo_db]


async def close_client():
    global _client
    if _client is not None:
        await _client.close()
        _client = None


@asynccontextmanager
async def task_db():
    s = get_settings()
    client = AsyncMongoClient(s.mongo_uri, tz_aware=True, serverSelectionTimeoutMS=10000)
    try:
        yield client[s.mongo_db]
    finally:
        await client.close()


INDEXES: dict[str, list[IndexModel]] = {
    "users": [IndexModel("username", unique=True), IndexModel("email", unique=True,
                                                                   partialFilterExpression={"email": {"$type": "string"}})],
    "roles": [IndexModel("name", unique=True)],
    "cves": [
        IndexModel("cve_id", unique=True),
        IndexModel([("published", DESCENDING)]),
        IndexModel([("last_modified", DESCENDING)]),
        IndexModel([("first_seen", DESCENDING)]),
        IndexModel("triage_status"),
        IndexModel("severity"),
        IndexModel("kev.in_kev"),
        IndexModel([("epss.score", DESCENDING)]),
        IndexModel([("cvss.score", DESCENDING)]),
        IndexModel("affected.vendor_norm"),
        IndexModel("affected.product_norm"),
        IndexModel([("cve_id", "text"), ("description", "text"), ("affected.product", "text"), ("affected.vendor", "text")],
                   name="cve_text"),
    ],
    "cve_sources": [
        IndexModel([("cve_id", ASCENDING), ("source", ASCENDING)], unique=True),
        IndexModel("fetched_at"),
    ],
    "cve_history": [IndexModel([("cve_id", ASCENDING), ("ts", DESCENDING)])],
    "assets": [
        IndexModel("asset_id", unique=True),
        IndexModel("hostname"),
        IndexModel("ip"),
        IndexModel("owner"),
    ],
    "asset_components": [
        IndexModel("asset_id"),
        IndexModel([("vendor_norm", ASCENDING), ("product_norm", ASCENDING)]),
        IndexModel([("ecosystem", ASCENDING), ("package", ASCENDING)]),
    ],
    "vulnerability_cases": [
        IndexModel("cve_id", unique=True),
        IndexModel("status"),
        IndexModel("assignee"),
        IndexModel([("risk.score", DESCENDING)]),
        IndexModel([("updated_at", DESCENDING)]),
    ],
    "assessments": [IndexModel([("case_id", ASCENDING), ("ts", DESCENDING)])],
    "remediations": [IndexModel([("case_id", ASCENDING), ("ts", DESCENDING)])],
    "ai_tasks": [
        IndexModel("idempotency_key", unique=True),
        IndexModel("status"),
        IndexModel([("cve_id", ASCENDING), ("created_at", DESCENDING)]),
    ],
    "ai_findings": [IndexModel([("cve_id", ASCENDING), ("created_at", DESCENDING)]), IndexModel("task_id")],
    "risk_snapshots": [IndexModel([("ts", DESCENDING)])],
    "notifications": [IndexModel([("created_at", DESCENDING)]), IndexModel("read_by")],
    "audit_logs": [
        IndexModel([("ts", DESCENDING)]),
        IndexModel("category"),
        IndexModel("action"),
        IndexModel("actor"),
        IndexModel([("target_type", ASCENDING), ("target_id", ASCENDING)]),
    ],
    "system_configs": [IndexModel("key", unique=True)],
}


async def ensure_indexes(db) -> None:
    existing = set(await db.list_collection_names())
    for name in COLLECTIONS:
        if name not in existing:
            await db.create_collection(name)
        if INDEXES.get(name):
            await db[name].create_indexes(INDEXES[name])
