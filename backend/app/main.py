import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import assets, audit, auth, cases, cves, dashboard, misc, settings, users
from app.core.config import get_settings
from app.core.permissions import DEFAULT_ROLES
from app.core.ratelimit import RateLimitMiddleware
from app.core.redis import get_redis
from app.core.security import hash_password
from app.core.utils import utcnow
from app.db.mongo import close_client, ensure_indexes, get_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cti")


async def bootstrap(db) -> None:
    await ensure_indexes(db)
    for role in DEFAULT_ROLES:
        await db.roles.update_one({"name": role["name"]},
                                  {"$setOnInsert": {**role, "created_at": utcnow()}}, upsert=True)
    s = get_settings()
    if not await db.users.find_one({"roles": "admin"}):
        await db.users.insert_one({
            "username": s.admin_username, "email": s.admin_email, "full_name": "Administrator",
            "password_hash": hash_password(s.admin_password), "roles": ["admin"], "active": True,
            "must_change_password": True, "api_keys": [], "created_at": utcnow(), "created_by": "bootstrap",
        })
        log.warning("Created initial admin user '%s' — change the password after first login", s.admin_username)
    if not await db.risk_snapshots.find_one():
        from app.services.risk import take_snapshot
        await take_snapshot(db, reason="initial")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await bootstrap(get_db())
    yield
    await close_client()


app = FastAPI(title=get_settings().app_name, lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json",
              redoc_url=None)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_list, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type", "X-API-Key"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


for r in (auth, users, cves, cases, assets, audit, dashboard, settings, misc):
    app.include_router(r.router)


@app.get("/api/health")
async def health():
    db_ok = redis_ok = False
    try:
        db_ok = (await get_db().command("ping")).get("ok") == 1
    except Exception:
        pass
    try:
        redis_ok = await get_redis().ping()
    except Exception:
        pass
    status = 200 if db_ok and redis_ok else 503
    return JSONResponse({"status": "ok" if status == 200 else "degraded", "mongo": db_ok, "redis": redis_ok},
                        status_code=status)
