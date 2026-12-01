"""Fixed-window rate limiting backed by Redis."""
import time

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from app.core.config import get_settings
from app.core.redis import get_redis


async def hit(key: str, limit: int, window: int = 60) -> bool:
    r = get_redis()
    bucket = f"rl:{key}:{int(time.time() // window)}"
    n = await r.incr(bucket)
    if n == 1:
        await r.expire(bucket, window + 1)
    return n <= limit


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path.startswith("/api/") and request.url.path != "/api/health":
            ip = request.client.host if request.client else "unknown"
            try:
                ok = await hit(f"ip:{ip}", get_settings().rate_limit_per_minute)
            except Exception:  # Redis outage must not take the API down
                ok = True
            if not ok:
                return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429,
                                    headers={"Retry-After": "60"})
        return await call_next(request)


async def login_limit(request: Request, username: str):
    ip = request.client.host if request.client else "unknown"
    limit = get_settings().login_rate_limit_per_minute
    if not await hit(f"login:{ip}", limit) or not await hit(f"login-user:{username.lower()}", limit):
        raise HTTPException(429, "Too many login attempts, try again later")
