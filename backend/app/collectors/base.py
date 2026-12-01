"""Shared HTTP plumbing for collectors: timeouts, retry with backoff, sync state."""
from __future__ import annotations

import asyncio
import logging
import random
from datetime import datetime

import httpx

from app.core.config import get_settings
from app.core.utils import utcnow

log = logging.getLogger("collector")

USER_AGENT = "cti-vuln-intel-platform/1.0 (+self-hosted)"
RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}


class CollectorError(Exception):
    pass


def http_client(**kw) -> httpx.AsyncClient:
    s = get_settings()
    headers = {"User-Agent": USER_AGENT, **kw.pop("headers", {})}
    return httpx.AsyncClient(timeout=httpx.Timeout(s.http_timeout_seconds, connect=15), headers=headers,
                             follow_redirects=True, **kw)


async def fetch(client: httpx.AsyncClient, method: str, url: str, *, retries: int = 5,
                base_delay: float = 2.0, **kw) -> httpx.Response:
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            r = await client.request(method, url, **kw)
            if r.status_code in RETRY_STATUS:
                ra = r.headers.get("retry-after")
                delay = float(ra) if ra and ra.isdigit() else base_delay * 2 ** attempt
                log.warning("%s %s -> %s, retry in %.1fs", method, url, r.status_code, delay)
                await asyncio.sleep(min(delay, 120) + random.random())
                continue
            return r
        except (httpx.TransportError, httpx.TimeoutException) as e:
            last_exc = e
            delay = base_delay * 2 ** attempt
            log.warning("%s %s failed (%s), retry in %.1fs", method, url, e, delay)
            await asyncio.sleep(min(delay, 120) + random.random())
    raise CollectorError(f"{method} {url} failed after {retries} retries: {last_exc}")


async def get_state(db, source: str) -> dict:
    doc = await db.system_configs.find_one({"key": f"sync_state:{source}"})
    return (doc or {}).get("value", {})


async def set_state(db, source: str, **values) -> None:
    await db.system_configs.update_one(
        {"key": f"sync_state:{source}"},
        {"$set": {**{f"value.{k}": v for k, v in values.items()}, "updated_at": utcnow()}},
        upsert=True,
    )


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
