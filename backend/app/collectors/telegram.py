"""Telegram channels/groups collector (Bot API).

The bot must be added (with permission) to the channels/groups listed in
``telegram.allowed_chat_ids``. Messages from any other chat are ignored.
Telegram chatter is low-trust: it only creates *mentions* for a CVE; the
CVE is then fetched from NVD/CVE Program to get authoritative data.
"""
from __future__ import annotations

from app.collectors.base import fetch, get_state, http_client, log, set_state
from app.core.utils import CVE_RE, utcnow
from app.services.config_store import get_config
from app.services.cve_store import ingest


async def collect(db) -> dict:
    tg = await get_config(db, "telegram")
    token = tg.get("bot_token")
    if not token:
        return {"skipped": "no bot token"}
    allowed = {str(c) for c in tg.get("allowed_chat_ids", [])}
    state = await get_state(db, "telegram")
    offset = int(state.get("offset", 0))
    mentions: dict[str, dict] = {}
    async with http_client() as client:
        r = await fetch(client, "GET", f"https://api.telegram.org/bot{token}/getUpdates",
                        params={"offset": offset, "timeout": 0, "allowed_updates": '["message","channel_post"]'})
        updates = r.json().get("result", []) if r.status_code == 200 else []
    for u in updates:
        offset = max(offset, u["update_id"] + 1)
        msg = u.get("channel_post") or u.get("message") or {}
        chat = msg.get("chat", {})
        if allowed and str(chat.get("id")) not in allowed and f"@{chat.get('username')}" not in allowed:
            continue
        text = msg.get("text") or msg.get("caption") or ""
        for cid in {m.upper() for m in CVE_RE.findall(text)}:
            link = f"https://t.me/{chat['username']}/{msg.get('message_id')}" if chat.get("username") else None
            frag = mentions.setdefault(cid, {"cve_id": cid, "references": [], "mentions": []})
            if link:
                frag["references"].append({"url": link, "tags": ["Telegram"]})
            frag["mentions"].append({"chat": chat.get("title") or chat.get("username"), "text": text[:500]})
    stats = await ingest(db, [(cid, "telegram", f, None) for cid, f in mentions.items()])
    unknown = [cid for cid in mentions if not await db.cve_sources.find_one({"cve_id": cid, "source": "nvd"})]
    if unknown:
        from app.workers.celery_app import celery_app
        celery_app.send_task("cti.collect_specific", kwargs={"cve_ids": unknown[:50]}, queue="collect")
    await set_state(db, "telegram", offset=offset, last_run=utcnow().isoformat())
    log.info("Telegram sync: %s", stats)
    return {**stats, "mentions": len(mentions)}
