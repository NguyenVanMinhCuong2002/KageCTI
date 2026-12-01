"""In-app + Telegram notifications."""
import html
import logging

import httpx

from app.core.utils import utcnow
from app.services.config_store import get_config

log = logging.getLogger(__name__)

KINDS = {"new_cve", "kev", "asset_match", "ai_result", "risk_change", "task", "system"}


async def notify(db, *, kind: str, title: str, message: str, severity: str = "info",
                 link: str | None = None, cve_id: str | None = None, user: str | None = None,
                 setting_flag: str | None = None) -> None:
    cfg = await get_config(db, "notifications")
    if setting_flag and not cfg.get(setting_flag, True):
        return
    if cfg.get("in_app", True):
        await db.notifications.insert_one({
            "kind": kind, "title": title, "message": message, "severity": severity,
            "link": link, "cve_id": cve_id, "user": user, "read_by": [], "created_at": utcnow(),
        })
    if cfg.get("telegram"):
        await send_telegram(db, f"<b>{html.escape(title)}</b>\n{html.escape(message)}")


async def send_telegram(db, text: str) -> bool:
    tg = await get_config(db, "telegram")
    token, chat = tg.get("bot_token"), tg.get("notify_chat_id")
    if not token or not chat:
        return False
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post(f"https://api.telegram.org/bot{token}/sendMessage",
                             json={"chat_id": chat, "text": text[:4000], "parse_mode": "HTML",
                                   "disable_web_page_preview": True})
            return r.status_code == 200
    except httpx.HTTPError:
        log.warning("telegram send failed", exc_info=True)
        return False
