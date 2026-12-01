"""AI Agent worker: consumes ``ai.research`` tasks from the ``ai`` queue.

It has no database access. Status updates and the final JSON go back to the
backend through the ``cti.ai_status`` / ``cti.ai_result`` tasks, where the
result is schema-validated before anything is stored.
"""
from __future__ import annotations

import logging
import os

import anthropic
from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded

from agent.runner import research

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("ai-agent")

TIMEOUT = int(os.environ.get("AI_TASK_TIMEOUT_SECONDS", "900"))
app = Celery("ai_agent", broker=os.environ["REDIS_URL"], backend=os.environ["REDIS_URL"])
app.conf.update(task_acks_late=True, task_reject_on_worker_lost=True, worker_prefetch_multiplier=1,
                task_soft_time_limit=TIMEOUT, task_time_limit=TIMEOUT + 60,
                broker_transport_options={"visibility_timeout": TIMEOUT * 3})


def _status(task_id: str, status: str, detail: str | None = None) -> None:
    app.send_task("cti.ai_status", args=[task_id, status, detail], queue="default")


@app.task(name="ai.research", bind=True, max_retries=2, default_retry_delay=120)
def research_task(self, task_id: str, task_types: list[str], agents: list[str], context: dict):
    _status(task_id, "running", "started")
    try:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise RuntimeError("ANTHROPIC_API_KEY is not configured")
        payload = research(task_types, agents, context, progress=lambda s: _status(task_id, "running", s))
    except (anthropic.RateLimitError, anthropic.APIConnectionError, anthropic.InternalServerError) as e:
        if self.request.retries < self.max_retries:
            _status(task_id, "queued", f"retrying after transient error: {type(e).__name__}")
            raise self.retry(exc=e)
        payload = {"error": f"{type(e).__name__}: {e}"}
    except SoftTimeLimitExceeded:
        payload = {"error": f"timed out after {TIMEOUT}s"}
    except anthropic.APIStatusError as e:
        payload = {"error": f"API error {e.status_code}: {e.message}"}
    except Exception as e:  # report, don't crash-loop
        log.exception("research failed for %s", context.get("cve_id"))
        payload = {"error": f"{type(e).__name__}: {e}"}
    app.send_task("cti.ai_result", args=[task_id, payload], queue="default")
    return {"task_id": task_id, "ok": "error" not in payload}
