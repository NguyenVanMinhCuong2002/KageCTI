from celery import Celery

from app.core.config import get_settings

s = get_settings()
celery_app = Celery("cti", broker=s.redis_url, backend=s.redis_url, include=["app.workers.tasks"])
celery_app.conf.update(
    task_default_queue="default",
    task_routes={"cti.collect_*": {"queue": "collect"}, "ai.*": {"queue": "ai"}},
    task_acks_late=True,                # re-delivered if a worker dies mid-task
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_time_limit=3600,
    task_soft_time_limit=3300,
    result_expires=86400,
    broker_transport_options={"visibility_timeout": 7200},
    timezone="UTC",
    # The beat process only ticks; what runs and how often is read from
    # system_configs.scheduler so it can be changed at runtime from Settings.
    beat_schedule={"scheduler-tick": {"task": "cti.scheduler_tick", "schedule": 60.0}},
)
