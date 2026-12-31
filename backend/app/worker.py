"""Trusted internal producers only. Register tasks explicitly with stable names."""

from celery import Celery
from kombu import Queue
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.assessments.evidence import configured as review_configured
from app.config import Settings, configure_logging
from app.infrastructure import redis_url, store
from app.sync.jobs import TASKS


def create_worker():
    cfg = Settings()
    configure_logging(cfg)
    worker = Celery("securelen", broker=redis_url(cfg))
    worker.conf.update(
        task_queues=tuple(
            Queue("securelen." + name)
            for name in (
                "internal",
                "repositories",
                "baseline",
                "incremental",
                "red",
                "blue",
                "reports",
            )
        ),
        beat_schedule={
            "full-reviews": {
                "task": "securelen.assessments.review",
                "schedule": 10.0,
                "options": {"queue": "securelen.baseline", "expires": 10},
            },
            "github-pushes": {
                "task": "securelen.github.dispatch",
                "schedule": 10.0,
                "options": {"queue": "securelen.internal", "expires": 10},
            },
        },
        task_default_queue="securelen.internal",
        task_routes={
            "securelen.sync.*": {"queue": "securelen.repositories"},
            "securelen.red.*": {"queue": "securelen.red"},
            "securelen.blue.*": {"queue": "securelen.blue"},
        },
        task_create_missing_queues=False,
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        task_ignore_result=True,
        worker_prefetch_multiplier=1,
        worker_enable_remote_control=False,
        task_soft_time_limit=cfg.task_timeout - 5,
        task_time_limit=cfg.task_timeout,
        broker_connection_retry_on_startup=True,
        broker_connection_max_retries=5,
        worker_hijack_root_logger=False,
    )

    if not review_configured(cfg):
        worker.conf.beat_schedule.pop("full-reviews", None)

    if cfg.assessment_continuous and review_configured(cfg):
        worker.conf.beat_schedule["assessment-refresh"] = {
            "task": "securelen.assessments.refresh",
            "schedule": 300.0,
            "options": {"queue": "securelen.baseline", "expires": 300},
        }

    @worker.task(name="securelen.assessments.refresh", shared=False)
    def refresh():
        from app.assessments.service import refresh_due

        refresh_due()

    @worker.task(
        name="securelen.diagnostic",
        shared=False,
        autoretry_for=(RedisConnectionError, RedisTimeoutError),
        retry_backoff=True,
        max_retries=2,
    )
    def diagnostic():
        store().set("securelen:diagnostic", "ok", ex=30)

    @worker.task(name="securelen.github.dispatch", shared=False)
    def dispatch():
        from app.github.dispatch import drain

        drain()

    @worker.task(name="securelen.assessments.review", shared=False)
    def review():
        from app.assessments.service import poll

        poll()

    @worker.task(
        name="securelen.red.review",
        shared=False,
        acks_late=True,
        max_retries=0,
    )
    def red_review(review_id: str):
        from app.red_team.service import execute

        execute(review_id)

    @worker.task(
        name="securelen.blue.reconcile",
        shared=False,
        acks_late=True,
        max_retries=1,
    )
    def blue_reconcile(branch_id: str, scan_id: str):
        from app.blue_team.service import reconcile_branch_scan

        reconcile_branch_scan(branch_id, scan_id)

    for operation, suffix in TASKS.items():
        register_sync(worker, operation, suffix)
    return worker


def register_sync(worker, operation, suffix):
    from app.sync.engine import run
    from app.sync.storage import Limits

    timeout = Limits().job_timeout

    @worker.task(
        bind=True,
        name="securelen.sync." + suffix,
        shared=False,
        max_retries=2,
        time_limit=timeout,
        soft_time_limit=max(1, timeout - 5),
        acks_late=True,
    )
    def synchronize(self, job_id):
        if run(job_id, operation):
            raise self.retry(countdown=10 * 2**self.request.retries)


worker = create_worker()
