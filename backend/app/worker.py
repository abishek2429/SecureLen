"""Trusted internal producers only. Register tasks explicitly with stable names."""

from celery import Celery
from kombu import Queue
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.config import Settings, configure_logging
from app.infrastructure import redis_url, store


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
        task_default_queue="securelen.internal",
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

    @worker.task(
        name="securelen.diagnostic",
        autoretry_for=(RedisConnectionError, RedisTimeoutError),
        retry_backoff=True,
        max_retries=2,
    )
    def diagnostic():
        store().set("securelen:diagnostic", "ok", ex=30)

    return worker


worker = create_worker()
