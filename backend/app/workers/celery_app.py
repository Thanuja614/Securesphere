"""Celery application instance and Beat periodic schedules for SecureSphere."""

from __future__ import annotations

from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "securesphere",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    beat_schedule={
        "periodic-detection-evaluation": {
            "task": "app.workers.tasks.evaluate_all_orgs_detection",
            "schedule": crontab(minute="*/5"),
        },
        "periodic-intel-expiry": {
            "task": "app.workers.tasks.expire_all_orgs_intel",
            "schedule": crontab(minute=0, hour="*/1"),
        },
        "periodic-log-retention": {
            "task": "app.workers.tasks.enforce_all_orgs_retention",
            "schedule": crontab(minute=30, hour=2),
        },
    },
)
