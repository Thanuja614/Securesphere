"""Tests for Celery worker registration/tasks and deterministic lab seeder."""

from __future__ import annotations

from sqlalchemy import select

from app.cli.seed_lab_data import seed_demo_organization
from app.models.organization import Organization
from app.workers.celery_app import celery_app
from app.workers.tasks import evaluate_all_orgs_detection, expire_all_orgs_intel


def test_celery_app_registers_beat_tasks() -> None:
    assert "app.workers.tasks.evaluate_all_orgs_detection" in celery_app.tasks
    assert "app.workers.tasks.expire_all_orgs_intel" in celery_app.tasks
    assert "app.workers.tasks.enforce_all_orgs_retention" in celery_app.tasks


def test_seed_demo_organization_is_idempotent(db_session, monkeypatch) -> None:
    res1 = seed_demo_organization(db_session, slug="lab-verify")
    assert res1["status"] == "seeded"

    res2 = seed_demo_organization(db_session, slug="lab-verify")
    assert res2["status"] == "already_seeded"

    org = db_session.scalar(select(Organization).where(Organization.slug == "lab-verify"))
    assert org is not None

    # Verify task functions execute cleanly when scoped to session
    from contextlib import contextmanager

    @contextmanager
    def _fake_scope():
        yield db_session

    monkeypatch.setattr("app.workers.tasks.session_scope", _fake_scope)
    det_res = evaluate_all_orgs_detection()
    assert det_res["orgs_processed"] == 1
    exp_res = expire_all_orgs_intel()
    assert exp_res["expired_indicators"] == 0
