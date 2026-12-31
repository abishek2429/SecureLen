"""Signed synthetic deliveries. PostgreSQL, Redis, Celery and Git are real."""

import asyncio
import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from celery import Celery
from celery.beat import Scheduler
from celery.contrib.testing.worker import start_worker
from pydantic import SecretStr
from sqlalchemy import select, update
from test_github import integration, project
from test_storage import commit
from test_sync import config as config  # noqa: PLC0414 - pytest fixtures
from test_sync import (
    connected,
    latest,
)
from test_sync import fake as fake  # noqa: PLC0414 - pytest fixtures
from test_sync import remote as remote  # noqa: PLC0414 - pytest fixtures
from test_sync import setup as setup  # noqa: PLC0414 - pytest fixtures

from app.database import session
from app.github import dispatch, webhooks
from app.models import (
    RepositoryBranch,
    Scan,
    SynchronizationJob,
    WebhookDispatch,
    WebhookEvent,
)
from app.sync import engine

pytestmark = [pytest.mark.anyio, integration]
URL = "/api/v1/integrations/github/webhook"


def signed_push(fake, monkeypatch, config, services):
    fake.owner = secrets.randbits(48) + 1
    secret = secrets.token_hex(32)
    config.cfg.webhook_secret = SecretStr(secret)
    monkeypatch.setattr(webhooks, "configuration", lambda: config)
    services.delete("securelen.internal", "securelen.repositories")

    def signed(*, delivery=None, event="push", raw=None, **overrides):
        payload = {
            "repository": {"id": 21, "owner": {"id": fake.owner}},
            "installation": {"id": 11},
            "ref": "refs/heads/main",
            "after": fake.sha,
            "deleted": False,
            "extra": "private π",
            **overrides,
        }
        body = (
            raw if raw is not None else json.dumps(payload, ensure_ascii=False).encode()
        )
        return {
            "content": body,
            "headers": {
                "Content-Type": "application/json",
                "X-GitHub-Delivery": delivery or str(uuid4()),
                "X-GitHub-Event": event,
                "X-Hub-Signature-256": "sha256="
                + hmac.new(secret.encode(), body, "sha256").hexdigest(),
            },
        }

    return signed


@pytest.fixture
async def push(setup, fake, monkeypatch, config, services):
    yield signed_push(fake, monkeypatch, config, services)
    with session() as db, db.begin():
        db.execute(update(WebhookDispatch).values(due_at=None))


async def initialize(client, path):
    url = await connected(client, path)
    row = await latest(client, url)
    engine.run(row["id"], "INITIAL")
    assert (await latest(client, url))["status"] == "COMPLETED"
    return url


def tick():
    with session() as db, db.begin():
        db.execute(
            update(WebhookDispatch)
            .where(WebhookDispatch.due_at.is_not(None))
            .values(due_at=datetime.now(UTC))
        )
    dispatch.drain()


def items(signed):
    with session() as db:
        return db.scalars(
            select(WebhookDispatch)
            .join(WebhookEvent)
            .where(WebhookEvent.delivery_id == signed["headers"]["X-GitHub-Delivery"])
        ).all()


async def test_signature_and_limits(client, push, config, caplog):
    signed = push()

    async def status(**data):
        return (await client.post(URL, **data)).status_code

    assert await status(content=b"x" * (2 * 1024**2 + 1)) == 413
    assert await status(content=b"{") == 403
    assert await status(**{**signed, "content": signed["content"] + b" "}) == 403
    assert await status(**push(raw=b"{")) == 400
    assert await status(**push(delivery="invalid")) == 400
    assert await status(**push(after="0" * 40)) == 400
    assert await status(**push(installation={"id": True})) == 400
    assert await status(**push(event="ping", raw=b"{}")) == 202
    assert await status(**push(extra="x" * 70000)) == 202
    assert "private π" not in caplog.text
    assert signed["headers"]["X-Hub-Signature-256"] not in caplog.text
    config.cfg.webhook_secret = None
    assert await status(**signed) == 503


async def test_fanout_replay_and_authority(client, push, setup, fake, remote):
    urls = [
        await initialize(client, setup),
        await initialize(client, await project(client)),
    ]
    for data in [
        push(installation={"id": 12}),
        push(repository={"id": 22, "owner": {"id": fake.owner}}),
        push(repository={"id": 21, "owner": {"id": 32}}),
        push(ref="refs/heads/other"),
        push(ref="refs/tags/main"),
    ]:
        assert (await client.post(URL, **data)).status_code == 202
        assert not items(data)
    (remote / "source").write_text("second")
    fake.sha = commit(remote)
    signed = push()
    replies = await asyncio.gather(*(client.post(URL, **signed) for _ in range(4)))
    assert all(r.status_code == 202 and not r.content for r in replies)
    replay = push()
    assert (await client.post(URL, **replay)).status_code == 202
    assert not items(replay)
    assert len(items(signed)) == 2
    await asyncio.gather(
        asyncio.to_thread(dispatch.drain), asyncio.to_thread(dispatch.drain)
    )
    rows = items(signed)
    assert len({row.job_id for row in rows}) == 2
    for url in urls:
        job = await latest(client, url)
        assert job["trigger"] == "PUSH" and job["requested_sha"] == fake.sha
        engine.run(job["id"], "FETCH")
        assert (await latest(client, url))["resolved_sha"] == fake.sha
    tick()
    assert all(row.status == "PROCESSED" for row in items(signed))
    with session() as db:
        assert db.scalar(select(Scan)) is None
        assert all(
            db.get(RepositoryBranch, r.branch_id).baseline_scan_id is None for r in rows
        )


async def test_disconnected_and_revoked(client, setup, push, fake):
    url = await initialize(client, setup)
    active = await initialize(client, await project(client))
    data = push()
    await client.post(URL, **data)
    await client.delete(url)
    dispatch.drain()
    assert sum(row.job_id is not None for row in items(data)) == 1
    fake.revoked = True
    job = await latest(client, active)
    engine.run(job["id"], "FETCH")
    assert (await latest(client, active))["failure_code"] == "authorization_revoked"
    tick()
    assert all(row.status == "FAILED" for row in items(data))


async def test_rapid_and_out_of_order(client, setup, push, fake, remote):
    url = await initialize(client, setup)
    previous = fake.sha
    (remote / "source").write_text("new")
    fake.sha = commit(remote)
    new, late = push(), push(after=previous)
    await client.post(URL, **new)
    dispatch.drain()
    await client.post(URL, **late)
    dispatch.drain()
    assert not items(late)[0].job_id
    engine.run(str(items(new)[0].job_id), "FETCH")
    tick()
    engine.run(str(items(late)[0].job_id), "FETCH")
    row = await latest(client, url)
    assert row["resolved_sha"] == previous and row["status"] == "COMPLETED"
    branch = (await client.get(url + "/sync/status")).json()["branches"][0]
    assert branch["synchronized_sha"] == branch["observed_sha"] == fake.sha


async def test_deletion_check_and_recreation(client, setup, push, fake):
    url = await initialize(client, setup)
    for missing in [False, True]:
        fake.missing = missing
        data = push(after="0" * 40, deleted=True, extra=str(missing))
        await client.post(URL, **data)
        tick()
        job = await latest(client, url)
        assert job["operation"] == "CHECK_BRANCH" and job["requested_sha"] is None
        engine.run(job["id"], "CHECK_BRANCH")
        with session() as db:
            b = db.get(RepositoryBranch, UUID(job["branch_id"]))
            assert b.missing is missing and b.monitoring and b.latest_commit_id
    fake.missing = False
    await client.post(URL, **push())
    tick()
    engine.run((await latest(client, url))["id"], "FETCH")
    assert (await client.get(url + "/sync/status")).json()["branches"][0][
        "ready_for_assessment"
    ]


async def test_recovery(client, setup, push, monkeypatch):
    url = await initialize(client, setup)
    data = push()
    await client.post(URL, **data)

    def fail(*args, **kwargs):
        raise ConnectionError()

    with monkeypatch.context() as m:
        m.setattr(Celery, "send_task", fail)
        dispatch.drain()
    assert (await latest(client, url))["failure_code"] == "publication_failed"
    tick()
    lost = items(data)[0].job_id
    with session() as db, db.begin():
        db.get(SynchronizationJob, lost).created_at = datetime.now(UTC) - timedelta(
            hours=2
        )
    tick()
    recovered = items(data)[0]
    assert recovered.job_id != lost and recovered.attempts == 3
    engine.run(str(lost), "FETCH")
    engine.run(str(recovered.job_id), "FETCH")
    tick()
    assert items(data)[0].status == "PROCESSED"


async def test_worker_delivery(client, setup, push, services, remote, fake):
    from app.worker import create_worker

    url = await initialize(client, setup)
    (remote / "source").write_text("worker")
    fake.sha = commit(remote)
    data = push()
    assert (await client.post(URL, **data)).status_code == 202
    with (
        create_worker() as worker,
        start_worker(
            worker,
            perform_ping_check=False,
            queues=["securelen.internal", "securelen.repositories"],
            pool="solo",
            shutdown_timeout=10,
        ),
    ):
        # Advance one actual Beat entry without sleeping through its interval.
        scheduler = Scheduler(app=worker)
        scheduler.schedule["github-pushes"].last_run_at -= timedelta(seconds=11)
        assert scheduler.tick() == 0
        scheduler.close()
        for _ in range(60):
            job = await latest(client, url)
            if job["trigger"] == "PUSH" and job["status"] == "COMPLETED":
                break
            await asyncio.sleep(0.15)
        assert job["status"] == "COMPLETED" and job["resolved_sha"] == fake.sha, job


async def test_disabled_and_archived(client, push, setup, fake):
    url = await initialize(client, setup)
    signed = push()
    assert (
        await client.patch(
            url + "/monitoring", json={"branch": "main", "enabled": False}
        )
    ).status_code == 200
    assert (await client.post(URL, **signed)).status_code == 202
    assert not items(signed)
    assert (
        await client.patch(
            url + "/monitoring", json={"branch": "main", "enabled": True}
        )
    ).status_code == 200
    # Replaying a previously ignored event must not grant it new recipients.
    assert (await client.post(URL, **signed)).status_code == 202
    assert not items(signed)
    data = push(extra="pending")
    await client.post(URL, **data)
    assert len(items(data)) == 1
    assert (await client.delete(setup.removesuffix("/repositories"))).status_code == 204
    dispatch.drain()
    row = items(data)[0]
    assert row.status == "FAILED" and not row.job_id


async def test_retry_limit(client, setup, push, monkeypatch):
    await initialize(client, setup)
    data = push()
    await client.post(URL, **data)

    def fail(*args, **kwargs):
        raise ConnectionError()

    monkeypatch.setattr(Celery, "send_task", fail)
    for _ in range(5):
        tick()
    row = items(data)[0]
    assert row.status == "FAILED" and row.attempts == 3 and row.due_at is None
