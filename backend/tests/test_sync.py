import asyncio
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from celery.contrib.testing.worker import start_worker
from helpers import account
from sqlalchemy import select
from test_github import config as config  # noqa: PLC0414 - expose fixture to pytest
from test_github import (
    connect,
    integration,
    link,
    project,
)
from test_github import fake as fake  # noqa: PLC0414 - expose fixture to pytest
from test_storage import (
    commit,
    git,
)
from test_storage import remote as remote  # noqa: PLC0414 - expose fixture to pytest

from app.database import session
from app.github import routes
from app.models import RepositoryBranch, RepositorySnapshot, Scan
from app.models import SynchronizationJob as Job
from app.sync import engine
from app.sync.storage import Limits, Storage, SyncError

pytestmark = [pytest.mark.anyio, integration]


@pytest.fixture
async def setup(client, fake, remote, tmp_path, monkeypatch):
    monkeypatch.setenv("SYNC_ROOT", str(tmp_path / "private"))
    monkeypatch.setenv("SYNC_LOCK_WAIT", "0.05")
    monkeypatch.setattr(engine, "configuration", routes.configuration)
    monkeypatch.setattr(engine, "GitHub", routes.GitHub)
    fake.name = "repo"
    fake.sha = git(remote, "rev-parse", "HEAD")
    await link(client)
    return await project(client)


async def connected(client, setup):
    r = await client.post(setup, json=connect)
    assert r.status_code == 200, r.text
    return "/api/v1/repositories/" + r.json()["id"]


async def latest(client, url):
    response = await client.get(url + "/sync/status")
    assert response.status_code == 200, response.text
    return response.json()["latest"]


async def test_delivery(client, setup, remote, fake, services):
    from app.worker import create_worker

    # No other test's queued jobs should run in this worker.
    services.delete("securelen.repositories")
    with (
        create_worker() as worker,
        start_worker(
            worker,
            perform_ping_check=False,
            queues=["securelen.repositories"],
            pool="solo",
            shutdown_timeout=10,
        ),
    ):
        url = await connected(client, setup)
        for _ in range(60):
            row = await latest(client, url)
            if row["status"] not in ("QUEUED", "RUNNING"):
                break
            await asyncio.sleep(0.15)
        assert row["status"] == "COMPLETED", row
        assert row["measurements"]["cache_bytes"] > 0
        assert (await client.get(url + "/sync/status")).json()["branches"][0][
            "ready_for_assessment"
        ]
        assert not engine.run(row["id"], "INITIAL")
        await connected(client, setup)
        assert (await latest(client, url))["id"] == row["id"]
        assert (await client.get(url + "/snapshots")).json()[0]["inventory"][
            "files"
        ] == 1
        assert (await client.get(url + "/commits")).json()[0]["sha"] == fake.sha
        assert (await client.get(url + "/sync/history?limit=1")).json()[0]["id"] == row[
            "id"
        ]
    await account(client)
    for suffix in ["/sync/status", "/sync/history", "/commits", "/snapshots"]:
        assert (await client.get(url + suffix)).status_code == 404
    assert (
        await client.get("/api/v1/synchronizations/" + row["id"])
    ).status_code == 404
    assert (await client.post(url + "/sync", json={})).status_code == 404


async def test_fetch_and_recovery(client, setup, remote, fake, services):
    url = await connected(client, setup)
    row = await latest(client, url)
    initial = fake.sha
    storage = Storage(Limits(), UUID(row["repository_id"]))
    with storage.lease():
        assert engine.run(row["id"], "INITIAL")
    assert (await latest(client, url))["failure_code"] == "lock_busy"
    engine.run(row["id"], "INITIAL")
    assert (await latest(client, url))["status"] == "COMPLETED", await latest(
        client, url
    )
    (remote / "source").write_text("next")
    fake.sha = commit(remote)
    a, b = await asyncio.gather(
        *(client.post(url + "/sync", json={}) for i in range(2))
    )
    assert a.status_code == b.status_code == 202 and a.json()["id"] == b.json()["id"]
    engine.run(a.json()["id"], "FETCH")
    row = await latest(client, url)
    assert row["measurements"]["previous"] == "LINEAR", row
    assert "fetch_ms" in row["measurements"]
    invalid = (await client.post(url + "/sync", json={"target_sha": "0" * 40})).json()
    engine.run(invalid["id"], "FETCH")
    assert (await latest(client, url))["failure_code"] == "commit_unavailable"
    with session() as db, db.begin():
        db.scalar(
            select(RepositorySnapshot).where(
                RepositorySnapshot.repository_id == UUID(row["repository_id"]),
                RepositorySnapshot.sha == initial,
            )
        ).last_used_at = datetime.now(UTC) - timedelta(days=10)
        assert db.scalar(select(Scan)) is None
        assert not db.get(RepositoryBranch, UUID(row["branch_id"])).baseline_scan_id
    cleanup = (await client.post(url + "/sync", json={"operation": "CLEANUP"})).json()
    engine.run(cleanup["id"], "CLEANUP")
    assert not (storage.snapshots / initial).exists()
    snapshot = (
        await client.post(
            url + "/sync", json={"operation": "SNAPSHOT", "target_sha": initial}
        )
    ).json()
    engine.run(snapshot["id"], "SNAPSHOT")
    assert (storage.snapshots / initial / "source").read_text() == "first"
    assert (await client.get(url + "/sync/status")).json()["branches"][0][
        "synchronized_sha"
    ] == fake.sha
    job = (await client.post(url + "/sync", json={})).json()
    with session() as db, db.begin():
        db.get(RepositoryBranch, UUID(row["branch_id"])).observed_sha = "f" * 40
    engine.run(job["id"], "FETCH")
    assert (await latest(client, url))["status"] == "CANCELLED"


async def test_lease_and_publication(client, setup, monkeypatch, services, fake):
    from celery import Celery

    def fail(*args, **kwargs):
        raise ConnectionError("private")

    with monkeypatch.context() as m:
        m.setattr(Celery, "send_task", fail)
        url = await connected(client, setup)
    row = await latest(client, url)
    assert row["failure_code"] == "publication_failed"
    storage = Storage(Limits(), UUID(row["repository_id"]))
    key = "securelen:sync:" + row["repository_id"]
    with storage.lease():
        services.set(key, "replacement", ex=5)
        with pytest.raises(SyncError, match="lock_lost"):
            storage.guard()
    assert services.get(key) == b"replacement"
    services.delete(key)
    retry = (await client.post(url + "/sync", json={})).json()
    with session() as db, db.begin():
        job = db.get(Job, UUID(retry["id"]))
        job.started_at = datetime.now(UTC) - timedelta(hours=1)
        job.status = "RUNNING"
    fake.revoked = True
    engine.run(retry["id"], "INITIAL")
    assert (await latest(client, url))["failure_code"] == "authorization_revoked"
    assert not storage.cache.exists()


async def test_non_linear_and_deleted(client, setup, remote, fake):
    url = await connected(client, setup)
    row = await latest(client, url)
    engine.run(row["id"], "INITIAL")
    git(remote, "switch", "--orphan", "other")
    (remote / "new").write_text("unrelated")
    fake.sha = commit(remote)
    git(remote, "branch", "-f", "main", "HEAD")
    row = (await client.post(url + "/sync", json={})).json()
    engine.run(row["id"], "FETCH")
    completed = await latest(client, url)
    assert completed["measurements"]["previous"] == "NON_LINEAR"
    assert completed["measurements"]["baseline"] == "NONE"
    fake.missing = True
    row = (await client.post(url + "/sync", json={})).json()
    engine.run(row["id"], "FETCH")
    assert (await latest(client, url))["failure_code"] == "branch_missing"
    status = (await client.get(url + "/sync/status")).json()["branches"][0]
    assert status["synchronized_sha"] == fake.sha and not status["ready_for_assessment"]
