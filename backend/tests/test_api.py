import asyncio
import os
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from helpers import account
from sqlalchemy import select, update

from app.accounts import digest
from app.database import session
from app.main import create_app
from app.models import AuthSession, Project, User

pytestmark = [
    pytest.mark.anyio,
    pytest.mark.skipif(
        os.getenv("SECURELEN_TEST_POSTGRES") != "1",
        reason="Requires disposable PostgreSQL and Redis",
    ),
]
root = "/api/v1"
auth = root + "/auth"
me = root + "/users/me"
projects = root + "/projects"


async def test_accounts(client):
    assert (await client.get(me)).status_code == 401
    data = await account(client)
    with session() as db:
        assert db.scalar(
            select(User.password_hash).where(User.email == data["email"])
        ).startswith("$argon2id$")
    duplicate = await client.post(
        auth + "/register",
        json={**data, "email": data["email"].upper(), "display_name": "Test"},
    )
    assert duplicate.status_code == 409
    assert (
        await client.post(
            auth + "/login", json={**data, "password": secrets.token_hex(16)}
        )
    ).status_code == 401
    assert (await client.get(me)).json()["email"] == data["email"]
    assert (await client.patch(me, json={"display_name": "Updated"})).json()[
        "display_name"
    ] == "Updated"
    for path, extra in [(me, {"status": "ACTIVE"}), (me, {"admin": True})]:
        assert (await client.patch(path, json=extra)).status_code == 422
    with session() as db, db.begin():
        db.execute(
            update(User).where(User.email == data["email"]).values(status="DISABLED")
        )
    assert (await client.get(me)).status_code == 401
    assert (await client.post(auth + "/refresh")).status_code == 401
    assert (await client.post(auth + "/login", json=data)).status_code == 401


async def test_rotation_and_expiry(client):
    await account(client)
    old = client.cookies["securelen_refresh"]
    renewed = await client.post(auth + "/refresh")
    assert renewed.status_code == 200, renewed.text
    current = client.cookies["securelen_refresh"]
    assert old != current
    assert (await client.get(me)).status_code == 401
    assert (
        await client.get(me, headers={"Authorization": "Bearer invalid"})
    ).status_code == 401
    client.headers["Authorization"] = "Bearer " + renewed.json()["access_token"]
    assert (await client.get(me)).status_code == 200
    assert (
        await client.post(
            auth + "/refresh", headers={"cookie": "securelen_refresh=" + old}
        )
    ).status_code == 401
    assert (await client.post(auth + "/logout")).status_code == 204
    assert (await client.get(me)).status_code == 401
    assert (
        await client.post(
            auth + "/refresh", headers={"cookie": "securelen_refresh=" + current}
        )
    ).status_code == 401
    await account(client)
    with session() as db, db.begin():
        past = datetime.now(UTC) - timedelta(seconds=1)
        db.execute(
            update(AuthSession)
            .where(
                AuthSession.refresh_digest
                == digest(client.cookies["securelen_refresh"])
            )
            .values(access_until=past, expires_at=past)
        )
    assert (await client.get(me)).status_code == 401
    assert (await client.post(auth + "/refresh")).status_code == 401


async def test_projects(client):
    await account(client)
    owner = client.headers["Authorization"]
    for invalid in (
        {"name": " "},
        {"name": "n", "owner_id": "invalid"},
        {"name": "x" * 121},
    ):
        assert (await client.post(projects, json=invalid)).status_code == 422
    for name in ("first", "second"):
        response = await client.post(projects, json={"name": name})
        assert response.status_code == 201, response.text
    assert (await client.post(projects, json={"name": "first"})).status_code == 409
    path = projects + "/" + response.json()["id"]
    assert (await client.get(path)).json()["name"] == "second"
    page = (await client.get(projects + "?limit=1&offset=1")).json()
    assert page["total"] == 2 and page["items"][0]["name"] == "first"
    assert (await client.get(projects + "?limit=101")).status_code == 422
    assert (
        await client.patch(path, json={"name": "edited", "description": "text"})
    ).json()["description"] == "text"
    for bad in ({}, {"owner_id": "x"}, {"name": None}):
        assert (await client.patch(path, json=bad)).status_code == 422
    await account(client)
    assert (await client.get(projects)).json()["total"] == 0
    assert (await client.get(path)).status_code == 404
    assert (await client.patch(path, json={"name": "other"})).status_code == 404
    assert (await client.delete(path)).status_code == 404
    client.headers["Authorization"] = owner
    assert (await client.delete(path)).status_code == 204
    assert (await client.get(path)).status_code == 404
    assert (await client.get(projects)).json()["total"] == 1
    with session() as db:
        assert (
            db.scalar(select(Project.archived_at).where(Project.name == "edited"))
            is not None
        )


async def test_health_and_rate(client, services, monkeypatch):
    assert (await client.get(root + "/health/ready")).status_code == 200
    assert services.ping()
    services.set("securelen:auth:127.0.0.1", 100, ex=23)
    try:
        result = await client.post(
            auth + "/refresh", headers={"Origin": "http://localhost:5173"}
        )
        assert result.status_code == 429
        assert 1 <= int(result.headers["retry-after"]) <= 23
        assert "Retry-After" in result.headers["access-control-expose-headers"]
    finally:
        services.delete("securelen:auth:127.0.0.1")

    def unavailable():
        raise ConnectionError("private diagnostic")

    monkeypatch.setattr("app.api.check_dependencies", unavailable)
    response = await client.get(root + "/health/ready")
    assert response.status_code == 503 and "private" not in response.text


def test_worker(services):
    from app.worker import create_worker

    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "celery",
            "-A",
            "app.worker:worker",
            "worker",
            "--pool=solo",
            "--without-gossip",
            "--without-mingle",
            "-Q",
            "securelen.internal",
        ]
    ) as process:
        try:
            # A previous test module may have imported the global worker with
            # a disposable broker that has since been torn down.
            with create_worker() as producer:
                producer.tasks["securelen.diagnostic"].delay()
            for _ in range(80):
                if services.get("securelen:diagnostic") == b"ok":
                    return
                assert process.poll() is None
                time.sleep(0.2)
            pytest.fail("No worker response")
        finally:
            process.terminate()


async def test_invalid_fields_and_production_cookie(services, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ORIGINS", '["https://localhost"]')
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()),
        base_url="https://localhost",
        headers={"X-SecureLen": "1"},
    ) as client:
        raw = secrets.token_hex(20)
        rejected = await client.post(
            auth + "/register", json={"email": "bad", "password": raw, "admin": True}
        )
        assert rejected.status_code == 422 and raw not in rejected.text
        assert rejected.json()["code"] == "invalid_input"
        await account(client)
        assert next(iter(client.cookies.jar)).secure
        assert (await client.get(me)).status_code == 200


async def test_refresh_single_use_under_contention(client):
    await account(client)
    headers = {"cookie": "securelen_refresh=" + client.cookies["securelen_refresh"]}
    results = await asyncio.gather(
        *(client.post(auth + "/refresh", headers=headers) for _ in range(2))
    )
    assert sorted(response.status_code for response in results) == [200, 401]


async def test_stale_tab_cannot_rotate_or_revoke_replacement_session(client):
    first = await account(client)
    login = await client.post(auth + "/login", json=first)
    previous = login.json()["session_id"]
    await account(client)
    restored = await client.post(auth + "/refresh")
    current = restored.json()["session_id"]
    assert current != previous
    headers = {"X-SecureLen-Session": previous}
    for endpoint in ("/refresh", "/logout"):
        denied = await client.post(auth + endpoint, headers=headers)
        assert denied.status_code == 401
        assert "set-cookie" not in denied.headers
    headers = {"X-SecureLen-Session": current}
    rotated = await client.post(auth + "/refresh", headers=headers)
    assert rotated.status_code == 200
    assert rotated.json()["session_id"] == current
    assert (await client.post(auth + "/logout", headers=headers)).status_code == 204
    assert (await client.post(auth + "/refresh", headers=headers)).status_code == 401
