"""Opt-in PostgreSQL integration tests. Never use the configured application DB."""

import secrets
import subprocess
import time
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from app.database import get_engine


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


@pytest.fixture(scope="module")
def database():
    with pytest.MonkeyPatch.context() as env:
        env.setenv("POSTGRES_PASSWORD", secrets.token_hex(32))
        cid = docker(
            "run",
            "-d",
            "--rm",
            "-e",
            "POSTGRES_PASSWORD",
            "-p",
            "127.0.0.1::5432",
            "postgres:17-alpine",
        )
        get_engine.cache_clear()
        try:
            port = docker("port", cid, "5432/tcp").split(":")[1]
            for key, value in {
                "host": "127.0.0.1",
                "port": port,
                "user": "postgres",
                "db": "postgres",
            }.items():
                env.setenv("POSTGRES_" + key.upper(), value)
            for _ in range(60):
                if (
                    subprocess.run(
                        ["docker", "exec", cid, "pg_isready", "-h", "127.0.0.1"],
                        check=False,
                    ).returncode
                    == 0
                ):
                    break
                time.sleep(0.5)
            else:
                pytest.fail("PostgreSQL did not start")
            cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
            cfg.attributes["container_id"] = cid
            command.upgrade(cfg, "head")
            yield cfg
        finally:
            if get_engine.cache_info().currsize:
                get_engine().dispose()
            get_engine.cache_clear()
            docker("stop", cid)


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="module")
def services(database):
    from redis.exceptions import ConnectionError as RedisUnavailable

    from app.infrastructure import store

    with pytest.MonkeyPatch.context() as env:
        env.setenv("REDIS_PASSWORD", secrets.token_hex(32))
        env.setenv("REDIS_HOST", "127.0.0.1")
        env.setenv("AUTH_LIMIT", "100")
        env.setenv("ENVIRONMENT", "development")
        cid = docker(
            "run",
            "-d",
            "--rm",
            "-e",
            "REDIS_PASSWORD",
            "-p",
            "127.0.0.1::6379",
            "redis:7-alpine",
            "sh",
            "-ec",
            'exec redis-server --requirepass "$REDIS_PASSWORD"',
        )
        try:
            env.setenv("REDIS_PORT", docker("port", cid, "6379/tcp").split(":")[1])
            store.cache_clear()
            for _ in range(30):
                try:
                    if store().ping():
                        break
                except RedisUnavailable:
                    time.sleep(0.2)
            else:
                pytest.fail("Redis did not start")
            yield store()
        finally:
            store().close()
            store.cache_clear()
            docker("stop", cid)


import httpx

from app.main import create_app


@pytest.fixture
async def client(services):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()),
        base_url="http://localhost",
        headers={"X-SecureLen": "1"},
    ) as client:
        yield client
