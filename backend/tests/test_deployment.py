"""Opt-in rehearsal on the disposable Docker services from conftest."""

import asyncio
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import httpx
import psycopg
import pytest
from helpers import account
from pydantic import ValidationError

from app.config import Settings
from app.database import get_engine
from app.healthcheck import probe
from app.main import create_app

ROOT = Path(__file__).resolve().parents[2]
HOST = "securelen.example.org"


@pytest.mark.parametrize("host", ["", "host:443", "Bad", "a..b", "x/y", "*", "x\n"])
def test_invalid_production_hosts(host):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            environment="production",
            allowed_hosts=[host],
            origins=["https://" + HOST],
        )


@pytest.mark.parametrize("hosts,origins", [([], ["https://" + HOST]), ([HOST], [])])
def test_production_requires_nonempty_allowlists(hosts, origins):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            environment="production",
            allowed_hosts=hosts,
            origins=origins,
        )


def setup_job(operation, **variables):
    result = subprocess.run(
        [sys.executable, "deploy.py", operation],
        cwd=ROOT / "backend",
        env={**os.environ, **variables},
        check=False,
        capture_output=True,
        timeout=45,
    )
    for value in variables.values():
        if len(value) >= 24:
            assert value.encode() not in result.stdout + result.stderr
    return result.returncode


async def check_app():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()),
        base_url="https://" + HOST,
        headers={"X-SecureLen": "1"},
    ) as client:
        assert (await client.send(probe(ready=True))).status_code == 200
        assert (await client.get("/openapi.json")).status_code == 404
        await account(client)
        assert next(iter(client.cookies.jar)).secure
        project = await client.post("/api/v1/projects", json={"name": "Rehearsal"})
        assert project.status_code == 201
        assert (
            await client.delete("/api/v1/projects/" + project.json()["id"])
        ).status_code == 204


@pytest.mark.skipif(
    os.getenv("SECURELEN_TEST_POSTGRES") != "1", reason="Requires disposable services"
)
def test_runtime_and_restore(database, services, monkeypatch):
    # Use only the fresh test container. Never run CREATE or RESTORE on a configured DB.
    container = database.attributes["container_id"]
    execute = ["docker", "exec", "-i", container]
    for name in ("securelen", "restored"):
        subprocess.run(
            [*execute, "createdb", "-U", "postgres", name], check=True, timeout=20
        )
    monkeypatch.setenv("POSTGRES_DB", "securelen")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOWED_HOSTS", json.dumps([HOST]))
    monkeypatch.setenv("ORIGINS", json.dumps(["https://" + HOST]))
    runtime = secrets.token_hex(32)
    migration = secrets.token_hex(32)
    roles = {
        "POSTGRES_RUNTIME_PASSWORD": runtime,
        "POSTGRES_MIGRATION_PASSWORD": migration,
    }
    assert (
        setup_job("bootstrap", **{**roles, "POSTGRES_RUNTIME_PASSWORD": migration}) != 0
    )
    assert setup_job("bootstrap", **roles) == 0
    for _ in range(2):
        assert (
            setup_job(
                "migrate",
                POSTGRES_USER="securelen_migrator",
                POSTGRES_PASSWORD=migration,
            )
            == 0
        )
    assert setup_job("bootstrap", **roles) != 0
    monkeypatch.setenv("POSTGRES_USER", "securelen_runtime")
    monkeypatch.setenv("POSTGRES_PASSWORD", runtime)
    get_engine().dispose()
    get_engine.cache_clear()
    try:
        asyncio.run(check_app())
    finally:
        get_engine().dispose()
        get_engine.cache_clear()

    archive = subprocess.check_output(
        [*execute, "pg_dump", "-U", "postgres", "-Fc", "securelen"], timeout=30
    )
    subprocess.run(
        [*execute, "pg_restore", "-U", "postgres", "--exit-on-error", "-d", "restored"],
        input=archive,
        timeout=30,
        check=True,
    )
    # pg_restore into a pre-created database does not restore database-level ACLs.
    subprocess.run(
        [
            *execute,
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "restored",
            "-c",
            "REVOKE CREATE, TEMPORARY ON DATABASE restored FROM PUBLIC",
        ],
        check=True,
        timeout=15,
    )
    for name in ("securelen", "restored"):
        with psycopg.connect(
            host="127.0.0.1",
            port=int(os.environ["POSTGRES_PORT"]),
            dbname=name,
            user="securelen_runtime",
            password=runtime,
            autocommit=True,
        ) as db:
            assert db.execute("SELECT name FROM projects").fetchall() == [
                ("Rehearsal",)
            ]
            assert db.execute(
                "SELECT has_database_privilege(current_database(), 'TEMP')"
            ).fetchone() == (False,)
            for query in (
                "CREATE TABLE public.forbidden(id int)",
                "CREATE TEMP TABLE forbidden(id int)",
                "DELETE FROM projects WHERE false",
                "UPDATE audit_logs SET action='test' WHERE false",
                "UPDATE alembic_version SET version_num='test' WHERE false",
                "SET ROLE securelen_migrator",
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    db.execute(query)


@pytest.mark.skipif(
    os.getenv("SECURELEN_TEST_COMPOSE") != "1", reason="Requires Docker Compose v2"
)
def test_production_compose():
    # No operator .env or ambient credentials. Nothing is started.
    credentials = {
        key: secrets.token_hex(32)
        for key in (
            "POSTGRES_PASSWORD",
            "POSTGRES_MIGRATION_PASSWORD",
            "POSTGRES_ADMIN_PASSWORD",
            "REDIS_PASSWORD",
        )
    }
    env = {
        "PATH": os.environ["PATH"],
        "ALLOWED_HOSTS": json.dumps([HOST]),
        "ORIGINS": json.dumps(["https://" + HOST]),
        **credentials,
    }
    compose = [
        "docker",
        "compose",
        "--env-file",
        os.devnull,
        "--profile",
        "setup",
        "-f",
        "compose.production.yaml",
        "config",
    ]
    missing = subprocess.run(
        [*compose, "-q"],
        cwd=ROOT,
        env={k: v for k, v in env.items() if k != "POSTGRES_ADMIN_PASSWORD"},
        capture_output=True,
        check=False,
        timeout=20,
    )
    assert missing.returncode != 0 and b"POSTGRES_ADMIN_PASSWORD" in missing.stderr
    config = json.loads(
        subprocess.check_output(
            [*compose, "--format", "json"], cwd=ROOT, env=env, timeout=20
        )
    )
    assert config["name"] == "securelen-production"
    assert config["networks"]["internal"]["internal"]
    services = config["services"]
    assert {name for name, svc in services.items() if svc.get("ports")} == {"frontend"}
    assert services["frontend"]["ports"][0]["host_ip"] == "127.0.0.1"
    for name in ("postgres", "redis"):
        assert "@sha256:" in services[name]["image"]
    for name in ("bootstrap", "migrate"):
        assert services[name]["profiles"] == ["setup"]
        assert "REDIS_PASSWORD" not in services[name]["environment"]
    assert services["migrate"]["environment"]["POSTGRES_USER"] == "securelen_migrator"
    for name in (
        "api",
        "beat",
        "worker-internal",
        "worker-repositories",
        "worker-baseline",
        "worker-red",
        "worker-blue",
    ):
        service = services[name]
        assert service["read_only"] and "ALL" in service["cap_drop"]
        assert service["image"] == services["api"]["image"]
        settings = service["environment"]
        assert settings["POSTGRES_USER"] == "securelen_runtime"
        assert settings["POSTGRES_PASSWORD"] == credentials["POSTGRES_PASSWORD"]
        assert (
            settings["ENVIRONMENT"] == "production"
            and settings["GITHUB_ENABLED"] == "false"
        )
        for key in ("POSTGRES_MIGRATION_PASSWORD", "POSTGRES_ADMIN_PASSWORD"):
            assert credentials[key] not in settings.values()
    probe_settings = services["api"]["healthcheck"]
    assert "--ready" in probe_settings["test"]
    assert probe_settings["start_period"] in ("2m30s", "150s")
    assert probe_settings["timeout"] == "5s"
    for name in ("worker-repositories", "worker-baseline"):
        service = services[name]
        assert service["volumes"][0]["source"] == "syncdata"
        assert service["volumes"][0]["target"] == service["environment"]["SYNC_ROOT"]


def test_rehearsal_rejects_unsafe_overrides(tmp_path, monkeypatch):
    import runpy

    module = runpy.run_path(str(ROOT / "scripts" / "rehearse_deployment.py"))
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "securelen-production")
    monkeypatch.setenv("DOCKER_HOST", "tcp://example.invalid")
    monkeypatch.setenv("POSTGRES_PASSWORD", secrets.token_hex(32))
    stack = module["Stack"](tmp_path)
    assert stack.name.startswith("securelen-rehearsal-")
    assert stack.env["POSTGRES_PASSWORD"] != os.environ["POSTGRES_PASSWORD"]
    assert {"COMPOSE_PROJECT_NAME", "DOCKER_HOST"}.isdisjoint(stack.env)

    volume = {"name": stack.name + "_pgdata"}
    port = {"host_ip": "127.0.0.1"}
    config = {
        "name": stack.name,
        "volumes": {"pgdata": volume},
        "networks": {},
        "services": {"frontend": {"ports": [port]}},
    }
    monkeypatch.setattr(
        stack, "run", lambda *args: json.dumps(config) if "config" in args else ""
    )
    stack.validate()
    for resource, key, unsafe in (
        (port, "host_ip", "0.0.0.0"),
        (volume, "name", "securelen-production_pgdata"),
        (volume, "external", True),
    ):
        with monkeypatch.context() as patch:
            patch.setitem(resource, key, unsafe)
            with pytest.raises(RuntimeError):
                stack.validate()
