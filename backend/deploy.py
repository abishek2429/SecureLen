"""Operator-only commands for the dedicated Compose database."""

import argparse
import os

import psycopg
from alembic import command
from alembic.config import Config
from psycopg import sql

from app.config import Settings
from app.models import Base


def bootstrap(db: psycopg.Connection, migration: str, runtime: str) -> None:
    """One transaction on a fresh database. Never reset an existing role."""
    if db.execute(
        "SELECT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)"
    ).fetchone()[0]:
        raise ValueError("Expected an empty public schema")
    for role, password in (
        ("securelen_migrator", migration),
        ("securelen_runtime", runtime),
    ):
        verifier = db.pgconn.encrypt_password(
            password.encode(), role.encode(), b"scram-sha-256"
        )
        db.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(verifier.decode())
            )
        )
    db.execute(
        sql.SQL("REVOKE CREATE, TEMPORARY ON DATABASE {} FROM PUBLIC").format(
            sql.Identifier(db.info.dbname)
        )
    )
    db.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    db.execute("GRANT CREATE, USAGE ON SCHEMA public TO securelen_migrator")
    db.execute("GRANT USAGE ON SCHEMA public TO securelen_runtime")


def grant_runtime(db: psycopg.Connection) -> None:
    # Exclude Alembic and unrelated objects. No blanket grants on future tables.
    tables = sql.SQL(", ").join(
        sql.Identifier("public", name) for name in Base.metadata.tables
    )
    db.execute(
        sql.SQL("GRANT SELECT, INSERT, UPDATE ON {} TO securelen_runtime").format(
            tables
        )
    )
    db.execute("REVOKE UPDATE ON public.audit_logs FROM securelen_runtime")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["bootstrap", "migrate"])
    operation = parser.parse_args().operation
    cfg = Settings(_env_file=None)
    initial = operation == "bootstrap"
    expected = "postgres" if initial else "securelen_migrator"
    if cfg.postgres_user != expected or not cfg.postgres_password:
        raise ValueError("Unexpected database role or missing credentials")
    password = cfg.postgres_password.get_secret_value()
    if not initial:
        command.upgrade(Config("alembic.ini"), "head")
    with psycopg.connect(
        host=cfg.postgres_host,
        port=cfg.postgres_port,
        dbname=cfg.postgres_db,
        user=expected,
        password=password,
        connect_timeout=5,
    ) as db:
        if initial:
            migration = os.environ["POSTGRES_MIGRATION_PASSWORD"]
            runtime = os.environ["POSTGRES_RUNTIME_PASSWORD"]
            credentials = {password, migration, runtime}
            if len(credentials) != 3 or min(map(len, credentials)) < 24:
                raise ValueError("Use three distinct, long database credentials")
            bootstrap(db, migration, runtime)
        else:
            grant_runtime(db)


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - never print setup secrets or SQL in the job log
        raise SystemExit(
            "Database setup failed. Check role, database state and migration revision."
        ) from None
