from datetime import datetime
from functools import lru_cache
from typing import ClassVar
from uuid import UUID, uuid4

from sqlalchemy import URL, DateTime, Engine, MetaData, create_engine, func
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from app.config import Settings


@lru_cache
def get_engine() -> Engine:
    cfg = Settings()
    if not cfg.postgres_password:
        raise ConnectionError("POSTGRES_PASSWORD is required for database access")
    url = URL.create(
        "postgresql+psycopg",
        username=cfg.postgres_user,
        password=cfg.postgres_password.get_secret_value(),
        host=cfg.postgres_host,
        port=cfg.postgres_port,
        database=cfg.postgres_db,
    )
    return create_engine(
        url,
        pool_pre_ping=True,
        hide_parameters=True,
        pool_timeout=2,
        connect_args={
            "connect_timeout": 2,
            "options": "-c timezone=UTC -c statement_timeout=5000",
        },
    )


def session() -> Session:
    """Use with session() as db, db.begin() for a bounded transaction."""
    return Session(get_engine(), expire_on_commit=False)


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "pk": "pk_%(table_name)s",
            "fk": "fk_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
        }
    )
    type_annotation_map: ClassVar = {datetime: DateTime(timezone=True)}


class Record(Base):
    __abstract__ = True
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
