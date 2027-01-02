"""Opaque credentials. Only the issuing response receives raw token material."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from threading import BoundedSemaphore
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import schemas
from app.enums import Account
from app.models import AuthSession, User

hasher = PasswordHasher()
dummy = hasher.hash(token_urlsafe(32))
hash_slots = BoundedSemaphore(4)
ACCESS_SECONDS = 600
SESSION_SECONDS = 604800


class InvalidCredentials(Exception):
    pass


def digest(value: str) -> str:
    if len(value) != 43 or not value.isascii():
        raise InvalidCredentials
    return sha256(value.encode()).hexdigest()


def register(db: Session, data: schemas.Register) -> User:
    with hash_slots:
        encoded = hasher.hash(data.password.get_secret_value())
    user = User(
        email=data.email.lower(),
        display_name=data.display_name,
        password_hash=encoded,
        status=Account.ACTIVE,
    )
    db.add(user)
    db.commit()
    return user


def update_profile(db: Session, user: User, data: schemas.ProfileUpdate) -> User:
    user.display_name = data.display_name
    db.commit()
    return user


def issue(db: Session, row: AuthSession):
    access, refresh = token_urlsafe(32), token_urlsafe(32)
    now = datetime.now(UTC)
    row.access_digest = digest(access)
    row.refresh_digest = digest(refresh)
    row.access_until = min(row.expires_at, now + timedelta(seconds=ACCESS_SECONDS))
    db.add(row)
    db.commit()
    return (
        schemas.Token(
            session_id=row.id,
            access_token=access,
            expires_in=int((row.access_until - now).total_seconds()),
        ),
        refresh,
        row.expires_at,
    )


def login(db: Session, data: schemas.Login):
    user = db.scalar(select(User).where(func.lower(User.email) == data.email.lower()))
    try:
        with hash_slots:
            hasher.verify(
                (user and user.password_hash) or dummy, data.password.get_secret_value()
            )
    except VerificationError:
        raise InvalidCredentials from None
    if not user or not user.password_hash or user.status != Account.ACTIVE:
        raise InvalidCredentials
    return issue(
        db,
        AuthSession(
            user_id=user.id,
            expires_at=datetime.now(UTC) + timedelta(seconds=SESSION_SECONDS),
        ),
    )


def current_user(db: Session, access: str) -> User:
    user = db.scalar(
        select(User)
        .join(AuthSession)
        .where(
            AuthSession.access_digest == digest(access),
            AuthSession.revoked_at.is_(None),
            AuthSession.access_until > func.now(),
            AuthSession.expires_at > func.now(),
            User.status == Account.ACTIVE,
        )
    )
    if user is None:
        raise InvalidCredentials
    return user


def refresh_session(db: Session, refresh: str, expected: UUID | None) -> AuthSession:
    row = db.scalar(
        select(AuthSession)
        .join(User)
        .where(
            AuthSession.refresh_digest == digest(refresh),
            AuthSession.revoked_at.is_(None),
            User.status == Account.ACTIVE,
        )
        .with_for_update(of=AuthSession)
    )
    if (
        row is None
        or row.expires_at <= datetime.now(UTC)
        or (expected is not None and row.id != expected)
    ):
        raise InvalidCredentials
    return row


def renew(db: Session, refresh: str, expected: UUID | None = None):
    return issue(db, refresh_session(db, refresh, expected))


def logout(db: Session, refresh: str, expected: UUID | None = None):
    row = refresh_session(db, refresh, expected)
    row.revoked_at = datetime.now(UTC)
    db.commit()
