"""GitHub App push intake. No provider or broker calls in the HTTP path."""

import hashlib
import hmac
import re
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import insert
from starlette.concurrency import run_in_threadpool

from app.database import session
from app.enums import Account, Connection, Processing
from app.github.config import configuration
from app.github.schemas import BranchName, ExternalID
from app.models import (
    GitHubIdentity,
    Project,
    Repository,
    RepositoryBranch,
    User,
    WebhookDispatch,
    WebhookEvent,
)

router = APIRouter(tags=["GitHub webhooks"])
branch_name = TypeAdapter(BranchName)
ZERO = "0" * 40


class Identity(BaseModel):
    model_config = ConfigDict(strict=True)
    id: ExternalID


class Source(Identity):
    owner: Identity


class Push(BaseModel):
    model_config = ConfigDict(strict=True)
    installation: Identity
    repository: Source
    ref: str = Field(max_length=300)
    after: str = Field(pattern="^[0-9a-f]{40}$")
    deleted: bool


def recipients():
    """Require active local authority both at receipt and at dispatch."""
    return (
        select(Repository, RepositoryBranch, User)
        .join_from(Repository, RepositoryBranch)
        .join_from(Repository, Project)
        .join_from(Project, User)
        .join_from(Repository, GitHubIdentity)
        .where(
            Repository.provider == "github",
            Repository.status == Connection.CONNECTED,
            Repository.connected_at.is_not(None),
            Project.archived_at.is_(None),
            User.status == Account.ACTIVE,
            GitHubIdentity.user_id == User.id,
            RepositoryBranch.monitoring.is_(True),
        )
    )


def record(delivery, digest, push, name):
    now = datetime.now(UTC)
    with session() as db, db.begin():
        event = db.scalar(
            insert(WebhookEvent)
            .values(
                provider="github",
                delivery_id=delivery,
                event_type="push",
                body_digest=digest,
                status=Processing.PROCESSED,
                processed_at=now,
            )
            .on_conflict_do_nothing()
            .returning(WebhookEvent.id)
        )
        if event is None:
            return
        # Set-based fan-out avoids loading users, credentials or repository
        # metadata into the receiver, even for a widely shared installation.
        links = (
            recipients()
            .where(
                Repository.github_repository_id == push.repository.id,
                Repository.github_owner_id == push.repository.owner.id,
                Repository.installation_id == push.installation.id,
                RepositoryBranch.name == name,
            )
            .with_only_columns(
                func.gen_random_uuid(),
                literal(event),
                Repository.id,
                RepositoryBranch.id,
                Repository.installation_id,
                Repository.connected_at,
                literal(None if push.deleted else push.after),
                literal(Processing.RECEIVED.value),
                literal(0),
                literal(now),
            )
        )
        db.execute(
            insert(WebhookDispatch).from_select(
                [
                    "id",
                    "event_id",
                    "repository_id",
                    "branch_id",
                    "installation_id",
                    "connected_at",
                    "target_sha",
                    "status",
                    "attempts",
                    "due_at",
                ],
                links,
            )
        )


def accept(headers, body):
    cfg = configuration()
    secret = cfg.cfg.webhook_secret if cfg else None
    if not secret or len(secret.get_secret_value().strip()) < 32:
        raise HTTPException(503)
    signatures = headers.getlist("x-hub-signature-256")
    expected = (
        "sha256="
        + hmac.new(secret.get_secret_value().encode(), body, "sha256").hexdigest()
    )
    if len(signatures) != 1 or not hmac.compare_digest(
        signatures[0].encode(), expected.encode()
    ):
        raise HTTPException(403)
    ids = headers.getlist("x-github-delivery")
    events = headers.getlist("x-github-event")
    if (
        len(ids) != 1
        or len(events) != 1
        or not re.fullmatch(
            r"[\da-fA-F]{8}(?:-[\da-fA-F]{4}){3}-[\da-fA-F]{12}", ids[0]
        )
    ):
        raise HTTPException(400)
    if events[0] != "push":
        return
    if (
        headers.get("content-type", "").partition(";")[0].strip().lower()
        != "application/json"
    ):
        raise HTTPException(400)
    try:
        push = Push.model_validate_json(body)
        if push.ref.startswith("refs/tags/"):
            return
        if not push.ref.startswith("refs/heads/") or push.deleted != (
            push.after == ZERO
        ):
            raise HTTPException(400)
        name = branch_name.validate_python(push.ref.removeprefix("refs/heads/"))
    except ValidationError:
        raise HTTPException(400) from None
    record(str(UUID(ids[0])), hashlib.sha256(body).hexdigest(), push, name)


@router.post("/integrations/github/webhook", status_code=202, response_class=Response)
async def webhook(request: Request):
    """Authenticate original JSON bytes with X-Hub-Signature-256.
    Supply X-GitHub-Delivery and X-GitHub-Event. Duplicate and ignored
    deliveries receive the same empty acknowledgement as accepted pushes.
    """
    await run_in_threadpool(accept, request.headers, await request.body())
    return Response(status_code=202)
