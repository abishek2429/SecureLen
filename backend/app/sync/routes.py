from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, model_validator

from app.api import DB, Actor
from app.github.schemas import BranchName
from app.infrastructure import allowed
from app.models import Commit, RepositorySnapshot, SynchronizationJob
from app.schemas import Input
from app.sync import jobs

router = APIRouter(tags=["Synchronization"])
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=1000000)]


class SyncRequest(Input):
    branch: BranchName | None = None
    target_sha: str | None = Field(default=None, pattern="^[0-9a-f]{40}$")
    operation: Literal["FETCH", "SNAPSHOT", "CLEANUP"] = "FETCH"

    @model_validator(mode="after")
    def target(self):
        if (self.operation == "SNAPSHOT" and not self.target_sha) or (
            self.operation == "CLEANUP" and self.target_sha
        ):
            raise ValueError("Invalid target")
        return self


class JobView(BaseModel):
    id: UUID
    repository_id: UUID
    branch_id: UUID
    requested_sha: str | None
    resolved_sha: str | None
    operation: str
    trigger: str
    status: str
    attempts: int
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    failure_code: str | None
    correlation_id: str
    measurements: dict | None


class BranchStatus(BaseModel):
    baseline_scan_id: UUID | None
    branch: str
    observed_sha: str | None
    synchronized_sha: str | None
    ready_for_assessment: bool
    limited: bool | None


class Status(BaseModel):
    counts: dict[str, int]
    latest: JobView | None
    branches: list[BranchStatus]


class Revision(BaseModel):
    id: UUID
    sha: str
    committed_at: datetime
    created_at: datetime


class Snapshot(BaseModel):
    sha: str
    status: str
    inventory: dict
    created_at: datetime
    last_used_at: datetime


@router.post(
    "/repositories/{repository_id}/sync", response_model=JobView, status_code=202
)
def synchronize(
    repository_id: UUID,
    user: Actor,
    db: DB,
    request: Request,
    data: SyncRequest | None = None,
):
    if not allowed("sync:" + str(user.id), 10):
        raise HTTPException(429)
    return jobs.request_sync(
        db, user, repository_id, data or SyncRequest(), request.state.request_id
    )


@router.get("/repositories/{repository_id}/sync/status", response_model=Status)
def status(repository_id: UUID, user: Actor, db: DB):
    return jobs.status(db, user, repository_id)


@router.get("/repositories/{repository_id}/sync/history", response_model=list[JobView])
def history(
    repository_id: UUID, user: Actor, db: DB, limit: Limit = 20, offset: Offset = 0
):
    return jobs.history(db, user, repository_id, SynchronizationJob, offset, limit)


@router.get("/repositories/{repository_id}/commits", response_model=list[Revision])
def commits(
    repository_id: UUID, user: Actor, db: DB, limit: Limit = 20, offset: Offset = 0
):
    return jobs.history(db, user, repository_id, Commit, offset, limit)


@router.get("/repositories/{repository_id}/snapshots", response_model=list[Snapshot])
def snapshots(
    repository_id: UUID, user: Actor, db: DB, limit: Limit = 20, offset: Offset = 0
):
    return jobs.history(db, user, repository_id, RepositorySnapshot, offset, limit)


@router.get("/synchronizations/{job_id}", response_model=JobView)
def job(job_id: UUID, user: Actor, db: DB):
    return jobs.detail(db, user, job_id)
