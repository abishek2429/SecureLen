"""Persist requests before dispatch. The database, not the broker, owns job state."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from celery import Celery
from fastapi import HTTPException
from kombu.exceptions import KombuError
from redis.exceptions import RedisError
from sqlalchemy import func, select

from app.config import Settings
from app.enums import Connection
from app.github.service import local
from app.infrastructure import redis_url
from app.models import AuditLog, Commit, RepositoryBranch, RepositorySnapshot
from app.models import SynchronizationJob as Job
from app.sync.storage import Limits

TASKS = {
    "INITIAL": "initial",
    "FETCH": "fetch",
    "SNAPSHOT": "snapshot",
    "CLEANUP": "cleanup",
    "CHECK_BRANCH": "check_branch",
}
ACTIVE = ("RUNNING", "QUEUED")


def audit(db, job, event):
    db.add(
        AuditLog(
            actor_id=job.actor_id,
            action="sync." + event,
            resource_type="repository",
            resource_id=job.repository_id,
            sanitized_metadata={
                "request_id": job.correlation_id,
                "job_id": str(job.id),
            },
        )
    )


def schedule(db, user, repo, branch, target, operation, trigger, correlation):
    if (
        repo.status != Connection.CONNECTED
        or not repo.installation_id
        or not repo.github_identity_id
    ):
        raise HTTPException(409)
    if not branch or (operation != "CLEANUP" and not branch.monitoring):
        raise HTTPException(409)
    db.flush()
    current = db.scalar(
        select(Job)
        .where(Job.branch_id == branch.id, Job.status.in_(ACTIVE))
        .with_for_update()
    )
    now = datetime.now(UTC)
    if current and current.branch_version != branch.version:
        current.status = "CANCELLED"
        current.failure_code = "stale_branch"
        current.completed_at = now
        audit(db, current, "stale_branch")
        db.flush()
        current = None
    if current:
        if (current.started_at or current.created_at) > now - timedelta(
            seconds=Limits().job_timeout + 60
        ):
            if trigger == "CONNECT" or (
                current.requested_sha == target and current.operation == operation
            ):
                return current, False
            raise HTTPException(409)
        current.status = "FAILED"
        current.failure_code = "worker_interrupted"
        current.completed_at = now
        audit(db, current, "worker_interrupted")
        db.flush()
    if (
        trigger == "CONNECT"
        and branch.latest_commit_id
        and db.scalar(
            select(RepositorySnapshot.id).where(
                RepositorySnapshot.commit_id == branch.latest_commit_id,
                RepositorySnapshot.sha == target,
                RepositorySnapshot.status == "AVAILABLE",
            )
        )
    ):
        return None, False
    job = Job(
        repository_id=repo.id,
        branch_id=branch.id,
        branch_version=branch.version,
        actor_id=user.id,
        requested_sha=target,
        operation=operation,
        status="QUEUED",
        trigger=trigger,
        correlation_id=correlation,
    )
    db.add(job)
    db.flush()
    audit(db, job, "requested")
    return job, True


def publish(db, job):
    try:
        with Celery(
            "securelen-producer", broker=redis_url(Settings()), set_as_current=False
        ) as producer:
            producer.conf.broker_transport_options = {
                "socket_connect_timeout": 1,
                "socket_timeout": 1,
                "max_retries": 0,
            }
            producer.send_task(
                "securelen.sync." + TASKS[job.operation],
                args=[str(job.id)],
                queue="securelen.repositories",
                retry=False,
            )
    except (KombuError, RedisError, OSError, ValueError):
        current = db.get(Job, job.id, with_for_update=True, populate_existing=True)
        if current.status == "QUEUED":
            current.status = "FAILED"
            current.failure_code = "publication_failed"
            current.completed_at = datetime.now(UTC)
            audit(db, current, "publication_failed")
        db.commit()


def request_sync(db, user, rid, data, request_id):
    repo = local(db, user, rid, True)
    name = data.branch or repo.default_branch
    branch = next((b for b in repo.branches if b.name == name), None)
    operation = data.operation
    if operation == "FETCH" and branch and not branch.latest_commit_id:
        operation = "INITIAL"
    job, send = schedule(
        db, user, repo, branch, data.target_sha, operation, "MANUAL", request_id
    )
    db.commit()
    if send:
        publish(db, job)
    return job


def detail(db, user, job_id: UUID):
    job = db.get(Job, job_id)
    if not job:
        raise HTTPException(404)
    local(db, user, job.repository_id)
    return job


def history(db, user, rid, model, offset, limit):
    local(db, user, rid)
    return db.scalars(
        select(model)
        .where(model.repository_id == rid)
        .order_by(model.created_at.desc(), model.id)
        .offset(offset)
        .limit(limit)
    ).all()


def status(db, user, rid):
    repo = local(db, user, rid)
    latest = db.scalar(
        select(Job)
        .where(Job.repository_id == rid)
        .order_by(Job.created_at.desc())
        .limit(1)
    )
    rows = db.execute(
        select(
            RepositoryBranch,
            Commit.sha,
            RepositorySnapshot.status,
            RepositorySnapshot.inventory,
        )
        .outerjoin(Commit, RepositoryBranch.latest_commit_id == Commit.id)
        .outerjoin(RepositorySnapshot, Commit.id == RepositorySnapshot.commit_id)
        .where(RepositoryBranch.repository_id == rid)
    )
    branches = []
    for b, oid, state, inventory in rows:
        ready = bool(
            repo.status == Connection.CONNECTED
            and b.monitoring
            and not b.missing
            and oid
            and oid == b.observed_sha
            and state == "AVAILABLE"
        )
        branches.append(
            {
                "branch": b.name,
                "baseline_scan_id": b.baseline_scan_id,
                "observed_sha": b.observed_sha,
                "synchronized_sha": oid,
                "ready_for_assessment": ready,
                "limited": inventory["limited"] if inventory else None,
            }
        )
    counts = dict(
        db.execute(
            select(Job.status, func.count())
            .where(Job.repository_id == rid)
            .group_by(Job.status)
        ).all()
    )
    return {"latest": latest, "branches": branches, "counts": counts}
