"""Poll committed deliveries from the internal queue. Git stays on repository workers."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import select

from app.database import session
from app.enums import Processing
from app.github.service import active_connections
from app.models import Repository, RepositoryBranch, SynchronizationJob, WebhookDispatch
from app.sync import jobs
from app.sync.storage import Limits


def finish(item, ok):
    item.status = Processing.PROCESSED if ok else Processing.FAILED
    item.due_at = None


def prepare(db, item, now):
    # Lock the same repository row as manual requests before touching sync jobs.
    row = db.execute(
        active_connections()
        .where(
            Repository.id == item.repository_id,
            Repository.installation_id == item.installation_id,
            Repository.connected_at == item.connected_at,
            RepositoryBranch.id == item.branch_id,
        )
        .with_for_update(of=Repository)
    ).one_or_none()
    if not row:
        finish(item, False)
        return None
    repo, branch, user = row
    item.due_at = now + timedelta(seconds=10)
    if item.job_id:
        job = db.get(SynchronizationJob, item.job_id, with_for_update=True)
        if job.status == "COMPLETED":
            finish(item, True)
            return None
        if job.status in jobs.ACTIVE:
            # The broker or a publisher can disappear after commit. Allow a full
            # execution window before replacing an interrupted attempt.
            if (job.started_at or job.created_at) > now - timedelta(
                seconds=Limits().job_timeout + 60
            ):
                return None
        elif job.failure_code not in {"publication_failed", "worker_interrupted"}:
            finish(item, False)
            return None
        if item.attempts >= 3:
            if job.status in jobs.ACTIVE:
                job.status = "FAILED"
                job.failure_code = "worker_interrupted"
                job.completed_at = now
                jobs.audit(db, job, "worker_interrupted")
            finish(item, False)
            return None
    operation = (
        "CHECK_BRANCH"
        if item.target_sha is None
        else ("FETCH" if branch.latest_commit_id else "INITIAL")
    )
    try:
        job, send = jobs.schedule(
            db, user, repo, branch, item.target_sha, operation, "PUSH", uuid4().hex
        )
    except HTTPException as exc:
        if exc.status_code != 409:
            raise
        # A different target owns this branch. Never replace the queued SHA.
        return None
    item.job_id = job.id
    item.status = Processing.PROCESSING
    item.attempts += 1
    return job if send else None


def drain():
    for _ in range(20):
        with session() as db:
            with db.begin():
                now = datetime.now(UTC)
                item = db.scalar(
                    select(WebhookDispatch)
                    .where(WebhookDispatch.due_at <= now)
                    .order_by(
                        WebhookDispatch.due_at,
                        WebhookDispatch.created_at,
                        WebhookDispatch.id,
                    )
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                if not item:
                    return
                job = prepare(db, item, now)
            if job:
                jobs.publish(db, job)
