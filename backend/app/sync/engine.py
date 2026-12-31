"""Repository worker orchestration. Only synchronize immutable objects and metadata."""

import errno
import shutil
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

from billiard.exceptions import SoftTimeLimitExceeded
from cryptography.fernet import InvalidToken
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm.exc import StaleDataError

from app.database import session
from app.enums import Account, Connection
from app.github.config import configuration
from app.github.credentials import credentials
from app.github.provider import Failure, GitHub
from app.github.service import local, metadata
from app.models import (
    Commit,
    CommitParent,
    RepositoryBranch,
    RepositorySnapshot,
    Scan,
    User,
    WebhookDispatch,
)
from app.models import SynchronizationJob as Job
from app.projects import MissingProject
from app.sync import snapshots
from app.sync.git import sha
from app.sync.jobs import audit
from app.sync.storage import Limits, Storage, SyncError


def authorized(db, job, lock=False):
    user = db.get(User, job.actor_id, populate_existing=True)
    if not user or user.status != Account.ACTIVE:
        raise SyncError("authorization_revoked")
    repo = local(db, user, job.repository_id, lock)
    branch = next((b for b in repo.branches if b.id == job.branch_id), None)
    if (
        not repo.installation_id
        or repo.status != Connection.CONNECTED
        or not repo.github_identity_id
    ):
        raise SyncError("invalid_connection")
    if (
        not branch
        or branch.version != job.branch_version
        or (job.operation != "CLEANUP" and not branch.monitoring)
    ):
        raise SyncError("stale_branch")
    return user, repo, branch


def grant(db, user, repo, branch):
    cfg = configuration()
    if not cfg:
        raise SyncError("github_not_configured")
    gh = GitHub(cfg)
    try:
        identity, token = credentials(db, user, gh)
        if identity.id != repo.github_identity_id:
            raise SyncError("authorization_revoked")
        iid, rid = repo.installation_id, repo.github_repository_id
        owner, meta = gh.verify(token, iid, rid)
        if owner != repo.github_owner_id:
            raise SyncError("authorization_revoked")
        scoped = gh.installation_token(iid, rid)
        head = gh.branch(scoped, meta, branch.name)
        return meta, scoped, head.sha
    finally:
        gh.client.close()


def lookup(db, rid, oid):
    return db.scalar(
        select(Commit).where(Commit.repository_id == rid, Commit.sha == oid)
    )


def persist(db, rid, info, parents):
    def ensure(fields):
        row = lookup(db, rid, fields["sha"])
        if not row:
            row = Commit(repository_id=rid, **fields)
            db.add(row)
            db.flush()
        return row

    current = ensure(info)
    for index, fields in enumerate(parents):
        parent = ensure(fields)
        if not db.get(CommitParent, (current.id, parent.id)):
            db.add(
                CommitParent(
                    repository_id=rid,
                    commit_id=current.id,
                    parent_id=parent.id,
                    position=index,
                )
            )
    return current


def ancestry(git, previous, target):
    if not previous:
        return "NONE"
    if not git.available(previous):
        return "UNAVAILABLE"
    return "LINEAR" if git.ancestor(previous, target) else "NON_LINEAR"


def clean(db, storage, job):
    cutoff = datetime.now(UTC) - timedelta(days=storage.limits.retention_days)
    rows = db.scalars(
        select(RepositorySnapshot).where(
            RepositorySnapshot.repository_id == job.repository_id,
            RepositorySnapshot.last_used_at < cutoff,
            RepositorySnapshot.status == "AVAILABLE",
        )
    )
    count = 0
    for row in rows:
        if db.scalar(
            select(RepositoryBranch.id).where(
                RepositoryBranch.latest_commit_id == row.commit_id
            )
        ):
            continue
        storage.guard()
        path = storage.snapshots / sha(row.sha)
        if path.is_symlink():
            raise SyncError("unsafe_storage")
        if path.exists():
            shutil.rmtree(path)
        row.status = "REMOVED"
        count += 1
    audit(db, job, "cleanup_completed")
    return {"removed": count}


def perform(db, job, storage):
    user, repo, branch = authorized(db, job)
    snapshots.clear_staging(storage)
    if job.operation == "CLEANUP":
        authorized(db, job, True)
        return clean(db, storage, job)
    if job.operation == "CHECK_BRANCH":
        # A delayed deletion must never disable a recreated branch.
        try:
            grant(db, user, repo, branch)
        except Failure as exc:
            if exc.code != "branch_missing":
                raise
            _, _, branch = authorized(db, job, True)
            branch.missing = True
            audit(db, job, "branch_deleted")
            return {"missing": True}
        audit(db, job, "deletion_superseded")
        return {"missing": False}
    meta, token, observed = grant(db, user, repo, branch)
    connection = (repo.installation_id, repo.connected_at, repo.github_identity_id)
    old = (
        db.get(Commit, branch.latest_commit_id).sha if branch.latest_commit_id else None
    )
    baseline = (
        db.get(Commit, db.get(Scan, branch.baseline_scan_id).commit_id).sha
        if branch.baseline_scan_id
        else None
    )
    target = job.requested_sha or observed
    job.requested_sha = target
    historical = (
        job.operation == "SNAPSHOT"
        and db.scalar(
            select(RepositorySnapshot.id).where(
                RepositorySnapshot.repository_id == repo.id,
                RepositorySnapshot.sha == target,
            )
        )
        is not None
    )
    if not storage.cache.exists():
        audit(db, job, "clone_started")
    db.commit()
    start = time.monotonic()
    git, head, oid, size, initial = snapshots.cache(
        storage,
        repo.github_repository_id,
        meta.owner,
        meta.name,
        branch.name,
        token,
        target,
        baseline=baseline,
        historical=historical,
    )
    del token
    if head != observed:
        raise SyncError("head_changed", True)
    job.resolved_sha = oid
    metrics = {
        "cache_bytes": size,
        "clone_ms" if initial else "fetch_ms": round((time.monotonic() - start) * 1000),
        "previous": ancestry(git, old, oid),
        "baseline": ancestry(git, baseline, oid),
    }
    info, parents = git.metadata(oid)
    parent_data = [git.metadata(p)[0] for p in parents]
    previous = db.scalar(
        select(RepositorySnapshot).where(
            RepositorySnapshot.repository_id == repo.id, RepositorySnapshot.sha == oid
        )
    )
    db.commit()
    start = time.monotonic()
    inventory, digest, reused = snapshots.snapshot(storage, git, oid, previous)
    metrics.update(
        snapshot_ms=round((time.monotonic() - start) * 1000),
        snapshot_bytes=inventory["bytes"],
        snapshot_reused=reused,
    )
    _, repo, branch = authorized(db, job, True)
    if connection != (repo.installation_id, repo.connected_at, repo.github_identity_id):
        raise SyncError("stale_branch")
    current = persist(db, repo.id, info, parent_data)
    if previous is None:
        previous = RepositorySnapshot(
            repository_id=repo.id, commit_id=current.id, sha=oid
        )
        db.add(previous)
    previous.status = "AVAILABLE"
    previous.last_used_at = datetime.now(UTC)
    previous.inventory = inventory
    previous.digest = digest
    if job.operation != "SNAPSHOT":
        metadata(repo, meta)
        branch.observed_sha = observed
        if oid == observed:
            branch.latest_commit_id = current.id
            branch.missing = False
            from app.assessments.service import schedule

            db.flush()
            if not branch.baseline_scan_id:
                schedule(db, repo, branch, previous, "INITIAL_SYNC")
            elif oid != baseline and (
                job.trigger == "PUSH"
                or db.scalar(
                    select(WebhookDispatch.id)
                    .where(
                        WebhookDispatch.job_id == job.id,
                        WebhookDispatch.target_sha == oid,
                    )
                    .limit(1)
                )
            ):
                schedule(db, repo, branch, previous, "PUSH")
    audit(db, job, "clone_completed" if initial else "fetch_completed")
    audit(db, job, "snapshot_reused" if reused else "snapshot_created")
    return metrics


def failed(db, job_id, attempt, error):
    db.rollback()
    job = db.get(Job, job_id, with_for_update=True, populate_existing=True)
    if job.status != "RUNNING" or job.attempts != attempt:
        return False
    retry = error.retry and attempt < 3
    job.status = (
        "QUEUED"
        if retry
        else "CANCELLED"
        if error.code in ("stale_branch", "invalid_connection")
        else "FAILED"
    )
    job.failure_code = error.code
    if not retry:
        job.completed_at = datetime.now(UTC)
    audit(db, job, error.code)
    audit(db, job, "retry" if retry else "failed")
    try:
        _, repo, branch = authorized(db, job, True)
    except (MissingProject, SyncError):
        pass
    else:
        if error.code == "branch_missing":
            branch.missing = True
            if job.trigger != "PUSH":
                branch.monitoring = False
        if error.code in (
            "authorization_revoked",
            "installation_suspended",
            "repository_unavailable",
        ):
            repo.status = {
                "authorization_revoked": Connection.ACCESS_REVOKED,
                "installation_suspended": Connection.INSTALLATION_SUSPENDED,
                "repository_unavailable": Connection.REPOSITORY_UNAVAILABLE,
            }[error.code]
            for item in repo.branches:
                item.monitoring = False
    db.commit()
    return retry


def run(job_id, operation):
    limits = Limits()
    with session() as db:
        job = db.get(Job, UUID(job_id), with_for_update=True)
        if not job or job.operation != operation:
            return False
        now = datetime.now(UTC)
        interrupted = job.status == "RUNNING" and job.started_at < now - timedelta(
            seconds=limits.job_timeout + 30
        )
        if job.status != "QUEUED" and not interrupted:
            return False
        job.status = "RUNNING"
        job.started_at = now
        job.attempts += 1
        attempt = job.attempts
        job.failure_code = None
        db.commit()
        try:
            authorized(db, job)
            storage = Storage(limits, job.repository_id)
            with storage.lease():
                metrics = perform(db, job, storage)
                db.flush()
                job = db.get(Job, job.id, populate_existing=True, with_for_update=True)
                if job.status != "RUNNING" or job.attempts != attempt:
                    db.rollback()
                    return False
                storage.guard()
                job.measurements = metrics
                job.status = "COMPLETED"
                job.completed_at = datetime.now(UTC)
                db.commit()
                return False
        except SyncError as exc:
            error = exc
        except Failure as exc:
            code = {
                "github_suspended": "installation_suspended",
                "github_missing": "repository_unavailable",
                "branch_missing": "branch_missing",
            }.get(
                exc.code,
                "authorization_revoked" if exc.status == 403 else "github_unavailable",
            )
            error = SyncError(code, exc.status == 503 and not exc.retry)
        except (MissingProject, InvalidToken):
            error = SyncError("authorization_revoked")
        except StaleDataError:
            error = SyncError("stale_branch")
        except (RedisError, OperationalError):
            error = SyncError("service_unavailable", True)
        except SoftTimeLimitExceeded:
            error = SyncError("job_timeout")
        except OSError as exc:
            error = SyncError(
                "disk_full"
                if exc.errno in (errno.ENOSPC, errno.EDQUOT)
                else "storage_error"
            )
        except Exception:  # noqa: BLE001 - never propagate provider content to Celery
            error = SyncError("synchronization_failed")
        return failed(db, UUID(job_id), attempt, error)
