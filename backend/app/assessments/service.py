"""Branch-scoped evidence review. No source execution or scanner invocation."""

import hashlib
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.assessments import evidence
from app.config import Settings
from app.database import session
from app.enums import Coverage, ScanStatus
from app.github.provider import Failure
from app.github.service import active_connections, local
from app.models import (
    AuditLog,
    Project,
    Repository,
    RepositoryBranch,
    RepositorySnapshot,
    Scan,
    ScanTarget,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.projects import MissingProject, owned
from app.scanners.contracts import GITLEAKS, TOOLS, State
from app.sync import engine, snapshots
from app.sync.storage import Limits, Storage, SyncError


def audit(db, scan):
    db.add(
        AuditLog(
            actor_id=None,
            action="assessment." + scan.status.lower(),
            resource_type="scan",
            resource_id=scan.id,
            sanitized_metadata={
                "repository_id": str(scan.repository_id),
                "failure": scan.failure,
            },
        )
    )


def schedule(db, repo, branch, snapshot, trigger):
    """Called with the repository row locked, inside the caller's transaction."""
    cfg = Settings()
    if not evidence.configured(cfg):
        return None
    previous = db.scalar(
        select(Scan).where(
            Scan.branch_id == branch.id,
            Scan.commit_id == snapshot.commit_id,
            Scan.review_due_at.is_not(None),
            Scan.coverage_details["version"].as_integer() == branch.version,
        )
    )
    if previous:
        return previous
    scan = Scan(
        repository_id=repo.id,
        branch_id=branch.id,
        commit_id=snapshot.commit_id,
        scan_type="FULL",
        status=ScanStatus.QUEUED,
        coverage=Coverage.UNKNOWN,
        trigger=trigger,
        review_due_at=datetime.now(UTC),
        coverage_details={
            "sha": snapshot.sha,
            "snapshot": snapshot.digest,
            "version": branch.version,
            "policy": cfg.assessment_policy_digest,
            "connection": repo.connected_at.isoformat(),
            "installation": repo.installation_id,
            "owner": str(repo.project.owner_id),
            "tools": {},
            "graph": False,
        },
    )
    db.add(scan)
    db.flush()
    audit(db, scan)
    return scan


def request(db, user, rid, name):
    repo = local(db, user, rid, True)
    branch = next(
        (b for b in repo.branches if b.name == (name or repo.default_branch)), None
    )
    if (
        not branch
        or branch.missing
        or not db.scalar(active_connections().where(RepositoryBranch.id == branch.id))
    ):
        raise HTTPException(409)
    snapshot = db.scalar(
        select(RepositorySnapshot).where(
            RepositorySnapshot.commit_id == branch.latest_commit_id,
            RepositorySnapshot.repository_id == rid,
            RepositorySnapshot.sha == branch.observed_sha,
            RepositorySnapshot.status == "AVAILABLE",
        )
    )
    if not snapshot:
        raise HTTPException(409)
    scan = schedule(db, repo, branch, snapshot, "MANUAL")
    if not scan:
        raise HTTPException(503)
    db.commit()
    return scan


def detail(db, user, sid):
    scan = db.scalar(owned(user, Scan).where(Scan.id == sid))
    if not scan:
        raise MissingProject
    return scan


def findings(db, user, sid, limit, offset):
    detail(db, user, sid)
    occ = VulnerabilityOccurrence
    return (
        db.execute(
            select(
                occ.id,
                occ.vulnerability_id,
                occ.scanner,
                occ.start_line,
                occ.end_line,
                occ.validation,
                SourceFile.path,
                Vulnerability.category,
                Vulnerability.severity,
            )
            .join_from(occ, SourceFile, SourceFile.id == occ.file_id)
            .join_from(occ, Vulnerability, Vulnerability.id == occ.vulnerability_id)
            .where(occ.scan_id == sid)
            .order_by(occ.id)
            .limit(limit)
            .offset(offset)
        )
        .mappings()
        .all()
    )


class Stale(Exception):
    pass


def context(db, scan, lock=False):
    meta = scan.coverage_details
    query = active_connections().where(
        RepositoryBranch.id == scan.branch_id, Repository.id == scan.repository_id
    )
    if lock:
        query = query.with_for_update(of=[Repository, RepositoryBranch, Project, User])
    row = db.execute(query.execution_options(populate_existing=True)).one_or_none()
    if not row:
        raise Stale
    repo, branch, user = row
    if (
        str(user.id) != meta["owner"]
        or repo.connected_at.isoformat() != meta["connection"]
        or repo.installation_id != meta["installation"]
        or branch.version != meta["version"]
        or branch.latest_commit_id != scan.commit_id
        or branch.missing
        or branch.observed_sha != meta["sha"]
    ):
        raise Stale
    return repo, branch, user


def finish(db, scan, status, reason=None):
    scan.review_due_at = None
    scan.completed_at = datetime.now(UTC)
    scan.status = status
    scan.failure = reason
    audit(db, scan)


def claim(db, cfg):
    now = datetime.now(UTC)
    scan = db.scalar(
        select(Scan)
        .where(Scan.review_due_at <= now, Scan.scan_type == "FULL")
        .order_by(Scan.review_due_at, Scan.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if not scan:
        return None
    if scan.status == ScanStatus.RUNNING:
        finish(db, scan, ScanStatus.FAILED, "worker_interrupted")
        return None
    try:
        context(db, scan)
    except Stale:
        finish(db, scan, ScanStatus.CANCELLED, "stale_or_revoked")
        return None
    if scan.created_at < now - timedelta(hours=24):
        finish(db, scan, ScanStatus.FAILED, "evidence_expired")
        return None
    try:
        packet = evidence.packet_path(cfg, scan)
        try:
            packet.lstat()
        except FileNotFoundError:
            scan.review_due_at = now + timedelta(minutes=1)
            return None
    except (ValueError, OSError, RuntimeError):
        finish(db, scan, ScanStatus.FAILED, "review_unavailable")
        return None
    scan.status = ScanStatus.RUNNING
    scan.started_at = now
    scan.review_due_at = now + timedelta(seconds=cfg.task_timeout + 60)
    audit(db, scan)
    return scan


def persist(db, scan, files, results):
    # The snapshot is shared across branches of one repository.
    file_ids = {}
    if files:
        db.execute(
            insert(SourceFile).on_conflict_do_nothing(
                index_elements=["commit_id", "path"]
            ),
            [
                {"commit_id": scan.commit_id, "path": path, "content_hash": digest}
                for path, digest in files.items()
            ],
        )
        for f in db.scalars(
            select(SourceFile).where(SourceFile.commit_id == scan.commit_id)
        ):
            if files.get(f.path) != f.content_hash:
                raise Stale
            file_ids[f.path] = f.id
        db.execute(
            insert(ScanTarget),
            [
                {
                    "scan_id": scan.id,
                    "commit_id": scan.commit_id,
                    "file_id": fid,
                    "reason": "INITIAL_FULL",
                }
                for fid in file_ids.values()
            ],
        )
    keys = {
        (r.tool.name, item.detector, item.path): hashlib.sha256(
            f"{r.tool.name}\0{item.detector}\0{item.path}".encode()
        ).hexdigest()
        for r in results
        for item in r.observations
    }
    groups = {
        v.fingerprint: v
        for v in db.scalars(
            select(Vulnerability).where(
                Vulnerability.branch_id == scan.branch_id,
                Vulnerability.fingerprint.in_(list(keys.values())),
            )
        )
    }
    occurrences = []
    for result in results:
        for item in result.observations:
            # One detector/file group, with each location recorded separately.
            key = keys[result.tool.name, item.detector, item.path]
            finding = groups.get(key)
            if not finding:
                finding = Vulnerability(
                    id=uuid4(),
                    repository_id=scan.repository_id,
                    branch_id=scan.branch_id,
                    fingerprint=key,
                    category=item.detector,
                    severity=item.severity,
                    detection_source=result.tool.name,
                    first_scan_id=scan.id,
                    last_scan_id=scan.id,
                    status="OPEN",
                )
                db.add(finding)
                groups[key] = finding
            finding.last_scan_id = scan.id
            if finding.status == "RESOLVED":
                finding.status = "REOPENED"
            occurrences.append(
                VulnerabilityOccurrence(
                    branch_id=scan.branch_id,
                    vulnerability_id=finding.id,
                    scan_id=scan.id,
                    commit_id=scan.commit_id,
                    file_id=file_ids[item.path],
                    start_line=item.start,
                    end_line=item.end,
                    scanner=result.tool.name,
                    validation="PENDING",
                )
            )
    db.flush()
    db.add_all(occurrences)


def publish(db, scan, files, results, limited):
    repo, branch, _ = context(db, scan, True)
    db.refresh(scan, with_for_update=True)
    if scan.status != ScanStatus.RUNNING:
        raise Stale
    persist(db, scan, files, results)
    complete = (
        not limited
        and tuple(r.tool for r in results) == TOOLS
        and all(r.state == State.COMPLETED and r.job_ref == scan.id for r in results)
    )
    scan.coverage = Coverage.COMPLETE if complete else Coverage.PARTIAL
    failed = any(
        r.state in (State.UNAVAILABLE, State.FAILED, State.TIMED_OUT) for r in results
    )
    finish(
        db,
        scan,
        ScanStatus.FAILED if failed else ScanStatus.COMPLETED,
        "tool_unavailable_or_invalid" if failed else None,
    )
    db.flush()
    if complete:
        branch.baseline_scan_id = scan.id
        repo.awaiting_initial_assessment = False


def review(db, scan, cfg):
    bundle, packet_digest = evidence.read(cfg, scan)
    repo, branch, user = context(db, scan)
    snapshot = db.scalars(
        select(RepositorySnapshot).where(RepositorySnapshot.commit_id == scan.commit_id)
    ).one()
    if snapshot.sha != bundle.commit or snapshot.digest != bundle.snapshot:
        raise Stale
    storage = Storage(Limits(), repo.id)
    db.commit()
    with snapshots.reader(storage, snapshot) as root:
        files = evidence.inventory(root, storage.limits)
        gaps = evidence.limitations(snapshot.inventory, files)
        limited = bool(gaps)
        reviewer = evidence.Review(bundle, files)
        results = []
        tools = {}
        for tool in TOOLS:
            result = reviewer.collect(tool)
            results.append(result)
            tools[tool.name] = {
                "state": result.state,
                "reason": result.reason,
                "version": tool.version,
                "artifact": tool.sha256,
                "requested": len(result.requested),
                "confirmed": len(result.confirmed),
                "excluded": len(result.excluded),
                "observations": len(result.observations),
                "review_ms": result.elapsed_ms,
                "independent_inventory": tool == GITLEAKS
                and result.state == State.COMPLETED,
            }
            scan.coverage_details = {
                **scan.coverage_details,
                "tools": dict(tools),
                "limited": limited,
                "limitations": gaps,
                "packet_digest": packet_digest,
            }
            db.commit()
        _, _, head = engine.grant(db, user, repo, branch)
        if head != bundle.commit:
            raise Stale
        publish(db, scan, files, results, limited)
        db.commit()


def poll():
    cfg = Settings()
    with session() as db:
        with db.begin():
            scan = claim(db, cfg)
        if not scan:
            return
        sid = scan.id
        try:
            review(db, scan, cfg)
            return
        except Failure as exc:
            reason = "github_unavailable" if exc.status == 503 else "stale_or_revoked"
        except Stale:
            reason = "stale_or_revoked"
        except (InvalidSignature, ValueError):
            reason = "invalid_evidence"
        except SyncError:
            reason = "snapshot_unavailable"
        except Exception:  # noqa: BLE001 - no raw report or provider errors in task logs
            reason = "review_failed"
        db.rollback()
        scan = db.get(Scan, sid, with_for_update=True, populate_existing=True)
        if scan.status == ScanStatus.RUNNING:
            finish(
                db,
                scan,
                ScanStatus.CANCELLED
                if reason == "stale_or_revoked"
                else ScanStatus.FAILED,
                reason,
            )
        db.commit()
