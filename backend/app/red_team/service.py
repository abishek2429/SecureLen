"""Approval-gated, evidence-based Red Team review service.

No source execution, dynamic probing, network egress or unrestricted agent actions.
"""

import hmac
from collections import deque
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from uuid import UUID

from celery import Celery
from fastapi import HTTPException
from kombu.exceptions import KombuError
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.config import Settings
from app.database import session
from app.enums import Connection, Coverage, Lifecycle, ScanStatus, Validation
from app.graph import service as graphs
from app.infrastructure import redis_url
from app.models import (
    AuditLog,
    Commit,
    Project,
    RedTeamReview,
    Repository,
    RepositoryBranch,
    Scan,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.projects import MissingProject, owned
from app.red_team import contracts as c
from app.scanners.contracts import TOOLS, State

TOOL_BY_NAME = {tool.name: tool for tool in TOOLS}
TASK_NAME = "securelen.red.review"
QUEUE_NAME = "securelen.red"


def audit(
    db,
    review: RedTeamReview,
    actor_id: UUID | None,
    event: str,
    extra: dict | None = None,
):
    metadata = {
        "repository_id": str(review.repository_id),
        "branch_id": str(review.branch_id),
        "vulnerability_id": str(review.vulnerability_id),
        "occurrence_id": str(review.occurrence_id),
        "action": review.action,
        "status": review.status,
    }
    if extra:
        metadata.update(extra)
    db.add(
        AuditLog(
            actor_id=actor_id,
            action="red_team." + event,
            resource_type="red_team_review",
            resource_id=review.id,
            sanitized_metadata=metadata,
        )
    )


def _match_pattern(path: str, patterns: list[str]) -> str | None:
    for pattern in patterns:
        if path == pattern or path.startswith(pattern + "/"):
            return pattern
    return None


def trace_entry_points(
    graph_view: graphs.View,
    target_path: str,
    *,
    max_hops: int,
    entry_point_patterns: list[str] = (),
) -> tuple[list[dict], list[str]]:
    """Trace reverse-import candidate entry points deterministically and cycle-safely."""
    graph = graph_view.graph
    limitations: list[str] = []
    if graph_view.gaps:
        limitations.append("graph_has_gaps")
    if target_path not in graph:
        limitations.append("target_not_in_graph")
        return [], limitations

    visited: dict[str, int] = {target_path: 0}
    next_hop: dict[str, str | None] = {target_path: None}
    queue: deque[str] = deque([target_path])
    candidates: list[dict] = []
    saw_cycle = False
    hit_hop_limit = False
    truncated = False

    while queue:
        node = queue.popleft()
        distance = visited[node]
        in_degree = graph.in_degree(node)
        matched = _match_pattern(node, list(entry_point_patterns))
        if in_degree == 0 or matched is not None:
            if len(candidates) >= c.MAX_CANDIDATES:
                truncated = True
            else:
                chain = [node]
                cur = next_hop[node]
                while cur is not None:
                    chain.append(cur)
                    cur = next_hop[cur]
                source_lines = [
                    sorted(graph[u][v].get("lines", ())) for u, v in pairwise(chain)
                ]
                candidates.append(
                    {
                        "path": node,
                        "distance": distance,
                        "chain": chain,
                        "is_root": in_degree == 0,
                        "matched_pattern": matched,
                        "source_lines": source_lines,
                        "basis": "IMPORT_GRAPH",
                        "reachability": "CANDIDATE_ONLY",
                    }
                )
        for pred in sorted(graph.predecessors(node)):
            if pred in visited:
                saw_cycle = True
                continue
            if distance + 1 > max_hops:
                hit_hop_limit = True
                continue
            visited[pred] = distance + 1
            next_hop[pred] = node
            queue.append(pred)

    if hit_hop_limit:
        limitations.append("max_hops_reached")
    if truncated:
        limitations.append("entry_points_truncated")
    if not candidates and saw_cycle:
        limitations.append("cycle_only_no_root")
    candidates.sort(key=lambda item: (item["distance"], item["path"]))
    return candidates, limitations


def _require_configured(cfg: Settings) -> None:
    if not c.configured(cfg):
        raise HTTPException(503)


def _policy_matches(expected: str, supplied: str) -> bool:
    return hmac.compare_digest(expected, supplied)


def _scope_is_restricted(scope: dict) -> bool:
    return (
        isinstance(scope, dict)
        and scope.get("dynamic_allowed") is False
        and scope.get("network_allowed") is False
        and scope.get("external_egress") is False
        and scope.get("agent_execution") is False
        and isinstance(scope.get("paths"), list)
        and bool(scope["paths"])
    )


def _verify_scope_files(
    db, commit_id: UUID, paths: list[str], occurrence_path: str
) -> None:
    if occurrence_path not in paths:
        raise HTTPException(422)
    existing = set(
        db.scalars(
            select(SourceFile.path).where(
                SourceFile.commit_id == commit_id,
                SourceFile.path.in_(paths),
            )
        ).all()
    )
    if existing != set(paths):
        raise HTTPException(422)


def _owned_review(
    db, user: User, review_id: UUID, *, lock: bool = False
) -> RedTeamReview:
    query = owned(user, RedTeamReview).where(RedTeamReview.id == review_id)
    if lock:
        query = query.with_for_update(of=RedTeamReview)
    review = db.scalar(query)
    if review is None:
        raise MissingProject
    return review


def _active_context(db, review: RedTeamReview, *, lock: bool = False):
    query = (
        select(Repository, RepositoryBranch, User)
        .join(Project, Repository.project_id == Project.id)
        .join(User, Project.owner_id == User.id)
        .join(RepositoryBranch, RepositoryBranch.repository_id == Repository.id)
        .where(
            Repository.id == review.repository_id,
            RepositoryBranch.id == review.branch_id,
            Project.archived_at.is_(None),
            User.status == "ACTIVE",
        )
    )
    if lock:
        query = query.with_for_update(of=[Repository, RepositoryBranch, Project, User])
    row = db.execute(query.execution_options(populate_existing=True)).one_or_none()
    if not row:
        return None
    repo, branch, owner = row
    if repo.status != Connection.CONNECTED or branch.version != review.branch_version:
        return None
    return repo, branch, owner


def _expire(db, review: RedTeamReview, actor_id: UUID | None) -> None:
    review.status = "EXPIRED"
    review.failure = "approval_expired"
    review.completed_at = datetime.now(UTC)
    audit(db, review, actor_id, "expired")


def request(db, user: User, data: c.ReviewRequest) -> RedTeamReview:
    cfg = Settings()
    _require_configured(cfg)
    if not _policy_matches(cfg.red_team_policy_digest, data.policy_digest):
        raise HTTPException(409)
    ttl = (
        data.ttl_minutes
        if data.ttl_minutes is not None
        else cfg.red_team_max_ttl_minutes
    )
    if (
        ttl > cfg.red_team_max_ttl_minutes
        or data.scope.max_hops > cfg.red_team_max_hops
    ):
        raise HTTPException(422)

    vuln = db.scalar(
        owned(user, Vulnerability).where(Vulnerability.id == data.vulnerability_id)
    )
    if vuln is None:
        raise MissingProject
    occ = db.get(VulnerabilityOccurrence, data.occurrence_id)
    if (
        occ is None
        or occ.vulnerability_id != vuln.id
        or occ.branch_id != vuln.branch_id
    ):
        raise HTTPException(404)
    repo = db.get(Repository, vuln.repository_id)
    branch = db.get(RepositoryBranch, vuln.branch_id)
    if repo is None or branch is None or repo.status != Connection.CONNECTED:
        raise HTTPException(409)
    source = db.get(SourceFile, occ.file_id)
    if source is None or source.commit_id != occ.commit_id:
        raise HTTPException(409)
    _verify_scope_files(db, occ.commit_id, data.scope.paths, source.path)

    now = datetime.now(UTC)
    review = RedTeamReview(
        repository_id=vuln.repository_id,
        branch_id=vuln.branch_id,
        scan_id=occ.scan_id,
        commit_id=occ.commit_id,
        vulnerability_id=vuln.id,
        occurrence_id=occ.id,
        requested_by_id=user.id,
        action=data.action,
        status="PENDING_APPROVAL",
        policy_digest=data.policy_digest,
        branch_version=branch.version,
        scope=data.scope.model_dump(),
        justification=data.justification,
        expires_at=now + timedelta(minutes=ttl),
    )
    db.add(review)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409) from None
    audit(db, review, user.id, "pending_approval")
    db.commit()
    db.refresh(review)
    return review


def publish(db, review_id: UUID) -> bool:
    """Publish only an opaque review UUID to the dedicated securelen.red queue."""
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
                TASK_NAME,
                args=[str(review_id)],
                queue=QUEUE_NAME,
                retry=False,
            )
        return True
    except (KombuError, RedisError, OSError, ValueError):
        current = db.get(
            RedTeamReview, review_id, with_for_update=True, populate_existing=True
        )
        if current and current.status == "APPROVED":
            current.status = "FAILED"
            current.failure = "publication_failed"
            current.completed_at = datetime.now(UTC)
            audit(db, current, None, "publication_failed")
        db.commit()
        return False


def approve(db, user: User, review_id: UUID, data: c.ApproveRequest) -> RedTeamReview:
    cfg = Settings()
    _require_configured(cfg)
    review = _owned_review(db, user, review_id, lock=True)
    if review.status != "PENDING_APPROVAL":
        raise HTTPException(409)
    now = datetime.now(UTC)
    if review.expires_at <= now:
        _expire(db, review, user.id)
        db.commit()
        raise HTTPException(409)
    if not _policy_matches(
        cfg.red_team_policy_digest, data.policy_digest
    ) or not _policy_matches(review.policy_digest, data.policy_digest):
        raise HTTPException(409)
    if not _scope_is_restricted(review.scope):
        raise HTTPException(409)
    if _active_context(db, review, lock=True) is None:
        raise HTTPException(409)
    review.status = "APPROVED"
    review.decided_by_id = user.id
    review.decided_at = now
    review.decision_note = data.decision_note
    audit(db, review, user.id, "approved")
    db.commit()
    publish(db, review.id)
    db.refresh(review)
    return review


def deny(db, user: User, review_id: UUID, data: c.DenyRequest) -> RedTeamReview:
    review = _owned_review(db, user, review_id, lock=True)
    if review.status != "PENDING_APPROVAL":
        raise HTTPException(409)
    now = datetime.now(UTC)
    review.status = "DENIED"
    review.decided_by_id = user.id
    review.decided_at = now
    review.completed_at = now
    review.decision_note = data.decision_note
    audit(db, review, user.id, "denied")
    db.commit()
    db.refresh(review)
    return review


def cancel(
    db, user: User, review_id: UUID, data: c.CancelRequest | None = None
) -> RedTeamReview:
    review = _owned_review(db, user, review_id, lock=True)
    if review.status not in ("PENDING_APPROVAL", "APPROVED"):
        raise HTTPException(409)
    now = datetime.now(UTC)
    review.status = "CANCELLED"
    review.completed_at = now
    if data and data.decision_note is not None:
        review.decision_note = data.decision_note
    audit(db, review, user.id, "cancelled")
    db.commit()
    db.refresh(review)
    return review


def decide(db, user: User, review_id: UUID, data: c.DecisionRequest) -> RedTeamReview:
    """Record a human reviewer verdict against the exact frozen evidence digest."""
    review = _owned_review(db, user, review_id, lock=True)
    if review.status != "COMPLETED" or not review.evidence_digest:
        raise HTTPException(409)
    if not hmac.compare_digest(review.evidence_digest, data.evidence_digest):
        raise HTTPException(409)
    if (
        data.verdict == "VERIFIED"
        and review.proof_strength not in c.VERIFIABLE_STRENGTHS
    ):
        raise HTTPException(409)
    vuln = db.get(Vulnerability, review.vulnerability_id, with_for_update=True)
    occ = db.get(VulnerabilityOccurrence, review.occurrence_id, with_for_update=True)
    if vuln is None or occ is None:
        raise HTTPException(409)
    if data.verdict == "VERIFIED" and vuln.status in (
        Lifecycle.RESOLVED,
        Lifecycle.FALSE_POSITIVE,
    ):
        raise HTTPException(409)

    now = datetime.now(UTC)
    if data.verdict == "VERIFIED":
        occ.validation = Validation.CONFIRMED
        vuln.status = Lifecycle.CONFIRMED
    elif data.verdict == "REJECTED":
        # Preserve the parent finding when other occurrences may remain unreviewed.
        occ.validation = Validation.REJECTED
    elif data.verdict == "SUSPECTED":
        occ.validation = Validation.PENDING
        if vuln.status in (Lifecycle.OPEN, Lifecycle.REOPENED):
            vuln.status = Lifecycle.UNDER_REVIEW
    else:
        occ.validation = Validation.PENDING

    if data.confidence is not None:
        vuln.confidence = data.confidence

    review.verdict = data.verdict
    review.confidence = data.confidence
    review.decided_by_id = user.id
    review.decided_at = now
    review.decision_note = data.decision_note
    audit(
        db,
        review,
        user.id,
        "decision",
        {
            "verdict": data.verdict,
            "evidence_digest": review.evidence_digest,
            "confidence": data.confidence,
        },
    )
    db.commit()
    db.refresh(review)
    return review


def get(db, user: User, review_id: UUID) -> RedTeamReview:
    return _owned_review(db, user, review_id)


def listing(
    db,
    user: User,
    *,
    repository_id: UUID | None = None,
    vulnerability_id: UUID | None = None,
    status: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> dict:
    query = owned(user, RedTeamReview)
    if repository_id is not None:
        query = query.where(RedTeamReview.repository_id == repository_id)
    if vulnerability_id is not None:
        query = query.where(RedTeamReview.vulnerability_id == vulnerability_id)
    if status is not None:
        query = query.where(RedTeamReview.status == status)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(
        query.order_by(RedTeamReview.created_at.desc(), RedTeamReview.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def _signed_evidence_status(
    scan: Scan, scanner: str
) -> tuple[bool, str | None, str | None, list[str]]:
    limitations: list[str] = []
    details = scan.coverage_details or {}
    packet_digest = details.get("packet_digest")
    snapshot_digest = details.get("snapshot")
    tools = details.get("tools") or {}
    tool_entry = tools.get(scanner) if isinstance(tools, dict) else None
    pinned = TOOL_BY_NAME.get(scanner)

    if details.get("limited"):
        limitations.append("snapshot_limited")
    if scan.status != ScanStatus.COMPLETED:
        limitations.append("scan_not_completed")
    if scan.coverage != Coverage.COMPLETE:
        limitations.append("scan_coverage_incomplete")
    if not packet_digest:
        limitations.append("unsigned_or_missing_packet")
    if not isinstance(tool_entry, dict) or tool_entry.get("state") != State.COMPLETED:
        limitations.append("tool_evidence_incomplete")
    elif pinned is None or tool_entry.get("artifact") != pinned.sha256:
        limitations.append("tool_artifact_unverified")

    verified = (
        bool(packet_digest)
        and bool(snapshot_digest)
        and scan.status == ScanStatus.COMPLETED
        and scan.coverage == Coverage.COMPLETE
        and not details.get("limited")
        and isinstance(tool_entry, dict)
        and tool_entry.get("state") == State.COMPLETED
        and pinned is not None
        and tool_entry.get("artifact") == pinned.sha256
    )
    return verified, packet_digest, snapshot_digest, limitations


def _load_graph_view(db, commit_id: UUID) -> graphs.View | None:
    from app.graph.analysis import VERSION
    from app.models import ImportGraph, RepositorySnapshot

    snapshot = db.scalar(
        select(RepositorySnapshot).where(RepositorySnapshot.commit_id == commit_id)
    )
    if snapshot is None or snapshot.status == "INVALID":
        return None
    record = db.scalar(
        select(ImportGraph).where(
            ImportGraph.commit_id == commit_id,
            ImportGraph.extractor == VERSION,
        )
    )
    if record is None or record.digest != snapshot.digest:
        return None
    return graphs.load(db, snapshot, record)


def execute(review_id: str) -> None:
    """Worker entry point. Only runs deterministic static evidence & graph checks."""
    cfg = Settings()
    try:
        rid = UUID(review_id)
    except ValueError:
        return

    with session() as db:
        with db.begin():
            review = db.get(
                RedTeamReview, rid, with_for_update=True, populate_existing=True
            )
            if review is None or review.status != "APPROVED":
                return
            now = datetime.now(UTC)
            if review.expires_at <= now:
                _expire(db, review, None)
                return
            if (
                not c.configured(cfg)
                or not _policy_matches(cfg.red_team_policy_digest, review.policy_digest)
                or review.action not in c.ACTIONS
                or not _scope_is_restricted(review.scope)
            ):
                review.status = "CANCELLED"
                review.failure = "policy_or_scope_rejected"
                review.completed_at = now
                audit(db, review, None, "cancelled")
                return
            if _active_context(db, review, lock=True) is None:
                review.status = "CANCELLED"
                review.failure = "stale_or_revoked"
                review.completed_at = now
                audit(db, review, None, "cancelled")
                return
            review.status = "RUNNING"
            review.started_at = now
            audit(db, review, None, "running")

        try:
            review = db.get(
                RedTeamReview, rid, with_for_update=True, populate_existing=True
            )
            scan = db.get(Scan, review.scan_id)
            commit = db.get(Commit, review.commit_id)
            vuln = db.get(Vulnerability, review.vulnerability_id)
            occ = db.get(VulnerabilityOccurrence, review.occurrence_id)
            source = db.get(SourceFile, occ.file_id) if occ else None
            if not all((scan, commit, vuln, occ, source)):
                raise ValueError("evidence_missing")
            if (
                occ.vulnerability_id != vuln.id
                or occ.scan_id != scan.id
                or occ.branch_id != review.branch_id
                or occ.commit_id != review.commit_id
                or source.commit_id != review.commit_id
            ):
                raise ValueError("scope_violation")
            if source.path not in review.scope["paths"]:
                raise ValueError("scope_violation")
            manifest_paths = set(
                db.scalars(
                    select(SourceFile.path).where(
                        SourceFile.commit_id == review.commit_id,
                        SourceFile.path.in_(review.scope["paths"]),
                    )
                ).all()
            )
            if manifest_paths != set(review.scope["paths"]):
                raise ValueError("scope_violation")

            signed_ok, packet_digest, snapshot_digest, limitations = (
                _signed_evidence_status(scan, occ.scanner)
            )
            entry_points: list[dict] = []
            if review.action == "ENTRY_POINT_TRACE":
                view = _load_graph_view(db, review.commit_id)
                if view is None:
                    limitations.append("import_graph_unavailable")
                else:
                    max_hops = min(
                        int(review.scope.get("max_hops", 6)), cfg.red_team_max_hops
                    )
                    patterns = list(review.scope.get("entry_point_patterns") or [])
                    traced, trace_gaps = trace_entry_points(
                        view,
                        source.path,
                        max_hops=max_hops,
                        entry_point_patterns=patterns,
                    )
                    entry_points = traced
                    limitations.extend(trace_gaps)

            digest = c.evidence_digest(
                scan_id=scan.id,
                packet_digest=packet_digest,
                snapshot_digest=snapshot_digest,
                commit_sha=commit.sha,
                policy_digest=review.policy_digest,
                vulnerability_id=vuln.id,
                occurrence_id=occ.id,
                file_path=source.path,
                file_hash=source.content_hash,
                start_line=occ.start_line,
                end_line=occ.end_line,
                scanner=occ.scanner,
                category=vuln.category,
            )

            if signed_ok and entry_points:
                strength = "IMPORT_GRAPH_CANDIDATE"
                verdict = "SUSPECTED"
            elif signed_ok:
                strength = "SIGNED_EVIDENCE"
                verdict = "SUSPECTED"
            else:
                strength = "STATIC_OBSERVATION"
                verdict = "INCONCLUSIVE"

            review.evidence_digest = digest
            review.proof_strength = strength
            review.verdict = verdict
            # Never fabricate numeric confidence scores during automated evidence tracing.
            review.confidence = None
            review.entry_points = entry_points
            review.trace_limitations = sorted(set(limitations))
            review.status = "COMPLETED"
            review.completed_at = datetime.now(UTC)
            audit(
                db,
                review,
                None,
                "completed",
                {
                    "verdict": verdict,
                    "proof_strength": strength,
                    "evidence_digest": digest,
                    "entry_points": len(entry_points),
                },
            )
            db.commit()
        except ValueError as exc:
            db.rollback()
            failure = (
                str(exc)
                if str(exc) in ("evidence_missing", "scope_violation")
                else "trace_failed"
            )
            review = db.get(
                RedTeamReview, rid, with_for_update=True, populate_existing=True
            )
            if review and review.status == "RUNNING":
                review.status = "FAILED"
                review.failure = failure
                review.completed_at = datetime.now(UTC)
                audit(db, review, None, "failed", {"failure": failure})
                db.commit()
        except Exception:  # noqa: BLE001 - keep raw errors out of task logs and DB
            db.rollback()
            review = db.get(
                RedTeamReview, rid, with_for_update=True, populate_existing=True
            )
            if review and review.status == "RUNNING":
                review.status = "FAILED"
                review.failure = "trace_failed"
                review.completed_at = datetime.now(UTC)
                audit(db, review, None, "failed", {"failure": "trace_failed"})
                db.commit()
