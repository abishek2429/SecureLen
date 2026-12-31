"""Authorized dynamic lab report import service. Live execution is deferred."""

import hmac
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select

from app.config import Settings
from app.dynamic import contracts as c
from app.models import AuditLog, DynamicAssessment, Repository, RepositoryBranch, User
from app.projects import MissingProject, owned

DEFAULT_LIMITATIONS = [
    "execution_deferred_no_isolated_lab",
    "imported_lab_report_only",
    "cannot_advance_static_baseline",
    "raw_http_evidence_redacted",
]


def import_lab_report(
    db, user: User, repository_id: UUID, data: c.ImportLabReportRequest
) -> DynamicAssessment:
    cfg = Settings()
    if not c.configured(cfg):
        raise HTTPException(503)
    if not hmac.compare_digest(cfg.dynamic_policy_digest, data.policy_digest):
        raise HTTPException(409)

    allowed_origins = {
        c.validate_authorized_origin(item) for item in cfg.dynamic_allowed_origins
    }
    if data.target_origin not in allowed_origins:
        raise HTTPException(403)

    now = datetime.now(UTC)
    if data.authorized_at.tzinfo is None or data.expires_at.tzinfo is None:
        raise HTTPException(422)
    if data.expires_at <= data.authorized_at:
        raise HTTPException(422)
    if (
        data.authorized_at > now
        or data.expires_at <= now
        or data.expires_at - data.authorized_at
        > timedelta(minutes=cfg.dynamic_max_window_minutes)
    ):
        raise HTTPException(409)

    repo = db.scalar(owned(user, Repository).where(Repository.id == repository_id))
    if repo is None:
        raise MissingProject
    branch = db.scalar(
        select(RepositoryBranch).where(
            RepositoryBranch.id == data.branch_id,
            RepositoryBranch.repository_id == repository_id,
        )
    )
    if branch is None:
        raise HTTPException(404)

    try:
        version, report_digest, alerts = c.parse_and_sanitize_zap_report(
            data.report_json, data.target_origin
        )
    except (TypeError, ValueError):
        db.add(
            AuditLog(
                actor_id=user.id,
                action="dynamic.lab_report_rejected",
                resource_type="repository",
                resource_id=repository_id,
                sanitized_metadata={
                    "branch_id": str(branch.id),
                    "target_origin": data.target_origin,
                    "authorization_ref": data.authorization_ref,
                    "reason": "invalid_or_out_of_scope_report",
                },
            )
        )
        db.commit()
        raise HTTPException(422) from None

    record = DynamicAssessment(
        repository_id=repo.id,
        branch_id=branch.id,
        requested_by_id=user.id,
        execution_mode="LAB_REPORT_IMPORT",
        status="IMPORTED",
        authorization_ref=data.authorization_ref,
        policy_digest=data.policy_digest,
        target_origin=data.target_origin,
        authorized_at=data.authorized_at,
        expires_at=data.expires_at,
        budgets=data.budgets.model_dump(),
        tool_name="zaproxy",
        tool_version=version,
        report_digest=report_digest,
        alert_count=len(alerts),
        sanitized_alerts=alerts,
        limitations=list(DEFAULT_LIMITATIONS),
    )
    db.add(record)
    db.flush()
    db.add(
        AuditLog(
            actor_id=user.id,
            action="dynamic.lab_report_imported",
            resource_type="dynamic_assessment",
            resource_id=record.id,
            sanitized_metadata={
                "repository_id": str(repo.id),
                "branch_id": str(branch.id),
                "target_origin": data.target_origin,
                "authorization_ref": data.authorization_ref,
                "report_digest": report_digest,
                "alert_count": len(alerts),
            },
        )
    )
    db.commit()
    db.refresh(record)
    return record


def list_assessments(
    db, user: User, repository_id: UUID, *, limit: int = 20, offset: int = 0
) -> dict:
    repo = db.scalar(owned(user, Repository).where(Repository.id == repository_id))
    if repo is None:
        raise MissingProject
    query = owned(user, DynamicAssessment).where(
        DynamicAssessment.repository_id == repository_id
    )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(
        query.order_by(DynamicAssessment.created_at.desc(), DynamicAssessment.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def get_assessment(db, user: User, assessment_id: UUID) -> DynamicAssessment:
    record = db.scalar(
        owned(user, DynamicAssessment).where(DynamicAssessment.id == assessment_id)
    )
    if record is None:
        raise MissingProject
    return record
