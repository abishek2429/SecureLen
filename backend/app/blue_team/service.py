"""Blue Team vulnerability management, coverage-aware lifecycle and remediation."""

import hashlib
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select

from app.assessments import receipts
from app.blue_team import contracts as c
from app.database import session
from app.enums import Coverage, Lifecycle, ScanStatus, Severity, Verification
from app.models import (
    AuditLog,
    Commit,
    RedTeamReview,
    Remediation,
    Repository,
    RepositoryBranch,
    Scan,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.projects import MissingProject, owned
from app.scanners.contracts import State


def audit(
    db,
    actor_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: UUID,
    metadata: dict,
) -> None:
    db.add(
        AuditLog(
            actor_id=actor_id,
            action="blue_team." + action,
            resource_type=resource_type,
            resource_id=resource_id,
            sanitized_metadata=metadata,
        )
    )


def _scan_covers_tool(scan: Scan, scanner: str) -> bool:
    details = scan.coverage_details or {}
    tools = details.get("tools") or {}
    entry = tools.get(scanner) if isinstance(tools, dict) else None
    return (
        scan.status == ScanStatus.COMPLETED
        and scan.coverage == Coverage.COMPLETE
        and not details.get("limited")
        and isinstance(entry, dict)
        and entry.get("state") == State.COMPLETED
    )


def _verify_complete_scan(db, vuln: Vulnerability, scan_id: UUID) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.branch_id != vuln.branch_id:
        raise HTTPException(409)
    if not _scan_covers_tool(scan, vuln.detection_source):
        raise HTTPException(409)
    last_scan = db.get(Scan, vuln.last_scan_id)
    if (
        last_scan is None
        or scan.created_at < last_scan.created_at
        or receipts.limitations(db, vuln, scan)
    ):
        raise HTTPException(409)
    return scan


def _finding_present_in_scan(db, vuln_id: UUID, scan_id: UUID) -> bool:
    return (
        db.scalar(
            select(VulnerabilityOccurrence.id)
            .where(
                VulnerabilityOccurrence.vulnerability_id == vuln_id,
                VulnerabilityOccurrence.scan_id == scan_id,
            )
            .limit(1)
        )
        is not None
    )


def _build_summary(db, vuln: Vulnerability) -> dict:
    first_sha = db.scalar(
        select(Commit.sha)
        .join(Scan, Scan.commit_id == Commit.id)
        .where(Scan.id == vuln.first_scan_id)
    )
    last_sha = db.scalar(
        select(Commit.sha)
        .join(Scan, Scan.commit_id == Commit.id)
        .where(Scan.id == vuln.last_scan_id)
    )
    occ_count = (
        db.scalar(
            select(func.count())
            .select_from(VulnerabilityOccurrence)
            .where(VulnerabilityOccurrence.vulnerability_id == vuln.id)
        )
        or 0
    )
    rem_count = (
        db.scalar(
            select(func.count())
            .select_from(Remediation)
            .where(Remediation.vulnerability_id == vuln.id)
        )
        or 0
    )
    latest_verdict = db.scalar(
        select(RedTeamReview.verdict)
        .where(
            RedTeamReview.vulnerability_id == vuln.id,
            RedTeamReview.verdict.is_not(None),
        )
        .order_by(
            RedTeamReview.decided_at.desc().nullslast(), RedTeamReview.created_at.desc()
        )
        .limit(1)
    )
    red_verified = latest_verdict == "VERIFIED"
    advisory = c.extract_advisory(vuln.detection_source, vuln.category)
    priority, reasons = c.compute_priority(
        vuln.severity,
        vuln.status,
        red_team_verified=red_verified,
        advisory_id=advisory["advisory_id"],
    )
    return {
        "id": vuln.id,
        "repository_id": vuln.repository_id,
        "branch_id": vuln.branch_id,
        "fingerprint": vuln.fingerprint,
        "category": vuln.category,
        "cwe": vuln.cwe,
        "severity": vuln.severity,
        "confidence": vuln.confidence,
        "detection_source": vuln.detection_source,
        "status": vuln.status,
        "priority": priority,
        "priority_reasons": reasons,
        "advisory": advisory,
        "first_scan_id": vuln.first_scan_id,
        "last_scan_id": vuln.last_scan_id,
        "first_commit_sha": first_sha,
        "last_commit_sha": last_sha,
        "occurrence_count": occ_count,
        "remediation_count": rem_count,
        "latest_red_team_verdict": latest_verdict,
        "created_at": vuln.created_at,
    }


def list_findings(
    db,
    user: User,
    repository_id: UUID,
    *,
    branch_id: UUID | None = None,
    status: Lifecycle | None = None,
    severity: Severity | None = None,
    scanner: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> dict:
    repo = db.scalar(owned(user, Repository).where(Repository.id == repository_id))
    if repo is None:
        raise MissingProject
    query = owned(user, Vulnerability).where(
        Vulnerability.repository_id == repository_id
    )
    if branch_id is not None:
        query = query.where(Vulnerability.branch_id == branch_id)
    if status is not None:
        query = query.where(Vulnerability.status == status)
    if severity is not None:
        query = query.where(Vulnerability.severity == severity)
    if scanner is not None:
        query = query.where(Vulnerability.detection_source == scanner)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(Vulnerability.created_at.desc(), Vulnerability.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [_build_summary(db, v) for v in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_finding(db, user: User, vulnerability_id: UUID) -> dict:
    vuln = db.scalar(
        owned(user, Vulnerability).where(Vulnerability.id == vulnerability_id)
    )
    if vuln is None:
        raise MissingProject
    summary = _build_summary(db, vuln)
    occ_rows = (
        db.execute(
            select(
                VulnerabilityOccurrence.id,
                VulnerabilityOccurrence.scan_id,
                VulnerabilityOccurrence.commit_id,
                Commit.sha.label("commit_sha"),
                SourceFile.path,
                VulnerabilityOccurrence.start_line,
                VulnerabilityOccurrence.end_line,
                VulnerabilityOccurrence.scanner,
                VulnerabilityOccurrence.validation,
                Scan.status.label("scan_status"),
                Scan.coverage.label("scan_coverage"),
                VulnerabilityOccurrence.created_at,
            )
            .join(Commit, Commit.id == VulnerabilityOccurrence.commit_id)
            .join(SourceFile, SourceFile.id == VulnerabilityOccurrence.file_id)
            .join(Scan, Scan.id == VulnerabilityOccurrence.scan_id)
            .where(VulnerabilityOccurrence.vulnerability_id == vuln.id)
            .order_by(
                Scan.created_at,
                VulnerabilityOccurrence.created_at,
                VulnerabilityOccurrence.id,
            )
        )
        .mappings()
        .all()
    )
    rems = db.scalars(
        select(Remediation)
        .where(Remediation.vulnerability_id == vuln.id)
        .order_by(Remediation.created_at.desc(), Remediation.id)
    ).all()
    reviews = db.scalars(
        select(RedTeamReview)
        .where(RedTeamReview.vulnerability_id == vuln.id)
        .order_by(RedTeamReview.created_at.desc(), RedTeamReview.id)
    ).all()
    return {
        **summary,
        "occurrences": [dict(row) for row in occ_rows],
        "remediations": rems,
        "red_team_reviews": [
            {
                "id": r.id,
                "occurrence_id": r.occurrence_id,
                "action": r.action,
                "status": r.status,
                "verdict": r.verdict,
                "proof_strength": r.proof_strength,
                "confidence": r.confidence,
                "created_at": r.created_at,
            }
            for r in reviews
        ],
    }


def transition_status(
    db, user: User, vulnerability_id: UUID, data: c.StatusUpdateRequest
) -> dict:
    vuln = db.scalar(
        owned(user, Vulnerability)
        .where(Vulnerability.id == vulnerability_id)
        .with_for_update(of=Vulnerability)
    )
    if vuln is None:
        raise MissingProject
    if data.status not in c.ALLOWED_TRANSITIONS[vuln.status]:
        raise HTTPException(409)
    if data.status == Lifecycle.RESOLVED:
        if data.verification_scan_id is None:
            raise HTTPException(409)
        _verify_complete_scan(db, vuln, data.verification_scan_id)
        if _finding_present_in_scan(db, vuln.id, data.verification_scan_id):
            raise HTTPException(409)
    previous = vuln.status
    vuln.status = data.status
    if data.cwe is not None:
        vuln.cwe = data.cwe
    audit(
        db,
        user.id,
        "status_changed",
        "vulnerability",
        vuln.id,
        {
            "repository_id": str(vuln.repository_id),
            "branch_id": str(vuln.branch_id),
            "from": previous.value,
            "to": data.status.value,
            "verification_scan_id": str(data.verification_scan_id)
            if data.verification_scan_id
            else None,
            "rationale": data.rationale,
        },
    )
    db.commit()
    return get_finding(db, user, vuln.id)


def create_remediation(
    db, user: User, vulnerability_id: UUID, data: c.RemediationCreateRequest
) -> Remediation:
    vuln = db.scalar(
        owned(user, Vulnerability).where(Vulnerability.id == vulnerability_id)
    )
    if vuln is None:
        raise MissingProject
    scan_id = None
    commit_id = None
    if data.occurrence_id is not None:
        occ = db.get(VulnerabilityOccurrence, data.occurrence_id)
        if (
            occ is None
            or occ.vulnerability_id != vuln.id
            or occ.branch_id != vuln.branch_id
        ):
            raise HTTPException(404)
        scan_id = occ.scan_id
        commit_id = occ.commit_id
    advisory_id = data.advisory_id
    if advisory_id is None and data.source == "OSV_ADVISORY":
        advisory_id = c.extract_advisory(vuln.detection_source, vuln.category)[
            "advisory_id"
        ]
    rem = Remediation(
        vulnerability_id=vuln.id,
        occurrence_id=data.occurrence_id,
        scan_id=scan_id,
        commit_id=commit_id,
        owner_id=user.id,
        description=data.description,
        source=data.source,
        proposed_change=data.proposed_change,
        priority=data.priority,
        advisory_id=advisory_id,
        verification=Verification.PENDING,
    )
    db.add(rem)
    db.flush()
    audit(
        db,
        user.id,
        "remediation_created",
        "remediation",
        rem.id,
        {
            "vulnerability_id": str(vuln.id),
            "occurrence_id": str(data.occurrence_id) if data.occurrence_id else None,
            "source": data.source,
            "priority": data.priority,
            "advisory_id": advisory_id,
        },
    )
    db.commit()
    db.refresh(rem)
    return rem


def verify_remediation(
    db, user: User, remediation_id: UUID, data: c.RemediationVerifyRequest
) -> Remediation:
    rem = db.scalar(
        owned(user, Remediation)
        .where(Remediation.id == remediation_id)
        .with_for_update(of=Remediation)
    )
    if rem is None:
        raise MissingProject
    vuln = db.get(Vulnerability, rem.vulnerability_id, with_for_update=True)
    if vuln is None:
        raise MissingProject
    scan = _verify_complete_scan(db, vuln, data.verification_scan_id)
    present = _finding_present_in_scan(db, vuln.id, scan.id)
    if present:
        rem.verification = Verification.FAILED
        vuln.last_scan_id = scan.id
        if vuln.status == Lifecycle.RESOLVED:
            vuln.status = Lifecycle.REOPENED
            audit(
                db,
                user.id,
                "reopened",
                "vulnerability",
                vuln.id,
                {
                    "scan_id": str(scan.id),
                    "reason": "reobserved_during_remediation_verification",
                },
            )
    else:
        rem.verification = Verification.VERIFIED
    audit(
        db,
        user.id,
        "remediation_verified",
        "remediation",
        rem.id,
        {
            "vulnerability_id": str(vuln.id),
            "verification_scan_id": str(scan.id),
            "result": rem.verification.value,
            "note": data.note,
        },
    )
    db.commit()
    db.refresh(rem)
    return rem


def reconcile_branch_scan(branch_id: str, scan_id: str) -> dict:
    """Reconcile observed findings for one scan without ever closing absent records."""
    try:
        bid = UUID(branch_id)
        sid = UUID(scan_id)
    except ValueError:
        return {"observed": 0, "reopened": 0, "preserved": 0, "partial": True}

    with session() as db, db.begin():
        scan = db.get(Scan, sid)
        if scan is None or scan.branch_id != bid:
            return {"observed": 0, "reopened": 0, "preserved": 0, "partial": True}
        partial = (
            scan.status != ScanStatus.COMPLETED
            or scan.coverage != Coverage.COMPLETE
            or bool((scan.coverage_details or {}).get("limited"))
        )
        observed_ids = set(
            db.scalars(
                select(VulnerabilityOccurrence.vulnerability_id)
                .where(
                    VulnerabilityOccurrence.branch_id == bid,
                    VulnerabilityOccurrence.scan_id == sid,
                )
                .distinct()
            ).all()
        )
        all_findings = db.scalars(
            select(Vulnerability)
            .where(Vulnerability.branch_id == bid)
            .with_for_update()
        ).all()
        reopened = 0
        for finding in all_findings:
            if finding.id not in observed_ids:
                # Never close or alter unobserved findings on partial or absent reports.
                continue
            current_last = db.get(Scan, finding.last_scan_id)
            if current_last is None or scan.created_at >= current_last.created_at:
                finding.last_scan_id = scan.id
            if finding.status == Lifecycle.RESOLVED:
                finding.status = Lifecycle.REOPENED
                reopened += 1
                audit(
                    db,
                    None,
                    "reopened",
                    "vulnerability",
                    finding.id,
                    {"scan_id": str(scan.id), "branch_id": str(bid)},
                )
        return {
            "observed": len(observed_ids),
            "reopened": reopened,
            "preserved": max(0, len(all_findings) - len(observed_ids)),
            "partial": partial,
        }


def _cwe_number(cwe: str | None) -> int | None:
    if not cwe or not c.CWE_RE.fullmatch(cwe):
        return None
    return int(cwe.split("-", 1)[1])


def export_defectdojo(
    db,
    user: User,
    repository_id: UUID,
    *,
    branch_id: UUID,
    tool: str,
) -> dict:
    """Build an isolated, one-way DefectDojo-compatible JSON export (no HTTP egress)."""
    repo = db.scalar(owned(user, Repository).where(Repository.id == repository_id))
    if repo is None:
        raise MissingProject
    branch = db.scalar(
        select(RepositoryBranch).where(
            RepositoryBranch.id == branch_id,
            RepositoryBranch.repository_id == repository_id,
        )
    )
    if branch is None:
        raise HTTPException(404)
    findings = db.scalars(
        owned(user, Vulnerability)
        .where(
            Vulnerability.repository_id == repository_id,
            Vulnerability.branch_id == branch_id,
            Vulnerability.detection_source == tool,
        )
        .order_by(Vulnerability.fingerprint)
    ).all()
    exported = []
    for vuln in findings:
        latest_occ = db.execute(
            select(SourceFile.path, VulnerabilityOccurrence.start_line)
            .join(SourceFile, SourceFile.id == VulnerabilityOccurrence.file_id)
            .join(Scan, Scan.id == VulnerabilityOccurrence.scan_id)
            .where(VulnerabilityOccurrence.vulnerability_id == vuln.id)
            .order_by(Scan.created_at.desc(), VulnerabilityOccurrence.created_at.desc())
            .limit(1)
        ).first()
        ext_id = hashlib.sha256(
            f"{repo.project_id}\0{repo.id}\0{branch.id}\0{tool}\0{vuln.fingerprint}".encode()
        ).hexdigest()
        exported.append(
            {
                "unique_id_from_tool": ext_id,
                "hash_code": vuln.fingerprint,
                "title": f"[{tool}] {vuln.category}",
                "severity": vuln.severity.value.title() if vuln.severity else "Info",
                "cwe": _cwe_number(vuln.cwe),
                "verified": vuln.status == Lifecycle.CONFIRMED,
                "active": vuln.status
                not in (Lifecycle.RESOLVED, Lifecycle.FALSE_POSITIVE),
                "is_mitigated": vuln.status == Lifecycle.RESOLVED,
                "false_p": vuln.status == Lifecycle.FALSE_POSITIVE,
                "file_path": latest_occ[0] if latest_occ else None,
                "line": latest_occ[1] if latest_occ else None,
                "tags": [
                    f"project:{repo.project_id}",
                    f"repo:{repo.id}",
                    f"branch:{branch.id}",
                    f"tool:{tool}",
                ],
            }
        )
    return {
        "authoritative_source": "securelen",
        "mode": "one_way_export_only",
        "close_old_findings": False,
        "do_not_reactivate": False,
        "product_name": f"securelen:{repo.project_id}:{repo.id}",
        "engagement_name": f"branch:{branch.id}:{branch.name}",
        "test_title": f"tool:{tool}",
        "coverage_notice": (
            "SecureLen remains authoritative. Absence from this export never closes findings."
        ),
        "findings": exported,
    }
