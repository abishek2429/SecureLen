"""Offline, scoped fix retest verification. Never requires AI or modifies code."""

from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.blue_team import contracts as bt
from app.blue_team import service as blue
from app.enums import Coverage, Lifecycle, ScanStatus, Verification
from app.models import (
    AuditLog,
    Commit,
    Remediation,
    Scan,
    ScanTarget,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.projects import MissingProject, owned

RetestResult = Literal["VERIFIED_FIXED", "STILL_PRESENT", "INCONCLUSIVE"]


class FixVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    verification_scan_id: UUID
    remediation_id: UUID | None = None
    resolve_if_verified: bool = False
    note: str = Field(min_length=1, max_length=1000)


class FixChecks(BaseModel):
    scan_belongs_to_branch: bool
    scan_chronology: bool
    scan_completed_and_complete: bool
    tool_covered: bool
    file_in_scope: bool
    finding_absent: bool


class FixVerifyResponse(BaseModel):
    vulnerability_id: UUID
    verification_scan_id: UUID
    commit_sha: str | None
    remediation_id: UUID | None
    result: RetestResult
    checks: FixChecks
    finding_status: Lifecycle
    remediation_verification: Verification | None
    ai_used: Literal[False] = False
    limitations: list[str]


def _historical_paths(db, vuln_id: UUID) -> set[str]:
    return set(
        db.scalars(
            select(SourceFile.path)
            .join(
                VulnerabilityOccurrence,
                VulnerabilityOccurrence.file_id == SourceFile.id,
            )
            .where(VulnerabilityOccurrence.vulnerability_id == vuln_id)
            .distinct()
        ).all()
    )


def _paths_in_scan_scope(
    db, scan: Scan, required_paths: set[str]
) -> tuple[bool, list[str]]:
    if not required_paths:
        return False, ["no_historical_paths"]
    target_paths = set(
        db.scalars(
            select(SourceFile.path)
            .join(ScanTarget, ScanTarget.file_id == SourceFile.id)
            .where(ScanTarget.scan_id == scan.id)
        ).all()
    )
    if target_paths:
        missing = sorted(required_paths - target_paths)
        return (not missing), (["target_file_not_in_scan_targets"] if missing else [])
    manifest_paths = set(
        db.scalars(
            select(SourceFile.path).where(
                SourceFile.commit_id == scan.commit_id,
                SourceFile.path.in_(list(required_paths)),
            )
        ).all()
    )
    if manifest_paths == required_paths:
        return True, ["manifest_scope_fallback"]
    return False, ["target_file_missing_from_snapshot"]


def verify_fix(db, user: User, vulnerability_id: UUID, data: FixVerifyRequest) -> dict:
    vuln = db.scalar(
        owned(user, Vulnerability)
        .where(Vulnerability.id == vulnerability_id)
        .with_for_update(of=Vulnerability)
    )
    if vuln is None:
        raise MissingProject

    rem = None
    if data.remediation_id is not None:
        rem = db.get(Remediation, data.remediation_id, with_for_update=True)
        if rem is None or rem.vulnerability_id != vuln.id:
            raise HTTPException(404)

    scan = db.get(Scan, data.verification_scan_id)
    limitations: list[str] = []
    commit_sha = None
    if scan is None:
        checks = FixChecks(
            scan_belongs_to_branch=False,
            scan_chronology=False,
            scan_completed_and_complete=False,
            tool_covered=False,
            file_in_scope=False,
            finding_absent=False,
        )
        limitations.append("scan_not_found")
        result: RetestResult = "INCONCLUSIVE"
    else:
        commit = db.get(Commit, scan.commit_id)
        commit_sha = commit.sha if commit else None
        last_scan = db.get(Scan, vuln.last_scan_id)
        same_branch = scan.branch_id == vuln.branch_id
        chronology = (
            last_scan is None or scan.created_at >= last_scan.created_at
        ) and same_branch
        complete = (
            scan.status == ScanStatus.COMPLETED
            and scan.coverage == Coverage.COMPLETE
            and not bool((scan.coverage_details or {}).get("limited"))
        )
        tool_ok = blue._scan_covers_tool(scan, vuln.detection_source)
        required_paths = _historical_paths(db, vuln.id)
        in_scope, scope_notes = (
            _paths_in_scan_scope(db, scan, required_paths)
            if same_branch
            else (False, ["wrong_branch"])
        )
        limitations.extend(scope_notes)
        present = (
            blue._finding_present_in_scan(db, vuln.id, scan.id)
            if same_branch
            else False
        )
        checks = FixChecks(
            scan_belongs_to_branch=same_branch,
            scan_chronology=chronology,
            scan_completed_and_complete=complete,
            tool_covered=tool_ok,
            file_in_scope=in_scope,
            finding_absent=not present,
        )
        if not same_branch:
            limitations.append("scan_on_different_branch")
            result = "INCONCLUSIVE"
        elif present:
            result = "STILL_PRESENT"
            if chronology:
                vuln.last_scan_id = scan.id
            if rem is not None:
                rem.verification = Verification.FAILED
            if vuln.status == Lifecycle.RESOLVED:
                vuln.status = Lifecycle.REOPENED
        elif chronology and complete and tool_ok and in_scope:
            result = "VERIFIED_FIXED"
            if rem is not None:
                rem.verification = Verification.VERIFIED
            if (
                data.resolve_if_verified
                and Lifecycle.RESOLVED in bt.ALLOWED_TRANSITIONS[vuln.status]
            ):
                vuln.status = Lifecycle.RESOLVED
        else:
            if not chronology:
                limitations.append("scan_older_than_last_observation")
            if not complete:
                limitations.append("scan_incomplete_or_limited")
            if not tool_ok:
                limitations.append("tool_coverage_incomplete")
            result = "INCONCLUSIVE"

    db.add(
        AuditLog(
            actor_id=user.id,
            action="verification.retest_recorded",
            resource_type="vulnerability",
            resource_id=vuln.id,
            sanitized_metadata={
                "verification_scan_id": str(data.verification_scan_id),
                "remediation_id": str(data.remediation_id)
                if data.remediation_id
                else None,
                "result": result,
                "ai_used": False,
                "note": data.note,
                "checks": checks.model_dump(),
            },
        )
    )
    db.commit()
    return {
        "vulnerability_id": vuln.id,
        "verification_scan_id": data.verification_scan_id,
        "commit_sha": commit_sha,
        "remediation_id": rem.id if rem else None,
        "result": result,
        "checks": checks,
        "finding_status": vuln.status,
        "remediation_verification": rem.verification if rem else None,
        "ai_used": False,
        "limitations": sorted(set(limitations)),
    }
