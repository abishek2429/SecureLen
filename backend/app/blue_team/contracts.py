"""Strict contracts, lifecycle rules and priority/advisory helpers for Blue Team."""

import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from app.enums import (
    Coverage,
    Lifecycle,
    ScanStatus,
    Severity,
    Validation,
    Verification,
)

Priority = Literal["P1", "P2", "P3", "P4"]
RemediationSource = Literal[
    "MANUAL",
    "OSV_ADVISORY",
    "INTERNAL_PLAYBOOK",
    "RED_TEAM_REVIEW",
    "AI_ASSISTED",
]

ADVISORY_RE = re.compile(r"^(?:OSV|GHSA|PYSEC|CVE|RUSTSEC)-[A-Za-z0-9._-]{4,64}$")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]{0,5}$")

ALLOWED_TRANSITIONS: dict[Lifecycle, frozenset[Lifecycle]] = {
    Lifecycle.OPEN: frozenset(
        {
            Lifecycle.UNDER_REVIEW,
            Lifecycle.CONFIRMED,
            Lifecycle.FALSE_POSITIVE,
            Lifecycle.RESOLVED,
        }
    ),
    Lifecycle.REOPENED: frozenset(
        {
            Lifecycle.UNDER_REVIEW,
            Lifecycle.CONFIRMED,
            Lifecycle.FALSE_POSITIVE,
            Lifecycle.RESOLVED,
        }
    ),
    Lifecycle.UNDER_REVIEW: frozenset(
        {
            Lifecycle.OPEN,
            Lifecycle.CONFIRMED,
            Lifecycle.FALSE_POSITIVE,
            Lifecycle.RESOLVED,
        }
    ),
    Lifecycle.CONFIRMED: frozenset(
        {
            Lifecycle.UNDER_REVIEW,
            Lifecycle.FALSE_POSITIVE,
            Lifecycle.RESOLVED,
        }
    ),
    Lifecycle.RESOLVED: frozenset({Lifecycle.REOPENED}),
    Lifecycle.FALSE_POSITIVE: frozenset({Lifecycle.REOPENED}),
}

NoteText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=1000,
        pattern=r"^[^\x00-\x08\x0b\x0c\x0e-\x1f]+$",
    ),
]
OptionalProposal = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        max_length=4000,
        pattern=r"^[^\x00-\x08\x0b\x0c\x0e-\x1f]*$",
    ),
]


def validate_advisory_id(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not ADVISORY_RE.fullmatch(cleaned):
        raise ValueError("Invalid advisory identifier format")
    return cleaned


def validate_cwe(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip().upper()
    if not CWE_RE.fullmatch(cleaned):
        raise ValueError("Invalid CWE identifier format")
    return cleaned


def extract_advisory(scanner: str, category: str) -> dict:
    """Identify validated OSV advisory references without calling external feeds."""
    candidate = category.strip()
    if ADVISORY_RE.fullmatch(candidate):
        return {
            "advisory_id": candidate,
            "source": "osv" if scanner == "osv-scanner" else "category",
            "intelligence_status": "advisory_id_only",
            "summary": None,
        }
    return {
        "advisory_id": None,
        "source": None,
        "intelligence_status": "unavailable" if scanner == "osv-scanner" else "none",
        "summary": None,
    }


def compute_priority(
    severity: Severity | None,
    status: Lifecycle,
    *,
    red_team_verified: bool = False,
    advisory_id: str | None = None,
) -> tuple[Priority | None, list[str]]:
    """Deterministic rule-based triage priority. Never invents scores when unknown."""
    reasons: list[str] = []
    if severity is None and not red_team_verified:
        return None, ["severity_unknown"]

    elevated = status == Lifecycle.CONFIRMED or red_team_verified
    if severity is not None:
        reasons.append(f"severity:{severity.value}")
    if status == Lifecycle.CONFIRMED:
        reasons.append("status:CONFIRMED")
    if red_team_verified:
        reasons.append("red_team_verified")
    if advisory_id:
        reasons.append(f"advisory:{advisory_id}")

    if severity == Severity.CRITICAL or (severity == Severity.HIGH and elevated):
        return "P1", reasons
    if severity == Severity.HIGH or (severity == Severity.MEDIUM and elevated):
        return "P2", reasons
    if severity == Severity.MEDIUM or (severity == Severity.LOW and elevated):
        return "P3", reasons
    if severity is None and red_team_verified:
        return "P2", reasons
    return "P4", reasons


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class StatusUpdateRequest(StrictInput):
    status: Lifecycle
    rationale: NoteText
    verification_scan_id: UUID | None = None
    cwe: str | None = None

    @field_validator("cwe")
    @classmethod
    def check_cwe(cls, value: str | None) -> str | None:
        return validate_cwe(value)


class RemediationCreateRequest(StrictInput):
    description: NoteText
    source: RemediationSource = "MANUAL"
    proposed_change: OptionalProposal | None = None
    occurrence_id: UUID | None = None
    priority: Priority | None = None
    advisory_id: str | None = None

    @field_validator("advisory_id")
    @classmethod
    def check_advisory(cls, value: str | None) -> str | None:
        return validate_advisory_id(value)


class RemediationVerifyRequest(StrictInput):
    verification_scan_id: UUID
    note: NoteText


class AdvisoryInfo(BaseModel):
    advisory_id: str | None
    source: str | None
    intelligence_status: Literal["advisory_id_only", "unavailable", "none"]
    summary: str | None = None


class RemediationView(BaseModel):
    id: UUID
    vulnerability_id: UUID
    occurrence_id: UUID | None
    scan_id: UUID | None
    commit_id: UUID | None
    owner_id: UUID | None
    description: str
    source: str
    proposed_change: str | None
    priority: Priority | None
    advisory_id: str | None
    verification: Verification
    created_at: datetime
    updated_at: datetime


class OccurrenceTimelineItem(BaseModel):
    id: UUID
    scan_id: UUID
    commit_id: UUID
    commit_sha: str
    path: str
    start_line: int | None
    end_line: int | None
    scanner: str
    validation: Validation
    scan_status: ScanStatus
    scan_coverage: Coverage
    created_at: datetime


class RedTeamSummary(BaseModel):
    id: UUID
    occurrence_id: UUID
    action: str
    status: str
    verdict: str | None
    proof_strength: str | None
    confidence: float | None
    created_at: datetime


class FindingSummary(BaseModel):
    id: UUID
    repository_id: UUID
    branch_id: UUID
    fingerprint: str
    category: str
    cwe: str | None
    severity: Severity | None
    confidence: float | None
    detection_source: str
    status: Lifecycle
    priority: Priority | None
    priority_reasons: list[str]
    advisory: AdvisoryInfo
    first_scan_id: UUID
    last_scan_id: UUID
    first_commit_sha: str | None
    last_commit_sha: str | None
    occurrence_count: int
    remediation_count: int
    latest_red_team_verdict: str | None
    created_at: datetime


class FindingPage(BaseModel):
    items: list[FindingSummary]
    total: int
    limit: int
    offset: int


class FindingDetail(FindingSummary):
    occurrences: list[OccurrenceTimelineItem]
    remediations: list[RemediationView]
    red_team_reviews: list[RedTeamSummary]


class DefectDojoFinding(BaseModel):
    unique_id_from_tool: str
    hash_code: str
    title: str
    severity: str
    cwe: int | None = None
    verified: bool
    active: bool
    is_mitigated: bool
    false_p: bool
    file_path: str | None = None
    line: int | None = None
    tags: list[str]


class DefectDojoExport(BaseModel):
    authoritative_source: Literal["securelen"] = "securelen"
    mode: Literal["one_way_export_only"] = "one_way_export_only"
    close_old_findings: Literal[False] = False
    do_not_reactivate: Literal[False] = False
    product_name: str
    engagement_name: str
    test_title: str
    coverage_notice: str
    findings: list[DefectDojoFinding]
