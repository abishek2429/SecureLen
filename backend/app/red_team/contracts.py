"""Strict contracts for approval-gated, evidence-based Red Team coordination."""

import hashlib
import json
import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Action = Literal["EVIDENCE_REVIEW", "ENTRY_POINT_TRACE"]
Status = Literal[
    "PENDING_APPROVAL",
    "APPROVED",
    "DENIED",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "EXPIRED",
]
Verdict = Literal["SUSPECTED", "VERIFIED", "REJECTED", "INCONCLUSIVE"]
ProofStrength = Literal[
    "NONE",
    "STATIC_OBSERVATION",
    "IMPORT_GRAPH_CANDIDATE",
    "SIGNED_EVIDENCE",
]

ACTIONS = ("EVIDENCE_REVIEW", "ENTRY_POINT_TRACE")
ACTIVE_STATUSES = ("PENDING_APPROVAL", "APPROVED", "RUNNING")
VERIFIABLE_STRENGTHS = ("SIGNED_EVIDENCE", "IMPORT_GRAPH_CANDIDATE")
MAX_SCOPE_PATHS = 100
MAX_ENTRY_PATTERNS = 20
MAX_CANDIDATES = 50
MAX_PATH_BYTES = 512

HexDigest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
NoteText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=1000,
        pattern=r"^[^\x00-\x08\x0b\x0c\x0e-\x1f]+$",
    ),
]
OptionalNote = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        max_length=1000,
        pattern=r"^[^\x00-\x08\x0b\x0c\x0e-\x1f]*$",
    ),
]


def validate_relative_path(raw: str) -> str:
    """Enforce bounded, clean repository-relative paths with no traversal."""
    if (
        not raw
        or "\x00" in raw
        or "\\" in raw
        or raw.startswith("/")
        or raw.endswith("/")
    ):
        raise ValueError("Invalid repository-relative path")
    if len(raw.encode("utf-8")) > MAX_PATH_BYTES:
        raise ValueError("Path exceeds maximum byte length")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("Control characters are not permitted in paths")
    parts = raw.split("/")
    if any(part in ("", ".", "..", ".git") for part in parts):
        raise ValueError("Traversal and .git paths are not permitted")
    return raw


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class ScopeInput(StrictInput):
    """Explicit bounded scope. Dynamic, network and unrestricted agent flags must stay false."""

    paths: list[str] = Field(min_length=1, max_length=MAX_SCOPE_PATHS)
    max_hops: int = Field(default=6, ge=1, le=16)
    entry_point_patterns: list[str] = Field(
        default_factory=list, max_length=MAX_ENTRY_PATTERNS
    )
    dynamic_allowed: Literal[False] = False
    network_allowed: Literal[False] = False
    external_egress: Literal[False] = False
    agent_execution: Literal[False] = False

    @field_validator("paths", "entry_point_patterns")
    @classmethod
    def check_paths(cls, values: list[str]) -> list[str]:
        cleaned = [validate_relative_path(v) for v in values]
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("Duplicate paths are not permitted")
        return cleaned


class ReviewRequest(StrictInput):
    vulnerability_id: UUID
    occurrence_id: UUID
    action: Action
    policy_digest: HexDigest
    ttl_minutes: int | None = Field(default=None, ge=1, le=1440)
    scope: ScopeInput
    justification: NoteText


class ApproveRequest(StrictInput):
    policy_digest: HexDigest
    decision_note: OptionalNote | None = None


class DenyRequest(StrictInput):
    decision_note: NoteText


class CancelRequest(StrictInput):
    decision_note: OptionalNote | None = None


class DecisionRequest(StrictInput):
    verdict: Verdict
    evidence_digest: HexDigest
    confidence: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    decision_note: NoteText


class EntryPoint(BaseModel):
    path: str
    distance: int
    chain: list[str]
    is_root: bool
    matched_pattern: str | None = None
    source_lines: list[list[int]]
    basis: Literal["IMPORT_GRAPH"] = "IMPORT_GRAPH"
    reachability: Literal["CANDIDATE_ONLY"] = "CANDIDATE_ONLY"


class ReviewView(BaseModel):
    id: UUID
    repository_id: UUID
    branch_id: UUID
    scan_id: UUID
    commit_id: UUID
    vulnerability_id: UUID
    occurrence_id: UUID
    requested_by_id: UUID
    decided_by_id: UUID | None
    action: Action
    status: Status
    policy_digest: str
    branch_version: int
    scope: dict
    justification: str
    decision_note: str | None
    expires_at: datetime
    decided_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None
    failure: str | None
    verdict: Verdict | None
    confidence: float | None
    proof_strength: ProofStrength | None
    evidence_digest: str | None
    entry_points: list[EntryPoint] | None
    trace_limitations: list[str] | None
    created_at: datetime
    updated_at: datetime


class ReviewPage(BaseModel):
    items: list[ReviewView]
    total: int
    limit: int
    offset: int


def configured(cfg) -> bool:
    return bool(
        cfg.red_team_enabled
        and re.fullmatch(r"[0-9a-f]{64}", cfg.red_team_policy_digest)
    )


def evidence_digest(
    *,
    scan_id: UUID,
    packet_digest: str | None,
    snapshot_digest: str | None,
    commit_sha: str,
    policy_digest: str,
    vulnerability_id: UUID,
    occurrence_id: UUID,
    file_path: str,
    file_hash: str,
    start_line: int | None,
    end_line: int | None,
    scanner: str,
    category: str,
) -> str:
    payload = {
        "scan_id": str(scan_id),
        "packet_digest": packet_digest,
        "snapshot_digest": snapshot_digest,
        "commit_sha": commit_sha,
        "policy_digest": policy_digest,
        "vulnerability_id": str(vulnerability_id),
        "occurrence_id": str(occurrence_id),
        "file_path": file_path,
        "file_hash": file_hash,
        "start_line": start_line,
        "end_line": end_line,
        "scanner": scanner,
        "category": category,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
