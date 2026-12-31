from datetime import datetime, timedelta
from typing import ClassVar
from uuid import UUID

from sqlalchemy import BigInteger, Computed, Enum, ForeignKey, Index, column, func, text
from sqlalchemy import CheckConstraint as Check
from sqlalchemy import ForeignKeyConstraint as FK
from sqlalchemy import UniqueConstraint as Unique
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, relationship
from sqlalchemy.orm import mapped_column as col

from app import enums as e
from app.database import Base, Record


def choice(kind):
    return col(
        Enum(kind, native_enum=False, create_constraint=True, validate_strings=True)
    )


def revision(field="commit_id"):
    return FK(["repository_id", field], ["commits.repository_id", "commits.id"])


def location(prefix=""):
    file = prefix + "file_id"
    symbol = prefix + "symbol_id"
    return (
        FK(["commit_id", file], ["source_files.commit_id", "source_files.id"]),
        FK([file, symbol], ["code_symbols.file_id", "code_symbols.id"]),
    )


class User(Record):
    password_hash: Mapped[str | None]
    __table_args__ = (
        Index("uq_users_normalized_email", func.lower(column("email")), unique=True),
    )
    __tablename__ = "users"
    email: Mapped[str] = col(unique=True)
    display_name: Mapped[str]
    status: Mapped[e.Account] = choice(e.Account)
    updated_at: Mapped[datetime] = col(server_default=func.now(), onupdate=func.now())


class Project(Record):
    description: Mapped[str | None]
    archived_at: Mapped[datetime | None]
    __tablename__ = "projects"
    owner_id: Mapped[UUID] = col(ForeignKey("users.id"))
    owner: Mapped[User] = relationship()
    name: Mapped[str]
    __table_args__ = (Unique("owner_id", "name"),)


class Repository(Record):
    github_identity_id: Mapped[UUID | None] = col(ForeignKey("github_identities.id"))
    installation_id: Mapped[int | None] = col(BigInteger)
    github_owner_id: Mapped[int | None] = col(BigInteger)
    github_metadata: Mapped[dict | None] = col(JSONB)
    connected_at: Mapped[datetime | None]
    verified_at: Mapped[datetime | None]
    disconnected_at: Mapped[datetime | None]
    awaiting_initial_assessment: Mapped[bool] = col(server_default="false")
    __tablename__ = "repositories"
    project_id: Mapped[UUID] = col(ForeignKey("projects.id"), index=True)
    project: Mapped[Project] = relationship()
    provider: Mapped[str]
    github_repository_id: Mapped[int] = col(BigInteger)
    url: Mapped[str]
    default_branch: Mapped[str]
    status: Mapped[e.Connection] = choice(e.Connection)
    branches: Mapped[list["RepositoryBranch"]] = relationship(
        back_populates="repository", passive_deletes="all"
    )
    __table_args__ = (Unique("project_id", "provider", "github_repository_id"),)


class Commit(Record):
    message: Mapped[str | None]
    committer: Mapped[str | None]
    __tablename__ = "commits"
    repository_id: Mapped[UUID] = col(ForeignKey("repositories.id"))
    sha: Mapped[str]
    author: Mapped[str | None]
    subject: Mapped[str | None]
    authored_at: Mapped[datetime]
    committed_at: Mapped[datetime]
    __table_args__ = (
        Unique("repository_id", "sha"),
        Unique("repository_id", "id"),
        Check("sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'", name="sha"),
    )


class CommitParent(Base):
    __tablename__ = "commit_parents"
    repository_id: Mapped[UUID]
    commit_id: Mapped[UUID] = col(primary_key=True)
    parent_id: Mapped[UUID] = col(primary_key=True, index=True)
    position: Mapped[int]
    __table_args__ = (
        revision(),
        revision("parent_id"),
        Unique("commit_id", "position"),
        Check("position >= 0 AND commit_id <> parent_id", name="parent"),
    )


class RepositoryBranch(Record):
    monitoring: Mapped[bool] = col(server_default="false")
    observed_sha: Mapped[str | None]
    missing: Mapped[bool] = col(server_default="false")
    __tablename__ = "repository_branches"
    repository_id: Mapped[UUID] = col(ForeignKey("repositories.id"))
    repository: Mapped[Repository] = relationship(back_populates="branches")
    name: Mapped[str]
    latest_commit_id: Mapped[UUID | None]
    baseline_scan_id: Mapped[UUID | None]
    version: Mapped[int] = col(default=1)
    __mapper_args__: ClassVar = {"version_id_col": version}
    __table_args__ = (
        Unique("repository_id", "name"),
        Unique("repository_id", "id"),
        revision("latest_commit_id"),
        FK(
            ["id", "baseline_scan_id"],
            ["scans.branch_id", "scans.eligible_id"],
            name="fk_branch_baseline",
            use_alter=True,
        ),
    )


class Scan(Record):
    review_due_at: Mapped[datetime | None] = col(index=True)
    __tablename__ = "scans"
    repository_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    commit_id: Mapped[UUID]
    base_commit_id: Mapped[UUID | None]
    scan_type: Mapped[e.ScanType] = choice(e.ScanType)
    status: Mapped[e.ScanStatus] = choice(e.ScanStatus)
    trigger: Mapped[str]
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    duration: Mapped[timedelta | None] = col(Computed("completed_at - started_at"))
    failure: Mapped[str | None]
    coverage: Mapped[e.Coverage] = choice(e.Coverage)
    coverage_details: Mapped[dict | None] = col(JSONB)
    eligible_id: Mapped[UUID | None] = col(
        Computed("CASE WHEN status='COMPLETED' AND coverage='COMPLETE' THEN id END")
    )
    __table_args__ = (
        FK(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        revision(),
        revision("base_commit_id"),
        Unique("branch_id", "eligible_id"),
        Unique("branch_id", "id"),
        Unique("id", "commit_id"),
        Index(None, "branch_id", "created_at"),
        Index(None, "status", "created_at"),
        Index(None, "commit_id"),
        Check("(scan_type='INCREMENTAL') = (base_commit_id IS NOT NULL)", name="base"),
        Check("completed_at >= started_at", name="time_order"),
        Check(
            "(status IN ('COMPLETED','FAILED','CANCELLED')) = (completed_at IS NOT NULL) AND (status NOT IN ('RUNNING','COMPLETED') OR started_at IS NOT NULL) AND (status <> 'QUEUED' OR started_at IS NULL)",
            name="timestamps",
        ),
    )


class SourceFile(Record):
    __tablename__ = "source_files"
    commit_id: Mapped[UUID] = col(ForeignKey("commits.id"))
    path: Mapped[str]
    language: Mapped[str | None]
    content_hash: Mapped[str]
    __table_args__ = (Unique("commit_id", "path"), Unique("commit_id", "id"))


class CodeSymbol(Record):
    __tablename__ = "code_symbols"
    file_id: Mapped[UUID] = col(ForeignKey("source_files.id"))
    name: Mapped[str]
    qualified_name: Mapped[str]
    symbol_type: Mapped[str]
    start_line: Mapped[int]
    end_line: Mapped[int]
    content_hash: Mapped[str | None]
    __table_args__ = (
        Unique("file_id", "id"),
        Check("start_line>0 AND end_line>=start_line", name="lines"),
    )


class ImportGraph(Record):
    __tablename__ = "import_graphs"
    commit_id: Mapped[UUID] = col(ForeignKey("commits.id"))
    extractor: Mapped[str]
    digest: Mapped[str]
    parsed: Mapped[int]
    gaps: Mapped[dict] = col(JSONB)
    __table_args__ = (Unique("commit_id", "extractor"), Unique("commit_id", "id"))


class CodeRelationship(Record):
    graph_id: Mapped[UUID | None]
    source_line: Mapped[int | None]
    __tablename__ = "code_relationships"
    commit_id: Mapped[UUID]
    source_file_id: Mapped[UUID]
    source_symbol_id: Mapped[UUID | None]
    target_file_id: Mapped[UUID]
    target_symbol_id: Mapped[UUID | None]
    kind: Mapped[e.Edge] = choice(e.Edge)
    __table_args__ = (
        FK(["commit_id", "graph_id"], ["import_graphs.commit_id", "import_graphs.id"]),
        Check(
            "graph_id IS NULL OR (kind='IMPORTS' AND source_line IS NOT NULL AND source_line>0)",
            name="import_line",
        ),
        *location("source_"),
        *location("target_"),
        Index(None, "commit_id", "source_file_id", "source_symbol_id"),
        Index(None, "commit_id", "target_file_id", "target_symbol_id"),
    )


class CodeChange(Record):
    __tablename__ = "code_changes"
    repository_id: Mapped[UUID]
    base_commit_id: Mapped[UUID]
    commit_id: Mapped[UUID]
    kind: Mapped[e.Change] = choice(e.Change)
    previous_path: Mapped[str | None]
    current_path: Mapped[str | None]
    line_ranges: Mapped[list | None] = col(JSONB)
    __table_args__ = (
        revision(),
        revision("base_commit_id"),
        Index(None, "base_commit_id", "commit_id"),
        Check(
            "commit_id <> base_commit_id AND (previous_path IS NULL) = (kind='ADDED') AND (current_path IS NULL) = (kind='DELETED') AND (kind='RENAMED') = (previous_path IS DISTINCT FROM current_path AND previous_path IS NOT NULL AND current_path IS NOT NULL)",
            name="paths",
        ),
    )


def scan_snapshot():
    return FK(["scan_id", "commit_id"], ["scans.id", "scans.commit_id"])


class ScanTarget(Record):
    __tablename__ = "scan_targets"
    scan_id: Mapped[UUID]
    commit_id: Mapped[UUID]
    file_id: Mapped[UUID]
    symbol_id: Mapped[UUID | None]
    reason: Mapped[e.Reason] = choice(e.Reason)
    __table_args__ = (
        scan_snapshot(),
        *location(),
        Unique(
            "scan_id",
            "file_id",
            "symbol_id",
            "reason",
            postgresql_nulls_not_distinct=True,
        ),
    )


class Vulnerability(Record):
    __tablename__ = "vulnerabilities"
    repository_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    fingerprint: Mapped[str]
    category: Mapped[str]
    cwe: Mapped[str | None]
    severity: Mapped[e.Severity | None] = choice(e.Severity)
    confidence: Mapped[float | None]
    detection_source: Mapped[str]
    first_scan_id: Mapped[UUID]
    last_scan_id: Mapped[UUID]
    status: Mapped[e.Lifecycle] = choice(e.Lifecycle)
    __table_args__ = (
        FK(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        FK(["branch_id", "first_scan_id"], ["scans.branch_id", "scans.id"]),
        FK(["branch_id", "last_scan_id"], ["scans.branch_id", "scans.id"]),
        Unique("branch_id", "fingerprint"),
        Unique("branch_id", "id"),
        Index(None, "repository_id", "status"),
        Check("confidence BETWEEN 0 AND 1", name="confidence"),
    )


class VulnerabilityOccurrence(Record):
    __tablename__ = "vulnerability_occurrences"
    branch_id: Mapped[UUID]
    vulnerability_id: Mapped[UUID] = col(index=True)
    scan_id: Mapped[UUID] = col(index=True)
    commit_id: Mapped[UUID]
    file_id: Mapped[UUID]
    file: Mapped[SourceFile] = relationship(viewonly=True)
    symbol_id: Mapped[UUID | None]
    start_line: Mapped[int | None]
    end_line: Mapped[int | None]
    sanitized_evidence: Mapped[str | None]
    scanner: Mapped[str]
    validation: Mapped[e.Validation] = choice(e.Validation)
    __table_args__ = (
        scan_snapshot(),
        *location(),
        FK(["branch_id", "scan_id"], ["scans.branch_id", "scans.id"]),
        FK(
            ["branch_id", "vulnerability_id"],
            ["vulnerabilities.branch_id", "vulnerabilities.id"],
        ),
        Check(
            "start_line>0 AND (end_line IS NULL OR (start_line IS NOT NULL AND end_line>=start_line))",
            name="lines",
        ),
    )


class Remediation(Record):
    __tablename__ = "remediations"
    vulnerability_id: Mapped[UUID] = col(ForeignKey("vulnerabilities.id"), index=True)
    occurrence_id: Mapped[UUID | None] = col(
        ForeignKey("vulnerability_occurrences.id"), index=True
    )
    scan_id: Mapped[UUID | None] = col(ForeignKey("scans.id"))
    commit_id: Mapped[UUID | None] = col(ForeignKey("commits.id"))
    owner_id: Mapped[UUID | None] = col(ForeignKey("users.id"))
    description: Mapped[str]
    source: Mapped[str]
    proposed_change: Mapped[str | None]
    priority: Mapped[str | None]
    advisory_id: Mapped[str | None]
    verification: Mapped[e.Verification] = choice(e.Verification)
    updated_at: Mapped[datetime] = col(server_default=func.now(), onupdate=func.now())
    __table_args__ = (
        Check(
            "priority IS NULL OR priority IN ('P1','P2','P3','P4')",
            name="priority",
        ),
    )


class WebhookEvent(Record):
    __tablename__ = "webhook_events"
    body_digest: Mapped[str | None] = col(unique=True)
    repository_id: Mapped[UUID | None] = col(ForeignKey("repositories.id"), index=True)
    provider: Mapped[str]
    delivery_id: Mapped[str]
    event_type: Mapped[str]
    status: Mapped[e.Processing] = choice(e.Processing)
    processed_at: Mapped[datetime | None]
    __table_args__ = (Unique("provider", "delivery_id"),)


class AuditLog(Record):
    __tablename__ = "audit_logs"
    actor_id: Mapped[UUID | None] = col(ForeignKey("users.id"), index=True)
    action: Mapped[str]
    resource_type: Mapped[str]
    resource_id: Mapped[UUID]
    sanitized_metadata: Mapped[dict | None] = col(JSONB)
    __table_args__ = (Index(None, "resource_type", "resource_id", "created_at"),)


class AuthSession(Record):
    __tablename__ = "auth_sessions"
    user_id: Mapped[UUID] = col(ForeignKey("users.id"), index=True)
    access_digest: Mapped[str] = col(unique=True)
    refresh_digest: Mapped[str] = col(unique=True)
    access_until: Mapped[datetime]
    expires_at: Mapped[datetime] = col(index=True)
    revoked_at: Mapped[datetime | None]


class GitHubIdentity(Record):
    __tablename__ = "github_identities"
    user_id: Mapped[UUID] = col(ForeignKey("users.id"), unique=True)
    github_id: Mapped[int] = col(BigInteger, unique=True)
    credentials: Mapped[bytes]


class SynchronizationJob(Record):
    __tablename__ = "synchronization_jobs"
    repository_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    actor_id: Mapped[UUID] = col(ForeignKey("users.id"))
    branch_version: Mapped[int]
    requested_sha: Mapped[str | None]
    resolved_sha: Mapped[str | None]
    operation: Mapped[str]
    trigger: Mapped[str]
    status: Mapped[str]
    attempts: Mapped[int] = col(default=0)
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    failure_code: Mapped[str | None]
    correlation_id: Mapped[str]
    measurements: Mapped[dict | None] = col(JSONB)
    __table_args__ = (
        FK(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        Check(
            "status IN ('QUEUED','RUNNING','COMPLETED','FAILED','CANCELLED')",
            name="lifecycle",
        ),
        Check(
            "operation IN ('INITIAL','FETCH','SNAPSHOT','CLEANUP','CHECK_BRANCH')",
            name="operation",
        ),
        Index(None, "repository_id", "created_at"),
        Index(
            "uq_sync_active_branch",
            "branch_id",
            unique=True,
            postgresql_where=text("status IN ('QUEUED','RUNNING')"),
        ),
    )


class RepositorySnapshot(Record):
    __tablename__ = "repository_snapshots"
    repository_id: Mapped[UUID]
    commit_id: Mapped[UUID]
    sha: Mapped[str]
    status: Mapped[str]
    inventory: Mapped[dict] = col(JSONB)
    digest: Mapped[str]
    last_used_at: Mapped[datetime]
    __table_args__ = (
        revision(),
        Unique("repository_id", "sha"),
        Check("status IN ('AVAILABLE','REMOVED','INVALID')", name="state"),
    )


class WebhookDispatch(Record):
    """Durable per-connection work. One delivery may concern several projects."""

    __tablename__ = "webhook_dispatches"
    event_id: Mapped[UUID] = col(ForeignKey("webhook_events.id"))
    repository_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    installation_id: Mapped[int] = col(BigInteger)
    connected_at: Mapped[datetime]
    target_sha: Mapped[str | None]
    job_id: Mapped[UUID | None] = col(ForeignKey("synchronization_jobs.id"))
    status: Mapped[e.Processing] = choice(e.Processing)
    attempts: Mapped[int] = col(default=0)
    due_at: Mapped[datetime | None] = col(index=True)
    __table_args__ = (
        Unique("event_id", "repository_id"),
        FK(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
    )


class RedTeamReview(Record):
    """Scoped, approval-gated evidence review and candidate entry-point trace."""

    __tablename__ = "red_team_reviews"
    repository_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    scan_id: Mapped[UUID]
    commit_id: Mapped[UUID]
    vulnerability_id: Mapped[UUID]
    occurrence_id: Mapped[UUID] = col(ForeignKey("vulnerability_occurrences.id"))
    requested_by_id: Mapped[UUID] = col(ForeignKey("users.id"))
    decided_by_id: Mapped[UUID | None] = col(ForeignKey("users.id"))
    action: Mapped[str]
    status: Mapped[str]
    policy_digest: Mapped[str]
    branch_version: Mapped[int]
    scope: Mapped[dict] = col(JSONB)
    justification: Mapped[str]
    decision_note: Mapped[str | None]
    expires_at: Mapped[datetime]
    decided_at: Mapped[datetime | None]
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    failure: Mapped[str | None]
    verdict: Mapped[str | None]
    confidence: Mapped[float | None]
    proof_strength: Mapped[str | None]
    evidence_digest: Mapped[str | None]
    entry_points: Mapped[list | None] = col(JSONB)
    trace_limitations: Mapped[list | None] = col(JSONB)
    version: Mapped[int] = col(default=1)
    updated_at: Mapped[datetime] = col(server_default=func.now(), onupdate=func.now())
    __mapper_args__: ClassVar = {"version_id_col": version}
    __table_args__ = (
        FK(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        FK(["branch_id", "scan_id"], ["scans.branch_id", "scans.id"]),
        scan_snapshot(),
        FK(
            ["branch_id", "vulnerability_id"],
            ["vulnerabilities.branch_id", "vulnerabilities.id"],
        ),
        Check("action IN ('EVIDENCE_REVIEW','ENTRY_POINT_TRACE')", name="action"),
        Check(
            "status IN ('PENDING_APPROVAL','APPROVED','DENIED','RUNNING','COMPLETED','FAILED','CANCELLED','EXPIRED')",
            name="status",
        ),
        Check("policy_digest ~ '^[0-9a-f]{64}$'", name="policy_digest"),
        Check(
            "verdict IS NULL OR verdict IN ('SUSPECTED','VERIFIED','REJECTED','INCONCLUSIVE')",
            name="verdict",
        ),
        Check(
            "confidence IS NULL OR (confidence BETWEEN 0 AND 1)",
            name="confidence",
        ),
        Check(
            "proof_strength IS NULL OR proof_strength IN ('NONE','STATIC_OBSERVATION','IMPORT_GRAPH_CANDIDATE','SIGNED_EVIDENCE')",
            name="proof_strength",
        ),
        Check(
            "evidence_digest IS NULL OR evidence_digest ~ '^[0-9a-f]{64}$'",
            name="evidence_digest",
        ),
        Check(
            "completed_at IS NULL OR status IN ('COMPLETED','DENIED','FAILED','CANCELLED','EXPIRED')",
            name="completed_state",
        ),
        Index(None, "repository_id", "created_at"),
        Index(None, "branch_id", "status"),
        Index(None, "vulnerability_id", "created_at"),
        Index(
            "uq_red_active_occurrence_action",
            "occurrence_id",
            "action",
            unique=True,
            postgresql_where=text(
                "status IN ('PENDING_APPROVAL','APPROVED','RUNNING')"
            ),
        ),
    )


class DynamicAssessment(Record):
    """Authorized, origin-contained lab report imports. Execution remains deferred."""

    __tablename__ = "dynamic_assessments"
    repository_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    requested_by_id: Mapped[UUID] = col(ForeignKey("users.id"))
    execution_mode: Mapped[str]
    status: Mapped[str]
    authorization_ref: Mapped[str]
    policy_digest: Mapped[str]
    target_origin: Mapped[str]
    authorized_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    budgets: Mapped[dict] = col(JSONB)
    tool_name: Mapped[str]
    tool_version: Mapped[str]
    report_digest: Mapped[str]
    alert_count: Mapped[int]
    sanitized_alerts: Mapped[list] = col(JSONB)
    limitations: Mapped[list] = col(JSONB)
    __table_args__ = (
        FK(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        Check("execution_mode = 'LAB_REPORT_IMPORT'", name="mode"),
        Check("status IN ('IMPORTED','REJECTED')", name="status"),
        Check("policy_digest ~ '^[0-9a-f]{64}$'", name="policy_digest"),
        Check("report_digest ~ '^[0-9a-f]{64}$'", name="report_digest"),
        Check("alert_count >= 0", name="alert_count"),
        Check("expires_at > authorized_at", name="window"),
        Index(None, "repository_id", "created_at"),
        Index(None, "branch_id", "created_at"),
    )
