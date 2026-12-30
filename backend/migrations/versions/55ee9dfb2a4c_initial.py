"""initial

Revision ID: 55ee9dfb2a4c
Revises:
Create Date: 2026-12-30 13:34:32.798848

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "55ee9dfb2a4c"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "users",
        sa.Column("email", sa.String(), nullable=False),
        sa.Column("display_name", sa.String(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "ACTIVE",
                "DISABLED",
                name="account",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("email", name=op.f("uq_users_email")),
    )
    op.create_table(
        "audit_logs",
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("resource_type", sa.String(), nullable=False),
        sa.Column("resource_id", sa.Uuid(), nullable=False),
        sa.Column(
            "sanitized_metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["actor_id"], ["users.id"], name=op.f("fk_audit_logs_actor_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    op.create_index(
        op.f("ix_audit_logs_actor_id"), "audit_logs", ["actor_id"], unique=False
    )
    op.create_index(
        op.f("ix_audit_logs_resource_type_resource_id_created_at"),
        "audit_logs",
        ["resource_type", "resource_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "projects",
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_projects_owner_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_projects")),
        sa.UniqueConstraint("owner_id", "name", name=op.f("uq_projects_owner_id_name")),
    )
    op.create_table(
        "repositories",
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(), nullable=False),
        sa.Column("github_repository_id", sa.BigInteger(), nullable=False),
        sa.Column("url", sa.String(), nullable=False),
        sa.Column("default_branch", sa.String(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "PENDING",
                "CONNECTED",
                "DISCONNECTED",
                "ERROR",
                name="connection",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name=op.f("fk_repositories_project_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_repositories")),
        sa.UniqueConstraint(
            "provider",
            "github_repository_id",
            name=op.f("uq_repositories_provider_github_repository_id"),
        ),
    )
    op.create_index(
        op.f("ix_repositories_project_id"), "repositories", ["project_id"], unique=False
    )
    op.create_table(
        "commits",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("sha", sa.String(), nullable=False),
        sa.Column("author", sa.String(), nullable=True),
        sa.Column("subject", sa.String(), nullable=True),
        sa.Column("authored_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'", name=op.f("ck_commits_sha")
        ),
        sa.ForeignKeyConstraint(
            ["repository_id"],
            ["repositories.id"],
            name=op.f("fk_commits_repository_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_commits")),
        sa.UniqueConstraint(
            "repository_id", "id", name=op.f("uq_commits_repository_id_id")
        ),
        sa.UniqueConstraint(
            "repository_id", "sha", name=op.f("uq_commits_repository_id_sha")
        ),
    )
    op.create_table(
        "webhook_events",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(), nullable=False),
        sa.Column("delivery_id", sa.String(), nullable=False),
        sa.Column("event_type", sa.String(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "RECEIVED",
                "PROCESSING",
                "PROCESSED",
                "FAILED",
                name="processing",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["repository_id"],
            ["repositories.id"],
            name=op.f("fk_webhook_events_repository_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_webhook_events")),
        sa.UniqueConstraint(
            "provider",
            "delivery_id",
            name=op.f("uq_webhook_events_provider_delivery_id"),
        ),
    )
    op.create_index(
        op.f("ix_webhook_events_repository_id"),
        "webhook_events",
        ["repository_id"],
        unique=False,
    )
    op.create_table(
        "code_changes",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("base_commit_id", sa.Uuid(), nullable=False),
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "ADDED",
                "MODIFIED",
                "DELETED",
                "RENAMED",
                name="change",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("previous_path", sa.String(), nullable=True),
        sa.Column("current_path", sa.String(), nullable=True),
        sa.Column(
            "line_ranges", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "commit_id <> base_commit_id AND (previous_path IS NULL) = (kind='ADDED') AND (current_path IS NULL) = (kind='DELETED') AND (kind='RENAMED') = (previous_path IS DISTINCT FROM current_path AND previous_path IS NOT NULL AND current_path IS NOT NULL)",
            name=op.f("ck_code_changes_paths"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "base_commit_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_code_changes_repository_id_base_commit_id"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "commit_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_code_changes_repository_id_commit_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_code_changes")),
    )
    op.create_index(
        op.f("ix_code_changes_base_commit_id_commit_id"),
        "code_changes",
        ["base_commit_id", "commit_id"],
        unique=False,
    )
    op.create_table(
        "commit_parents",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("parent_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "position >= 0 AND commit_id <> parent_id",
            name=op.f("ck_commit_parents_parent"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "commit_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_commit_parents_repository_id_commit_id"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "parent_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_commit_parents_repository_id_parent_id"),
        ),
        sa.PrimaryKeyConstraint(
            "commit_id", "parent_id", name=op.f("pk_commit_parents")
        ),
        sa.UniqueConstraint(
            "commit_id", "position", name=op.f("uq_commit_parents_commit_id_position")
        ),
    )
    op.create_index(
        op.f("ix_commit_parents_parent_id"),
        "commit_parents",
        ["parent_id"],
        unique=False,
    )
    op.create_table(
        "repository_branches",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("latest_commit_id", sa.Uuid(), nullable=True),
        sa.Column("baseline_scan_id", sa.Uuid(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "latest_commit_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_repository_branches_repository_id_latest_commit_id"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id"],
            ["repositories.id"],
            name=op.f("fk_repository_branches_repository_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_repository_branches")),
        sa.UniqueConstraint(
            "repository_id", "id", name=op.f("uq_repository_branches_repository_id_id")
        ),
        sa.UniqueConstraint(
            "repository_id",
            "name",
            name=op.f("uq_repository_branches_repository_id_name"),
        ),
    )
    op.create_table(
        "source_files",
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("path", sa.String(), nullable=False),
        sa.Column("language", sa.String(), nullable=True),
        sa.Column("content_hash", sa.String(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["commit_id"], ["commits.id"], name=op.f("fk_source_files_commit_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_source_files")),
        sa.UniqueConstraint(
            "commit_id", "id", name=op.f("uq_source_files_commit_id_id")
        ),
        sa.UniqueConstraint(
            "commit_id", "path", name=op.f("uq_source_files_commit_id_path")
        ),
    )
    op.create_table(
        "code_symbols",
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("qualified_name", sa.String(), nullable=False),
        sa.Column("symbol_type", sa.String(), nullable=False),
        sa.Column("start_line", sa.Integer(), nullable=False),
        sa.Column("end_line", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "start_line>0 AND end_line>=start_line", name=op.f("ck_code_symbols_lines")
        ),
        sa.ForeignKeyConstraint(
            ["file_id"], ["source_files.id"], name=op.f("fk_code_symbols_file_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_code_symbols")),
        sa.UniqueConstraint("file_id", "id", name=op.f("uq_code_symbols_file_id_id")),
    )
    op.create_table(
        "scans",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("base_commit_id", sa.Uuid(), nullable=True),
        sa.Column(
            "scan_type",
            sa.Enum(
                "FULL",
                "INCREMENTAL",
                name="scantype",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "QUEUED",
                "RUNNING",
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                name="scanstatus",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("trigger", sa.String(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "duration",
            sa.Interval(),
            sa.Computed(
                "completed_at - started_at",
            ),
            nullable=True,
        ),
        sa.Column("failure", sa.String(), nullable=True),
        sa.Column(
            "coverage",
            sa.Enum(
                "UNKNOWN",
                "PARTIAL",
                "COMPLETE",
                name="coverage",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "coverage_details", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
        sa.Column(
            "eligible_id",
            sa.Uuid(),
            sa.Computed(
                "CASE WHEN status='COMPLETED' AND coverage='COMPLETE' THEN id END",
            ),
            nullable=True,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(scan_type='INCREMENTAL') = (base_commit_id IS NOT NULL)",
            name=op.f("ck_scans_base"),
        ),
        sa.CheckConstraint(
            "(status IN ('COMPLETED','FAILED','CANCELLED')) = (completed_at IS NOT NULL) AND (status NOT IN ('RUNNING','COMPLETED') OR started_at IS NOT NULL) AND (status <> 'QUEUED' OR started_at IS NULL)",
            name=op.f("ck_scans_timestamps"),
        ),
        sa.CheckConstraint(
            "completed_at >= started_at", name=op.f("ck_scans_time_order")
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "base_commit_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_scans_repository_id_base_commit_id"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
            name=op.f("fk_scans_repository_id_branch_id"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "commit_id"],
            ["commits.repository_id", "commits.id"],
            name=op.f("fk_scans_repository_id_commit_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
        sa.UniqueConstraint(
            "branch_id", "eligible_id", name=op.f("uq_scans_branch_id_eligible_id")
        ),
        sa.UniqueConstraint("branch_id", "id", name=op.f("uq_scans_branch_id_id")),
        sa.UniqueConstraint("id", "commit_id", name=op.f("uq_scans_id_commit_id")),
    )
    op.create_index(
        op.f("ix_scans_branch_id_created_at"),
        "scans",
        ["branch_id", "created_at"],
        unique=False,
    )
    op.create_index(op.f("ix_scans_commit_id"), "scans", ["commit_id"], unique=False)
    op.create_index(
        op.f("ix_scans_status_created_at"),
        "scans",
        ["status", "created_at"],
        unique=False,
    )
    op.create_table(
        "code_relationships",
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("source_file_id", sa.Uuid(), nullable=False),
        sa.Column("source_symbol_id", sa.Uuid(), nullable=True),
        sa.Column("target_file_id", sa.Uuid(), nullable=False),
        sa.Column("target_symbol_id", sa.Uuid(), nullable=True),
        sa.Column(
            "kind",
            sa.Enum(
                "IMPORTS",
                "CALLS",
                "DEPENDS_ON",
                "INHERITS",
                "REFERENCES",
                name="edge",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["commit_id", "source_file_id"],
            ["source_files.commit_id", "source_files.id"],
            name=op.f("fk_code_relationships_commit_id_source_file_id"),
        ),
        sa.ForeignKeyConstraint(
            ["commit_id", "target_file_id"],
            ["source_files.commit_id", "source_files.id"],
            name=op.f("fk_code_relationships_commit_id_target_file_id"),
        ),
        sa.ForeignKeyConstraint(
            ["source_file_id", "source_symbol_id"],
            ["code_symbols.file_id", "code_symbols.id"],
            name=op.f("fk_code_relationships_source_file_id_source_symbol_id"),
        ),
        sa.ForeignKeyConstraint(
            ["target_file_id", "target_symbol_id"],
            ["code_symbols.file_id", "code_symbols.id"],
            name=op.f("fk_code_relationships_target_file_id_target_symbol_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_code_relationships")),
    )
    op.create_index(
        op.f("ix_code_relationships_commit_id_source_file_id_source_symbol_id"),
        "code_relationships",
        ["commit_id", "source_file_id", "source_symbol_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_code_relationships_commit_id_target_file_id_target_symbol_id"),
        "code_relationships",
        ["commit_id", "target_file_id", "target_symbol_id"],
        unique=False,
    )
    op.create_table(
        "scan_targets",
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("symbol_id", sa.Uuid(), nullable=True),
        sa.Column(
            "reason",
            sa.Enum(
                "INITIAL_FULL",
                "DIRECT",
                "DEPENDENCY",
                "CONFIGURATION",
                "FULL_FALLBACK",
                name="reason",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["commit_id", "file_id"],
            ["source_files.commit_id", "source_files.id"],
            name=op.f("fk_scan_targets_commit_id_file_id"),
        ),
        sa.ForeignKeyConstraint(
            ["file_id", "symbol_id"],
            ["code_symbols.file_id", "code_symbols.id"],
            name=op.f("fk_scan_targets_file_id_symbol_id"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "commit_id"],
            ["scans.id", "scans.commit_id"],
            name=op.f("fk_scan_targets_scan_id_commit_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_targets")),
        sa.UniqueConstraint(
            "scan_id",
            "file_id",
            "symbol_id",
            "reason",
            name=op.f("uq_scan_targets_scan_id_file_id_symbol_id_reason"),
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_table(
        "vulnerabilities",
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.Column("category", sa.String(), nullable=False),
        sa.Column("cwe", sa.String(), nullable=True),
        sa.Column(
            "severity",
            sa.Enum(
                "INFO",
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
                name="severity",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("detection_source", sa.String(), nullable=False),
        sa.Column("first_scan_id", sa.Uuid(), nullable=False),
        sa.Column("last_scan_id", sa.Uuid(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "OPEN",
                "UNDER_REVIEW",
                "CONFIRMED",
                "RESOLVED",
                "REOPENED",
                "FALSE_POSITIVE",
                name="lifecycle",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "confidence BETWEEN 0 AND 1", name=op.f("ck_vulnerabilities_confidence")
        ),
        sa.ForeignKeyConstraint(
            ["branch_id", "first_scan_id"],
            ["scans.branch_id", "scans.id"],
            name=op.f("fk_vulnerabilities_branch_id_first_scan_id"),
        ),
        sa.ForeignKeyConstraint(
            ["branch_id", "last_scan_id"],
            ["scans.branch_id", "scans.id"],
            name=op.f("fk_vulnerabilities_branch_id_last_scan_id"),
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
            name=op.f("fk_vulnerabilities_repository_id_branch_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerabilities")),
        sa.UniqueConstraint(
            "branch_id",
            "fingerprint",
            name=op.f("uq_vulnerabilities_branch_id_fingerprint"),
        ),
        sa.UniqueConstraint(
            "branch_id", "id", name=op.f("uq_vulnerabilities_branch_id_id")
        ),
    )
    op.create_index(
        op.f("ix_vulnerabilities_repository_id_status"),
        "vulnerabilities",
        ["repository_id", "status"],
        unique=False,
    )
    op.create_table(
        "remediations",
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("description", sa.String(), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("proposed_change", sa.String(), nullable=True),
        sa.Column(
            "verification",
            sa.Enum(
                "PENDING",
                "VERIFIED",
                "FAILED",
                name="verification",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_remediations_vulnerability_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediations")),
    )
    op.create_index(
        op.f("ix_remediations_vulnerability_id"),
        "remediations",
        ["vulnerability_id"],
        unique=False,
    )
    op.create_table(
        "vulnerability_occurrences",
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("symbol_id", sa.Uuid(), nullable=True),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("end_line", sa.Integer(), nullable=True),
        sa.Column("sanitized_evidence", sa.String(), nullable=True),
        sa.Column("scanner", sa.String(), nullable=False),
        sa.Column(
            "validation",
            sa.Enum(
                "PENDING",
                "CONFIRMED",
                "REJECTED",
                name="validation",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "start_line>0 AND (end_line IS NULL OR (start_line IS NOT NULL AND end_line>=start_line))",
            name=op.f("ck_vulnerability_occurrences_lines"),
        ),
        sa.ForeignKeyConstraint(
            ["branch_id", "scan_id"],
            ["scans.branch_id", "scans.id"],
            name=op.f("fk_vulnerability_occurrences_branch_id_scan_id"),
        ),
        sa.ForeignKeyConstraint(
            ["branch_id", "vulnerability_id"],
            ["vulnerabilities.branch_id", "vulnerabilities.id"],
            name=op.f("fk_vulnerability_occurrences_branch_id_vulnerability_id"),
        ),
        sa.ForeignKeyConstraint(
            ["commit_id", "file_id"],
            ["source_files.commit_id", "source_files.id"],
            name=op.f("fk_vulnerability_occurrences_commit_id_file_id"),
        ),
        sa.ForeignKeyConstraint(
            ["file_id", "symbol_id"],
            ["code_symbols.file_id", "code_symbols.id"],
            name=op.f("fk_vulnerability_occurrences_file_id_symbol_id"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "commit_id"],
            ["scans.id", "scans.commit_id"],
            name=op.f("fk_vulnerability_occurrences_scan_id_commit_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_occurrences")),
    )
    op.create_index(
        op.f("ix_vulnerability_occurrences_scan_id"),
        "vulnerability_occurrences",
        ["scan_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_vulnerability_occurrences_vulnerability_id"),
        "vulnerability_occurrences",
        ["vulnerability_id"],
        unique=False,
    )
    op.create_foreign_key(
        "fk_branch_baseline",
        "repository_branches",
        "scans",
        ["id", "baseline_scan_id"],
        ["branch_id", "eligible_id"],
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        op.f("ix_vulnerability_occurrences_vulnerability_id"),
        table_name="vulnerability_occurrences",
    )
    op.drop_index(
        op.f("ix_vulnerability_occurrences_scan_id"),
        table_name="vulnerability_occurrences",
    )
    op.drop_table("vulnerability_occurrences")
    op.drop_index(op.f("ix_remediations_vulnerability_id"), table_name="remediations")
    op.drop_table("remediations")
    op.drop_index(
        op.f("ix_vulnerabilities_repository_id_status"), table_name="vulnerabilities"
    )
    op.drop_table("vulnerabilities")
    op.drop_table("scan_targets")
    op.drop_index(
        op.f("ix_code_relationships_commit_id_target_file_id_target_symbol_id"),
        table_name="code_relationships",
    )
    op.drop_index(
        op.f("ix_code_relationships_commit_id_source_file_id_source_symbol_id"),
        table_name="code_relationships",
    )
    op.drop_table("code_relationships")
    op.drop_index(op.f("ix_scans_status_created_at"), table_name="scans")
    op.drop_index(op.f("ix_scans_commit_id"), table_name="scans")
    op.drop_index(op.f("ix_scans_branch_id_created_at"), table_name="scans")
    op.drop_constraint("fk_branch_baseline", "repository_branches", type_="foreignkey")
    op.drop_table("scans")
    op.drop_table("code_symbols")
    op.drop_table("source_files")
    op.drop_table("repository_branches")
    op.drop_index(op.f("ix_commit_parents_parent_id"), table_name="commit_parents")
    op.drop_table("commit_parents")
    op.drop_index(
        op.f("ix_code_changes_base_commit_id_commit_id"), table_name="code_changes"
    )
    op.drop_table("code_changes")
    op.drop_index(op.f("ix_webhook_events_repository_id"), table_name="webhook_events")
    op.drop_table("webhook_events")
    op.drop_table("commits")
    op.drop_index(op.f("ix_repositories_project_id"), table_name="repositories")
    op.drop_table("repositories")
    op.drop_table("projects")
    op.drop_index(
        op.f("ix_audit_logs_resource_type_resource_id_created_at"),
        table_name="audit_logs",
    )
    op.drop_index(op.f("ix_audit_logs_actor_id"), table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_table("users")
