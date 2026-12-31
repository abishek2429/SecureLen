"""Approval-gated Red Team evidence review records."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "c8f412e9a301"
down_revision = "b73e0126ca42"


def upgrade():
    op.create_table(
        "red_team_reviews",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("commit_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column(
            "occurrence_id",
            sa.Uuid(),
            sa.ForeignKey("vulnerability_occurrences.id"),
            nullable=False,
        ),
        sa.Column(
            "requested_by_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
        ),
        sa.Column("decided_by_id", sa.Uuid(), sa.ForeignKey("users.id")),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("policy_digest", sa.String(), nullable=False),
        sa.Column("branch_version", sa.Integer(), nullable=False),
        sa.Column("scope", JSONB(), nullable=False),
        sa.Column("justification", sa.String(), nullable=False),
        sa.Column("decision_note", sa.String()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("failure", sa.String()),
        sa.Column("verdict", sa.String()),
        sa.Column("confidence", sa.Float()),
        sa.Column("proof_strength", sa.String()),
        sa.Column("evidence_digest", sa.String()),
        sa.Column("entry_points", JSONB()),
        sa.Column("trace_limitations", JSONB()),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        sa.ForeignKeyConstraint(
            ["branch_id", "scan_id"],
            ["scans.branch_id", "scans.id"],
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "commit_id"],
            ["scans.id", "scans.commit_id"],
        ),
        sa.ForeignKeyConstraint(
            ["branch_id", "vulnerability_id"],
            ["vulnerabilities.branch_id", "vulnerabilities.id"],
        ),
        sa.CheckConstraint(
            "action IN ('EVIDENCE_REVIEW','ENTRY_POINT_TRACE')", name="action"
        ),
        sa.CheckConstraint(
            "status IN ('PENDING_APPROVAL','APPROVED','DENIED','RUNNING','COMPLETED','FAILED','CANCELLED','EXPIRED')",
            name="status",
        ),
        sa.CheckConstraint("policy_digest ~ '^[0-9a-f]{64}$'", name="policy_digest"),
        sa.CheckConstraint(
            "verdict IS NULL OR verdict IN ('SUSPECTED','VERIFIED','REJECTED','INCONCLUSIVE')",
            name="verdict",
        ),
        sa.CheckConstraint(
            "confidence IS NULL OR (confidence BETWEEN 0 AND 1)", name="confidence"
        ),
        sa.CheckConstraint(
            "proof_strength IS NULL OR proof_strength IN ('NONE','STATIC_OBSERVATION','IMPORT_GRAPH_CANDIDATE','SIGNED_EVIDENCE')",
            name="proof_strength",
        ),
        sa.CheckConstraint(
            "evidence_digest IS NULL OR evidence_digest ~ '^[0-9a-f]{64}$'",
            name="evidence_digest",
        ),
        sa.CheckConstraint(
            "completed_at IS NULL OR status IN ('COMPLETED','DENIED','FAILED','CANCELLED','EXPIRED')",
            name="completed_state",
        ),
    )
    op.create_index(None, "red_team_reviews", ["repository_id", "created_at"])
    op.create_index(None, "red_team_reviews", ["branch_id", "status"])
    op.create_index(None, "red_team_reviews", ["vulnerability_id", "created_at"])
    op.create_index(
        "uq_red_active_occurrence_action",
        "red_team_reviews",
        ["occurrence_id", "action"],
        unique=True,
        postgresql_where=sa.text("status IN ('PENDING_APPROVAL','APPROVED','RUNNING')"),
    )


def downgrade():
    # Never silently erase recorded review approvals, denials or evidence traces.
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT FROM red_team_reviews)")):
        raise RuntimeError("Archive Red Team review records before rollback")
    op.drop_index("uq_red_active_occurrence_action", table_name="red_team_reviews")
    op.drop_table("red_team_reviews")
