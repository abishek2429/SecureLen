"""Authorized dynamic lab report import records."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "e1b52c7f9d40"
down_revision = "d9a73b1c4e20"


def upgrade():
    op.create_table(
        "dynamic_assessments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column(
            "requested_by_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
        ),
        sa.Column("execution_mode", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("authorization_ref", sa.String(), nullable=False),
        sa.Column("policy_digest", sa.String(), nullable=False),
        sa.Column("target_origin", sa.String(), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("budgets", JSONB(), nullable=False),
        sa.Column("tool_name", sa.String(), nullable=False),
        sa.Column("tool_version", sa.String(), nullable=False),
        sa.Column("report_digest", sa.String(), nullable=False),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        sa.Column("sanitized_alerts", JSONB(), nullable=False),
        sa.Column("limitations", JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
        sa.CheckConstraint("execution_mode = 'LAB_REPORT_IMPORT'", name="mode"),
        sa.CheckConstraint("status IN ('IMPORTED','REJECTED')", name="status"),
        sa.CheckConstraint("policy_digest ~ '^[0-9a-f]{64}$'", name="policy_digest"),
        sa.CheckConstraint("report_digest ~ '^[0-9a-f]{64}$'", name="report_digest"),
        sa.CheckConstraint("alert_count >= 0", name="alert_count"),
        sa.CheckConstraint("expires_at > authorized_at", name="window"),
    )
    op.create_index(None, "dynamic_assessments", ["repository_id", "created_at"])
    op.create_index(None, "dynamic_assessments", ["branch_id", "created_at"])


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT FROM dynamic_assessments)")):
        raise RuntimeError("Archive dynamic assessment records before rollback")
    op.drop_table("dynamic_assessments")
