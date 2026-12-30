"""Retain legacy repository links, fan out new push deliveries per connection."""

import sqlalchemy as sa
from alembic import op

revision = "45a122b1bf20"
down_revision = "16342bd99483"


def operations(values):
    op.drop_constraint(
        op.f("ck_synchronization_jobs_operation"), "synchronization_jobs", type_="check"
    )
    op.create_check_constraint(
        "operation", "synchronization_jobs", sa.column("operation").in_(values)
    )


def upgrade():
    operations(["INITIAL", "FETCH", "SNAPSHOT", "CLEANUP", "CHECK_BRANCH"])
    op.alter_column("webhook_events", "repository_id", nullable=True)
    op.add_column(
        "webhook_events", sa.Column("body_digest", sa.String(), nullable=True)
    )
    op.create_unique_constraint(None, "webhook_events", ["body_digest"])
    op.create_table(
        "webhook_dispatches",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "event_id", sa.Uuid(), sa.ForeignKey("webhook_events.id"), nullable=False
        ),
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("target_sha", sa.String()),
        sa.Column("job_id", sa.Uuid(), sa.ForeignKey("synchronization_jobs.id")),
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
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("event_id", "repository_id"),
        sa.ForeignKeyConstraint(
            ["repository_id", "branch_id"],
            ["repository_branches.repository_id", "repository_branches.id"],
        ),
    )
    op.create_index(None, "webhook_dispatches", ["due_at"])


def downgrade():
    # Never silently erase multi-connection work or replay protection.
    if op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT FROM webhook_events WHERE body_digest IS NOT NULL)"
        )
    ):
        raise RuntimeError("Archive and reconcile GitHub deliveries before rollback")
    operations(["INITIAL", "FETCH", "SNAPSHOT", "CLEANUP"])
    op.drop_table("webhook_dispatches")
    op.drop_constraint(
        "uq_webhook_events_body_digest", "webhook_events", type_="unique"
    )
    op.drop_column("webhook_events", "body_digest")
    op.alter_column("webhook_events", "repository_id", nullable=False)
