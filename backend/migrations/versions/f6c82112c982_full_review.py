"""Durable assessment review and nullable unreported ratings."""

import sqlalchemy as sa
from alembic import op

revision = "f6c82112c982"
down_revision = "45a122b1bf20"


def upgrade():
    op.add_column("scans", sa.Column("review_due_at", sa.DateTime(timezone=True)))
    op.create_index(None, "scans", ["review_due_at"])
    for column in ("severity", "confidence"):
        op.alter_column("vulnerabilities", column, nullable=True)


def downgrade():
    # PostgreSQL rejects rollback if a rating is unknown. Never fabricate scores.
    for column in ("severity", "confidence"):
        op.alter_column("vulnerabilities", column, nullable=False)
    op.drop_index("ix_scans_review_due_at", table_name="scans")
    op.drop_column("scans", "review_due_at")
