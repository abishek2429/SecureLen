"""Extend remediations with occurrence/commit lineage, priority and advisory ID."""

import sqlalchemy as sa
from alembic import op

revision = "d9a73b1c4e20"
down_revision = "c8f412e9a301"


def upgrade():
    op.add_column("remediations", sa.Column("occurrence_id", sa.Uuid()))
    op.add_column("remediations", sa.Column("scan_id", sa.Uuid()))
    op.add_column("remediations", sa.Column("commit_id", sa.Uuid()))
    op.add_column("remediations", sa.Column("owner_id", sa.Uuid()))
    op.add_column("remediations", sa.Column("priority", sa.String()))
    op.add_column("remediations", sa.Column("advisory_id", sa.String()))
    op.add_column(
        "remediations",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_foreign_key(
        None,
        "remediations",
        "vulnerability_occurrences",
        ["occurrence_id"],
        ["id"],
    )
    op.create_foreign_key(None, "remediations", "scans", ["scan_id"], ["id"])
    op.create_foreign_key(None, "remediations", "commits", ["commit_id"], ["id"])
    op.create_foreign_key(None, "remediations", "users", ["owner_id"], ["id"])
    op.create_index(None, "remediations", ["occurrence_id"])
    op.create_check_constraint(
        "priority",
        "remediations",
        "priority IS NULL OR priority IN ('P1','P2','P3','P4')",
    )


def downgrade():
    if op.get_bind().scalar(
        sa.text(
            "SELECT EXISTS (SELECT FROM remediations WHERE occurrence_id IS NOT NULL OR priority IS NOT NULL OR advisory_id IS NOT NULL)"
        )
    ):
        raise RuntimeError("Archive linked remediation records before rollback")
    op.drop_constraint(op.f("ck_remediations_priority"), "remediations", type_="check")
    op.drop_index("ix_remediations_occurrence_id", table_name="remediations")
    op.drop_constraint("fk_remediations_owner_id", "remediations", type_="foreignkey")
    op.drop_constraint("fk_remediations_commit_id", "remediations", type_="foreignkey")
    op.drop_constraint("fk_remediations_scan_id", "remediations", type_="foreignkey")
    op.drop_constraint(
        "fk_remediations_occurrence_id", "remediations", type_="foreignkey"
    )
    op.drop_column("remediations", "updated_at")
    op.drop_column("remediations", "advisory_id")
    op.drop_column("remediations", "priority")
    op.drop_column("remediations", "owner_id")
    op.drop_column("remediations", "commit_id")
    op.drop_column("remediations", "scan_id")
    op.drop_column("remediations", "occurrence_id")
