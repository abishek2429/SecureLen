"""GitHub links and observed branch heads."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "b341afe61d25"
down_revision = "96db12ab3100"
old = ("PENDING", "CONNECTED", "DISCONNECTED", "ERROR")
states = (*old, "ACCESS_REVOKED", "INSTALLATION_SUSPENDED", "REPOSITORY_UNAVAILABLE")


def lifecycle(values):
    op.drop_constraint(
        op.f("ck_repositories_connection"), "repositories", type_="check"
    )
    op.alter_column("repositories", "status", type_=sa.String(max(map(len, values))))
    op.create_check_constraint(
        "connection", "repositories", sa.column("status").in_(values)
    )


def upgrade():
    op.create_table(
        "github_identities",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False, unique=True
        ),
        sa.Column("github_id", sa.BigInteger(), nullable=False, unique=True),
        sa.Column("credentials", sa.LargeBinary(), nullable=False),
    )
    lifecycle(states)
    op.drop_constraint("uq_repositories_provider_github_repository_id", "repositories")
    op.create_unique_constraint(
        None, "repositories", ["project_id", "provider", "github_repository_id"]
    )
    op.add_column(
        "repositories",
        sa.Column(
            "github_identity_id", sa.Uuid(), sa.ForeignKey("github_identities.id")
        ),
    )
    for name in ("installation_id", "github_owner_id"):
        op.add_column("repositories", sa.Column(name, sa.BigInteger()))
    op.add_column("repositories", sa.Column("github_metadata", JSONB()))
    for name in ("connected_at", "verified_at", "disconnected_at"):
        op.add_column("repositories", sa.Column(name, sa.DateTime(timezone=True)))
    op.add_column(
        "repositories",
        sa.Column(
            "awaiting_initial_assessment",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
    )
    op.add_column("repository_branches", sa.Column("observed_sha", sa.String()))
    for name in ("monitoring", "missing"):
        op.add_column(
            "repository_branches",
            sa.Column(name, sa.Boolean(), nullable=False, server_default="false"),
        )


def downgrade():
    for name in ("monitoring", "missing", "observed_sha"):
        op.drop_column("repository_branches", name)
    for name in (
        "github_identity_id",
        "installation_id",
        "github_owner_id",
        "github_metadata",
        "connected_at",
        "verified_at",
        "disconnected_at",
        "awaiting_initial_assessment",
    ):
        op.drop_column("repositories", name)
    op.drop_constraint(
        "uq_repositories_project_id_provider_github_repository_id", "repositories"
    )
    op.create_unique_constraint(
        None, "repositories", ["provider", "github_repository_id"]
    )
    lifecycle(old)
    op.drop_table("github_identities")
