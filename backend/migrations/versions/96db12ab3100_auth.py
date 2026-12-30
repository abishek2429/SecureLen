"""Local credentials, revocable sessions and archival."""

import sqlalchemy as sa
from alembic import op

revision = "96db12ab3100"
down_revision = "55ee9dfb2a4c"


def upgrade():
    op.add_column("users", sa.Column("password_hash", sa.String()))
    op.create_index(
        "uq_users_normalized_email", "users", [sa.text("lower(email)")], unique=True
    )
    op.add_column("projects", sa.Column("description", sa.String()))
    op.add_column("projects", sa.Column("archived_at", sa.DateTime(timezone=True)))
    op.create_table(
        "auth_sessions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False, index=True
        ),
        sa.Column("access_digest", sa.String(), nullable=False, unique=True),
        sa.Column("refresh_digest", sa.String(), nullable=False, unique=True),
        sa.Column("access_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )


def downgrade():
    op.drop_table("auth_sessions")
    op.drop_column("projects", "archived_at")
    op.drop_column("projects", "description")
    op.drop_index("uq_users_normalized_email", table_name="users")
    op.drop_column("users", "password_hash")
