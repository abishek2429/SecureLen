"""Versioned file import edges. Preserve existing unrelated relationships."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "b73e0126ca42"
down_revision = "f6c82112c982"


def upgrade():
    op.create_table(
        "import_graphs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("commit_id", sa.Uuid(), sa.ForeignKey("commits.id"), nullable=False),
        sa.Column("extractor", sa.String(), nullable=False),
        sa.Column("digest", sa.String(), nullable=False),
        sa.Column("parsed", sa.Integer(), nullable=False),
        sa.Column("gaps", JSONB(), nullable=False),
        sa.UniqueConstraint("commit_id", "extractor"),
        sa.UniqueConstraint("commit_id", "id"),
    )
    op.add_column("code_relationships", sa.Column("graph_id", sa.Uuid()))
    op.add_column("code_relationships", sa.Column("source_line", sa.Integer()))
    op.create_foreign_key(
        None,
        "code_relationships",
        "import_graphs",
        ["commit_id", "graph_id"],
        ["commit_id", "id"],
    )
    op.create_check_constraint(
        "import_line",
        "code_relationships",
        "graph_id IS NULL OR (kind='IMPORTS' AND source_line IS NOT NULL AND source_line>0)",
    )


def downgrade():
    op.execute("DELETE FROM code_relationships WHERE graph_id IS NOT NULL")
    op.drop_constraint(
        "fk_code_relationships_commit_id_graph_id",
        "code_relationships",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("ck_code_relationships_import_line"), "code_relationships", type_="check"
    )
    op.drop_column("code_relationships", "source_line")
    op.drop_column("code_relationships", "graph_id")
    op.drop_table("import_graphs")
