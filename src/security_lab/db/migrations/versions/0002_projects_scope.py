"""Proyectos, entornos y alcance autorizado.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False, unique=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("owner", sa.String(100), nullable=False),
        sa.Column("archived", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
    )
    op.create_table(
        "environments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.UniqueConstraint("project_id", "name"),
    )
    op.create_index("ix_environments_project_id", "environments", ["project_id"])
    op.create_table(
        "scope_change_requests",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("environment_id", sa.Integer(), sa.ForeignKey("environments.id")),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("test_types", sa.JSON(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("requested_by", sa.String(100), nullable=False),
        sa.Column("requested_by_kind", sa.String(20), nullable=False),
        sa.Column("requested_at", sa.String(40), nullable=False),
        sa.Column("decided_by", sa.String(100)),
        sa.Column("decided_at", sa.String(40)),
        sa.Column("decision_note", sa.Text(), nullable=False),
        sa.Column("authorization_ref", sa.Text(), nullable=False),
    )
    op.create_index("ix_scope_change_requests_project_id", "scope_change_requests", ["project_id"])
    op.create_index("ix_scope_change_requests_status", "scope_change_requests", ["status"])
    op.create_table(
        "scope_entries",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("environment_id", sa.Integer(), sa.ForeignKey("environments.id")),
        sa.Column(
            "request_id",
            sa.Integer(),
            sa.ForeignKey("scope_change_requests.id"),
            nullable=False,
            unique=True,
        ),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("test_types", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("approved_by", sa.String(100), nullable=False),
        sa.Column("approved_at", sa.String(40), nullable=False),
        sa.Column("revoked_by", sa.String(100)),
        sa.Column("revoked_at", sa.String(40)),
    )
    op.create_index("ix_scope_entries_project_id", "scope_entries", ["project_id"])
    op.create_index("ix_scope_entries_status", "scope_entries", ["status"])
    # Una entrada de alcance solo puede existir si su solicitud está aprobada.
    op.execute(
        "CREATE TRIGGER scope_entries_require_approval BEFORE INSERT ON scope_entries "
        "WHEN (SELECT status FROM scope_change_requests WHERE id = NEW.request_id) "
        "IS NOT 'approved' "
        "BEGIN SELECT RAISE(ABORT, 'entrada de alcance sin solicitud aprobada'); END;"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS scope_entries_require_approval")
    op.drop_table("scope_entries")
    op.drop_table("scope_change_requests")
    op.drop_table("environments")
    op.drop_table("projects")
