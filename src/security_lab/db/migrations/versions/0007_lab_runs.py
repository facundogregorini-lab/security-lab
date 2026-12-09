"""Laboratorio: historial de acciones ejecutadas (comando exacto, duración, resultado).

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "lab_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=True),
        sa.Column("action", sa.String(20), nullable=False),
        sa.Column("target", sa.String(1000), nullable=False),
        sa.Column("scope_entry_id", sa.Integer(), nullable=True),
        sa.Column("argv", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("duration_s", sa.Float(), nullable=False),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id"), nullable=True),
        sa.Column("output", sa.Text(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("started_by", sa.String(100), nullable=False),
        sa.Column("started_at", sa.String(40), nullable=False),
        sa.Column("finished_at", sa.String(40), nullable=False),
    )
    op.create_index("ix_lab_runs_project_id", "lab_runs", ["project_id"])
    op.create_index("ix_lab_runs_scan_id", "lab_runs", ["scan_id"])
    # Lo ejecutado no se reescribe: solo se completa una acción en curso.
    op.execute(
        "CREATE TRIGGER lab_runs_frozen BEFORE UPDATE ON lab_runs "
        "WHEN OLD.status <> 'running' OR NEW.argv IS NOT OLD.argv "
        "OR NEW.action IS NOT OLD.action OR NEW.target IS NOT OLD.target "
        "BEGIN SELECT RAISE(ABORT, 'una acción del laboratorio no se puede modificar'); END;"
    )
    op.execute(
        "CREATE TRIGGER lab_runs_no_delete BEFORE DELETE ON lab_runs "
        "BEGIN SELECT RAISE(ABORT, 'el historial del laboratorio no se borra'); END;"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS lab_runs_frozen")
    op.execute("DROP TRIGGER IF EXISTS lab_runs_no_delete")
    op.drop_table("lab_runs")
