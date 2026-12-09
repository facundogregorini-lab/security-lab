"""Experimentos: verdad de referencia, experimentos, ejecuciones y valoraciones humanas.

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def _no_change(table: str, what: str) -> None:
    op.execute(
        f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} "
        f"BEGIN SELECT RAISE(ABORT, '{what} no se puede modificar'); END;"
    )
    _no_delete(table, what)


def _no_delete(table: str, what: str) -> None:
    op.execute(
        f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
        f"BEGIN SELECT RAISE(ABORT, '{what} no se puede borrar'); END;"
    )


def upgrade() -> None:
    # Modelo exacto que informó el proveedor en cada ejecución de IA.
    with op.batch_alter_table("ai_runs") as batch:
        batch.add_column(
            sa.Column("models_reported", sa.JSON(), nullable=False, server_default="[]")
        )

    op.create_table(
        "ground_truths",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("version", sa.String(50), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("content", sa.JSON(), nullable=False),
        sa.Column("vuln_count", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.UniqueConstraint("project_id", "sha256", name="uq_ground_truth_sha"),
    )
    _no_change("ground_truths", "la verdad de referencia")

    op.create_table(
        "experiments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("mode", sa.String(20), nullable=False),
        sa.Column(
            "model_config_id", sa.Integer(), sa.ForeignKey("model_configs.id"), nullable=True
        ),
        sa.Column("code_root", sa.String(1000), nullable=False),
        sa.Column("scan_ids", sa.JSON(), nullable=False),
        sa.Column("dataset_sha256", sa.String(64), nullable=False),
        sa.Column(
            "ground_truth_id", sa.Integer(), sa.ForeignKey("ground_truths.id"), nullable=False
        ),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.UniqueConstraint("project_id", "name", name="uq_experiment_name"),
    )
    op.create_index("ix_experiments_project_id", "experiments", ["project_id"])
    _no_change("experiments", "las condiciones de un experimento")

    op.create_table(
        "experiment_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("experiment_id", sa.Integer(), sa.ForeignKey("experiments.id"), nullable=False),
        sa.Column("repetition", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("ai_run_id", sa.Integer(), sa.ForeignKey("ai_runs.id"), nullable=True),
        sa.Column("equivalence_key", sa.String(64), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("started_at", sa.String(40), nullable=False),
        sa.Column("finished_at", sa.String(40), nullable=False),
    )
    op.create_index("ix_experiment_runs_experiment_id", "experiment_runs", ["experiment_id"])
    # Una ejecución terminada es un resultado: no cambia ni se borra.
    op.execute(
        "CREATE TRIGGER experiment_runs_frozen BEFORE UPDATE ON experiment_runs "
        "WHEN OLD.status <> 'running' "
        "OR NEW.experiment_id IS NOT OLD.experiment_id "
        "OR NEW.repetition IS NOT OLD.repetition "
        "BEGIN SELECT RAISE(ABORT, 'una ejecución terminada no se puede modificar'); END;"
    )
    _no_delete("experiment_runs", "una ejecución")

    op.create_table(
        "run_ratings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("experiment_runs.id"), nullable=False),
        sa.Column("rater", sa.String(100), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint("score BETWEEN 1 AND 5", name="ck_rating_score"),
    )
    op.create_index("ix_run_ratings_run_id", "run_ratings", ["run_id"])
    _no_change("run_ratings", "una valoración")


def downgrade() -> None:
    for table in ("ground_truths", "experiments", "run_ratings"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
    for table in ("ground_truths", "experiments", "run_ratings", "experiment_runs"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_delete")
    op.execute("DROP TRIGGER IF EXISTS experiment_runs_frozen")
    op.drop_table("run_ratings")
    op.drop_table("experiment_runs")
    op.drop_table("experiments")
    op.drop_table("ground_truths")
    with op.batch_alter_table("ai_runs") as batch:
        batch.drop_column("models_reported")
