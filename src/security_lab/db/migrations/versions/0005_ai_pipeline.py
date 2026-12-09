"""Pipeline de IA: ejecuciones y sugerencias pendientes de revisión humana.

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

# Lo que el modelo produjo y su atribución no pueden cambiar después: solo la decisión humana.
IMMUTABLE = (
    "run_id",
    "project_id",
    "kind",
    "finding_id",
    "llm_call_id",
    "payload",
    "attribution",
    "matched_finding_id",
    "created_at",
)


def upgrade() -> None:
    op.create_table(
        "ai_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("mode", sa.String(20), nullable=False),
        sa.Column("tasks", sa.JSON(), nullable=False),
        sa.Column(
            "model_config_id", sa.Integer(), sa.ForeignKey("model_configs.id"), nullable=False
        ),
        sa.Column("model_snapshot", sa.JSON(), nullable=False),
        sa.Column("prompts", sa.JSON(), nullable=False),
        sa.Column("code_root", sa.String(1000), nullable=False),
        sa.Column("code_tree_sha256", sa.String(64), nullable=False),
        sa.Column("code_files", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("calls", sa.Integer(), nullable=False),
        sa.Column("failed_calls", sa.Integer(), nullable=False),
        sa.Column("tokens_in", sa.Integer(), nullable=False),
        sa.Column("tokens_out", sa.Integer(), nullable=False),
        sa.Column("cost_usd", sa.Float(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("secrets_redacted", sa.Integer(), nullable=False),
        sa.Column("suggestions", sa.Integer(), nullable=False),
        sa.Column("discarded", sa.Integer(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("started_at", sa.String(40), nullable=False),
        sa.Column("finished_at", sa.String(40), nullable=False),
    )
    op.create_index("ix_ai_runs_project_id", "ai_runs", ["project_id"])
    op.create_table(
        "ai_suggestions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("ai_runs.id"), nullable=False),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("finding_id", sa.Integer(), sa.ForeignKey("findings.id"), nullable=True),
        sa.Column("llm_call_id", sa.Integer(), sa.ForeignKey("llm_calls.id"), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("attribution", sa.String(20), nullable=False),
        sa.Column("matched_finding_id", sa.Integer(), sa.ForeignKey("findings.id"), nullable=True),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("created_finding_id", sa.Integer(), sa.ForeignKey("findings.id"), nullable=True),
        sa.Column("reviewed_by", sa.String(100), nullable=False),
        sa.Column("reviewed_at", sa.String(40), nullable=False),
        sa.Column("review_note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
    )
    op.create_index("ix_ai_suggestions_run_id", "ai_suggestions", ["run_id"])
    op.create_index("ix_ai_suggestions_project_status", "ai_suggestions", ["project_id", "status"])
    op.create_index("ix_ai_suggestions_finding_id", "ai_suggestions", ["finding_id"])
    changed = " OR ".join(f"NEW.{c} IS NOT OLD.{c}" for c in IMMUTABLE)
    op.execute(
        "CREATE TRIGGER ai_suggestions_immutable BEFORE UPDATE ON ai_suggestions "
        f"WHEN {changed} "
        "BEGIN SELECT RAISE(ABORT, 'el contenido de una sugerencia no puede cambiar'); END;"
    )
    # Una decisión humana es definitiva: solo se decide sobre sugerencias abiertas.
    op.execute(
        "CREATE TRIGGER ai_suggestions_single_decision BEFORE UPDATE OF status ON ai_suggestions "
        "WHEN OLD.status NOT IN ('pending', 'needs_human') "
        "OR NEW.status NOT IN ('accepted', 'rejected') "
        "BEGIN SELECT RAISE(ABORT, 'la sugerencia ya fue revisada'); END;"
    )
    op.execute(
        "CREATE TRIGGER ai_suggestions_no_delete BEFORE DELETE ON ai_suggestions "
        "BEGIN SELECT RAISE(ABORT, 'las sugerencias no se borran'); END;"
    )


def downgrade() -> None:
    for t in (
        "ai_suggestions_immutable",
        "ai_suggestions_single_decision",
        "ai_suggestions_no_delete",
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {t}")
    op.drop_table("ai_suggestions")
    op.drop_table("ai_runs")
