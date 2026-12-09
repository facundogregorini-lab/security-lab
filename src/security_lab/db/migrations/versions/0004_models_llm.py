"""Modelos configurados, llamadas a modelos y caché de respuestas.

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "model_configs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(80), nullable=False, unique=True),
        sa.Column("provider_kind", sa.String(30), nullable=False),
        sa.Column("base_url", sa.String(300), nullable=False),
        sa.Column("trust", sa.String(20), nullable=False),
        sa.Column("weights", sa.String(20), nullable=False),
        sa.Column("model_name", sa.String(200), nullable=False),
        # Solo el NOMBRE de la variable de entorno; nunca el valor de la clave.
        sa.Column("api_key_env", sa.String(64), nullable=True),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("price_in_per_mtok", sa.Float(), nullable=False),
        sa.Column("price_out_per_mtok", sa.Float(), nullable=False),
        sa.Column("allow_source_code", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.Column("updated_at", sa.String(40), nullable=False),
    )
    op.create_table(
        "llm_calls",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "model_config_id", sa.Integer(), sa.ForeignKey("model_configs.id"), nullable=False
        ),
        sa.Column("actor", sa.String(100), nullable=False),
        sa.Column("task", sa.String(60), nullable=False),
        sa.Column("prompt_id", sa.String(60), nullable=False),
        sa.Column("prompt_version", sa.String(30), nullable=False),
        sa.Column("prompt_sha256", sa.String(64), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        sa.Column("provider_kind", sa.String(30), nullable=False),
        sa.Column("trust", sa.String(20), nullable=False),
        sa.Column("model_name", sa.String(200), nullable=False),
        sa.Column("model_reported", sa.String(200), nullable=False),
        sa.Column("params_applied", sa.JSON(), nullable=False),
        sa.Column("cache_hit", sa.Boolean(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("tokens_in", sa.Integer(), nullable=False),
        sa.Column("tokens_out", sa.Integer(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("cost_usd", sa.Float(), nullable=False),
        sa.Column("secrets_redacted", sa.Integer(), nullable=False),
        sa.Column("valid", sa.Boolean(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("response_text", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
    )
    op.create_index("ix_llm_calls_model_config_id", "llm_calls", ["model_config_id"])
    op.create_index("ix_llm_calls_request_sha256", "llm_calls", ["request_sha256"])
    # Las llamadas son la evidencia de las métricas de coste y tiempo: solo anexado.
    op.execute(
        "CREATE TRIGGER llm_calls_no_update BEFORE UPDATE ON llm_calls "
        "BEGIN SELECT RAISE(ABORT, 'llm_calls es de solo anexado'); END;"
    )
    op.execute(
        "CREATE TRIGGER llm_calls_no_delete BEFORE DELETE ON llm_calls "
        "BEGIN SELECT RAISE(ABORT, 'llm_calls es de solo anexado'); END;"
    )
    op.create_table(
        "llm_cache",
        sa.Column("request_sha256", sa.String(64), primary_key=True),
        sa.Column(
            "model_config_id", sa.Integer(), sa.ForeignKey("model_configs.id"), nullable=False
        ),
        sa.Column("response_text", sa.Text(), nullable=False),
        sa.Column("model_reported", sa.String(200), nullable=False),
        sa.Column("tokens_in", sa.Integer(), nullable=False),
        sa.Column("tokens_out", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("llm_cache")
    op.execute("DROP TRIGGER IF EXISTS llm_calls_no_update")
    op.execute("DROP TRIGGER IF EXISTS llm_calls_no_delete")
    op.drop_table("llm_calls")
    op.drop_table("model_configs")
