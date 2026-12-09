"""Importaciones y hallazgos normalizados.

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

IMMUTABLE = (
    "origin",
    "source_tool",
    "scan_id",
    "project_id",
    "fingerprint",
    "dedup_key",
    "rule_id",
)


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("tool", sa.String(30), nullable=False),
        sa.Column("tool_version", sa.String(50), nullable=False),
        sa.Column("format", sa.String(30), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("filename", sa.String(300), nullable=False),
        sa.Column("file_sha256", sa.String(64), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("skipped", sa.Integer(), nullable=False),
        sa.Column("imported_by", sa.String(100), nullable=False),
        sa.Column("imported_at", sa.String(40), nullable=False),
    )
    op.create_index("ix_scans_project_id", "scans", ["project_id"])
    op.create_index("ix_scans_file_sha256", "scans", ["file_sha256"])
    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("origin", sa.String(10), nullable=False),
        sa.Column("source_tool", sa.String(30), nullable=False),
        sa.Column("tool_name", sa.String(60), nullable=False),
        sa.Column("rule_id", sa.String(1000), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("severity_raw", sa.String(60), nullable=False),
        sa.Column("confidence", sa.String(30), nullable=False),
        sa.Column("cwe", sa.JSON(), nullable=False),
        sa.Column("cve", sa.JSON(), nullable=False),
        sa.Column("owasp", sa.JSON(), nullable=False),
        sa.Column("location_kind", sa.String(12), nullable=False),
        sa.Column("file_path", sa.String(1000), nullable=False),
        sa.Column("line_start", sa.Integer()),
        sa.Column("line_end", sa.Integer()),
        sa.Column("package", sa.String(200), nullable=False),
        sa.Column("installed_version", sa.String(100), nullable=False),
        sa.Column("fixed_version", sa.String(200), nullable=False),
        sa.Column("target", sa.String(1000), nullable=False),
        sa.Column("url", sa.String(1000), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("param", sa.String(200), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column("raw", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(32), nullable=False),
        sa.Column("dedup_key", sa.String(32), nullable=False),
        sa.Column("occurrences", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.UniqueConstraint("scan_id", "fingerprint"),
    )
    op.create_index("ix_findings_project_id", "findings", ["project_id"])
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_dedup_key", "findings", ["dedup_key"])
    # Regla de atribución: el origen y la procedencia de un hallazgo no cambian nunca.
    cols = ", ".join(IMMUTABLE)
    checks = " OR ".join(f"NEW.{c} IS NOT OLD.{c}" for c in IMMUTABLE)
    op.execute(
        f"CREATE TRIGGER findings_immutable_origin BEFORE UPDATE OF {cols} ON findings "
        f"WHEN {checks} "
        "BEGIN SELECT RAISE(ABORT, 'el origen de un hallazgo es inmutable'); END;"
    )
    op.execute(
        "CREATE TRIGGER findings_valid_origin BEFORE INSERT ON findings "
        "WHEN NEW.origin NOT IN ('tool', 'ai', 'human') "
        "BEGIN SELECT RAISE(ABORT, 'origen de hallazgo no válido'); END;"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS findings_valid_origin")
    op.execute("DROP TRIGGER IF EXISTS findings_immutable_origin")
    op.drop_table("findings")
    op.drop_table("scans")
