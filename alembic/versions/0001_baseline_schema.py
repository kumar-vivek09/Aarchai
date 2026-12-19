"""Baseline schema including correlated_confidence and attack_paths

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-19 13:45:00
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0001_baseline"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "targets" not in existing_tables:
        op.create_table(
            "targets",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("input", sa.String(length=512), nullable=False),
            sa.Column("target_type", sa.String(length=32), nullable=True),
            sa.Column("scope_config", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )

    if "scans" not in existing_tables:
        op.create_table(
            "scans",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("target_id", sa.Integer(), sa.ForeignKey("targets.id")),
            sa.Column("status", sa.String(length=32), nullable=True),
            sa.Column("stages_run", sa.JSON(), nullable=True),
            sa.Column("started_at", sa.DateTime(), nullable=True),
            sa.Column("finished_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )

    if "assets" not in existing_tables:
        op.create_table(
            "assets",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id")),
            sa.Column("asset_type", sa.String(length=32), nullable=True),
            sa.Column("value", sa.String(length=1024), nullable=True),
            sa.Column("port", sa.Integer(), nullable=True),
            sa.Column("protocol", sa.String(length=16), nullable=True),
            sa.Column("service", sa.String(length=128), nullable=True),
            sa.Column("banner", sa.Text(), nullable=True),
            sa.Column("screenshot_path", sa.String(length=512), nullable=True),
            sa.Column("tech_stack", sa.JSON(), nullable=True),
            sa.Column("source_tool", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )

    if "findings" not in existing_tables:
        op.create_table(
            "findings",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id")),
            sa.Column("tool", sa.String(length=64), nullable=True),
            sa.Column("finding_type", sa.String(length=64), nullable=True),
            sa.Column("title", sa.String(length=512), nullable=True),
            sa.Column("severity", sa.String(length=32), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("host", sa.String(length=256), nullable=True),
            sa.Column("port", sa.Integer(), nullable=True),
            sa.Column("url", sa.String(length=1024), nullable=True),
            sa.Column("cve_ids", sa.JSON(), nullable=True),
            sa.Column("cvss_score", sa.Float(), nullable=True),
            sa.Column("epss_score", sa.Float(), nullable=True),
            sa.Column("mitre_tactics", sa.JSON(), nullable=True),
            sa.Column("raw_output", sa.Text(), nullable=True),
            sa.Column("fingerprint_hash", sa.String(length=64), index=True),
            sa.Column("remediation", sa.Text(), nullable=True),
            sa.Column("references", sa.JSON(), nullable=True),
            sa.Column("confidence_score", sa.Integer(), nullable=True),
            sa.Column("correlated_confidence", sa.Integer(), nullable=True),
            sa.Column("triage_status", sa.String(length=32), nullable=True),
            sa.Column("is_suppressed", sa.Boolean(), nullable=True),
            sa.Column("exploit_available", sa.Boolean(), nullable=True),
            sa.Column("exploit_links", sa.JSON(), nullable=True),
            sa.Column("in_cisa_kev", sa.Boolean(), nullable=True),
            sa.Column("metasploit_module", sa.String(length=256), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )
    else:
        finding_cols = {c["name"] for c in inspector.get_columns("findings")}
        if "correlated_confidence" not in finding_cols:
            op.add_column("findings", sa.Column("correlated_confidence", sa.Integer(), nullable=True))

    if "scan_snapshots" not in existing_tables:
        op.create_table(
            "scan_snapshots",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id")),
            sa.Column("snapshot_json", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )

    if "suppression_rules" not in existing_tables:
        op.create_table(
            "suppression_rules",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("tool", sa.String(length=64), nullable=True),
            sa.Column("finding_type", sa.String(length=64), nullable=True),
            sa.Column("title_pattern", sa.String(length=256), nullable=True),
            sa.Column("reason", sa.String(length=256), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )

    if "attack_paths" not in existing_tables:
        op.create_table(
            "attack_paths",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id")),
            sa.Column("path_id", sa.String(length=64), nullable=True),
            sa.Column("entry_node", sa.String(length=256), nullable=True),
            sa.Column("target_node", sa.String(length=256), nullable=True),
            sa.Column("likelihood", sa.String(length=64), nullable=True),
            sa.Column("severity", sa.String(length=32), nullable=True),
            sa.Column("techniques", sa.JSON(), nullable=True),
            sa.Column("chain_json", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )


def downgrade() -> None:
    op.drop_table("attack_paths")
    op.drop_table("suppression_rules")
    op.drop_table("scan_snapshots")
    op.drop_table("findings")
    op.drop_table("assets")
    op.drop_table("scans")
    op.drop_table("targets")
