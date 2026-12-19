"""Add Asset.criticality and Finding.evidence_bundle

Revision ID: 0002_criticality_evidence
Revises: 0001_baseline
Create Date: 2026-12-19 18:52:00
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0002_criticality_evidence"
down_revision: Union[str, None] = "0001_baseline"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "assets" in inspector.get_table_names():
        asset_cols = {c["name"] for c in inspector.get_columns("assets")}
        if "criticality" not in asset_cols:
            op.add_column("assets", sa.Column("criticality", sa.String(length=32), nullable=True))

    if "findings" in inspector.get_table_names():
        finding_cols = {c["name"] for c in inspector.get_columns("findings")}
        if "evidence_bundle" not in finding_cols:
            op.add_column("findings", sa.Column("evidence_bundle", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "evidence_bundle")
    op.drop_column("assets", "criticality")
