"""Add Organization model and Target.org_id

Revision ID: 0003_organizations
Revises: 0002_criticality_evidence
Create Date: 2026-12-19 19:06:00
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0003_organizations"
down_revision: Union[str, None] = "0002_criticality_evidence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if "organizations" not in tables:
        op.create_table(
            "organizations",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(length=256), nullable=False, unique=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )

    if "targets" in tables:
        cols = {c["name"] for c in inspector.get_columns("targets")}
        if "org_id" not in cols:
            op.add_column("targets", sa.Column("org_id", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("targets", "org_id")
    op.drop_table("organizations")
