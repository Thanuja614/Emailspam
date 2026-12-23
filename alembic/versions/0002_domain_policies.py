"""Add domain_policies table for sender domain allowlist and blocklist governance.

Revision ID: 0002_domain_policies
Revises: 0001_initial_schema
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0002_domain_policies"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "domain_policies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("policy_type", sa.String(length=20), nullable=False),
        sa.Column("notes", sa.String(length=300), nullable=False),
        sa.Column("created_by", sa.String(length=80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_domain_policies_domain", "domain_policies", ["domain"], unique=True)
    op.create_index("ix_domain_policies_policy_type", "domain_policies", ["policy_type"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_domain_policies_policy_type", table_name="domain_policies")
    op.drop_index("ix_domain_policies_domain", table_name="domain_policies")
    op.drop_table("domain_policies")
