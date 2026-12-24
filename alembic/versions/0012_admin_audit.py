"""Record who made each admin write

Archiving, deleting, settings changes and the other admin writes left no durable
record of the person or key behind them. This table holds one row for each,
including the ones refused for lack of rights.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-24
"""

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """CREATE TABLE IF NOT EXISTS admin_audit (
            id BIGSERIAL PRIMARY KEY,
            actor TEXT NOT NULL,
            actor_id TEXT,
            auth_method TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            query TEXT,
            status_code INTEGER NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_admin_audit_created "
        "ON admin_audit (created_at DESC)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS admin_audit")
