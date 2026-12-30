"""Allow an explicit expiration on a per-client API key.

Revision ID: 0016
Revises: 0015
"""

from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ")


def downgrade() -> None:
    # Older code cannot enforce the deadline. Revoke expiring keys before
    # dropping the column so a rollback cannot make them valid indefinitely.
    op.execute("UPDATE api_keys SET active = FALSE WHERE expires_at IS NOT NULL AND active")
    op.execute("ALTER TABLE api_keys DROP COLUMN expires_at")
