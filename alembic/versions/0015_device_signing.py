"""Signed reports: keys, their approval, signing history and used nonces

Extends the two tables 0013 created, which nothing has written to, and adds the
table of nonces that stops a signed report being accepted twice. All stay empty
unless DEVICE_CREDENTIALS is turned on.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-24
"""

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

_CREDENTIAL_COLUMNS = (
    ("kind", "TEXT NOT NULL DEFAULT 'key'"),
    ("public_key", "TEXT"),
    ("identity", "TEXT"),
    ("issuer", "TEXT"),
    ("status", "TEXT NOT NULL DEFAULT 'pending'"),
    ("approved_at", "TIMESTAMPTZ"),
    ("approved_by", "TEXT"),
    ("cert_serial", "TEXT"),
    ("cert_ca", "TEXT"),
    # The key whose word this one was trusted on; revoking that one revokes this.
    ("endorsed_by", "TEXT"),
)
_STATE_COLUMNS = (
    ("signing_since", "TIMESTAMPTZ"),
    ("last_signed_at", "TIMESTAMPTZ"),
    ("last_problem", "TEXT"),
    ("last_problem_at", "TIMESTAMPTZ"),
)


def upgrade() -> None:
    for name, definition in _CREDENTIAL_COLUMNS:
        op.execute(f"ALTER TABLE device_credentials ADD COLUMN IF NOT EXISTS {name} {definition}")
    for name, definition in _STATE_COLUMNS:
        op.execute(f"ALTER TABLE device_auth_state ADD COLUMN IF NOT EXISTS {name} {definition}")
    op.execute(
        """CREATE TABLE IF NOT EXISTS device_nonces (
            nonce TEXT PRIMARY KEY,
            seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_device_nonces_seen_at ON device_nonces (seen_at)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS device_nonces")
    for name, _ in _STATE_COLUMNS:
        op.execute(f"ALTER TABLE device_auth_state DROP COLUMN IF EXISTS {name}")
    for name, _ in _CREDENTIAL_COLUMNS:
        op.execute(f"ALTER TABLE device_credentials DROP COLUMN IF EXISTS {name}")
