"""Per-device credentials and how each device last authenticated

device_credentials binds a certificate fingerprint to the serial number it was
first accepted for, and holds revocations. device_auth_state records how each
device's last accepted report authenticated, which is what says who still
relies on the shared passphrase. Both stay empty unless DEVICE_CREDENTIALS is
turned on.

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
        """CREATE TABLE IF NOT EXISTS device_credentials (
            fingerprint TEXT PRIMARY KEY,
            serial_number TEXT NOT NULL,
            subject TEXT,
            expires_at TIMESTAMPTZ,
            first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            revoked_at TIMESTAMPTZ,
            revoked_reason TEXT
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_device_credentials_serial "
        "ON device_credentials (serial_number)"
    )
    op.execute(
        """CREATE TABLE IF NOT EXISTS device_auth_state (
            serial_number TEXT PRIMARY KEY,
            last_method TEXT NOT NULL,
            last_seen_at TIMESTAMPTZ NOT NULL
        )"""
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS device_auth_state")
    op.execute("DROP TABLE IF EXISTS device_credentials")
