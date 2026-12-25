"""Create the core tables: devices, events and one table per collection module

These tables used to come only from SQL files that had to be run by hand before
the API could accept a check-in. A table that is missing is now created here,
with its indexes and its ``updated_at`` trigger, including the objects earlier
revisions skipped because the table did not exist yet.

A table that already exists is left exactly as it is: every statement for a
table runs only when that table is absent, so this changes nothing on a database
that already has the schema.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-24
"""

from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


_DEVICES = [
    """CREATE TABLE devices (
        id VARCHAR(255) PRIMARY KEY,
        device_id VARCHAR(255) UNIQUE NOT NULL,
        name VARCHAR(500),
        serial_number VARCHAR(100) UNIQUE NOT NULL,
        hostname VARCHAR(255),
        model VARCHAR(500),
        manufacturer VARCHAR(500),
        os VARCHAR(255),
        os_name VARCHAR(100),
        os_version VARCHAR(100),
        processor VARCHAR(500),
        memory VARCHAR(100),
        storage VARCHAR(100),
        graphics VARCHAR(500),
        architecture VARCHAR(50),
        last_seen TIMESTAMP WITH TIME ZONE,
        status VARCHAR(50) DEFAULT 'online',
        ip_address_v4 VARCHAR(45),
        ip_address_v6 VARCHAR(45),
        mac_address_primary VARCHAR(17),
        uptime VARCHAR(100),
        client_version VARCHAR(50),
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        platform VARCHAR(50),
        archived BOOLEAN NOT NULL DEFAULT FALSE,
        archived_at TIMESTAMPTZ,
        CONSTRAINT unique_serial_device_pair UNIQUE (serial_number, device_id)
    )""",
    "COMMENT ON COLUMN devices.platform IS 'Operating system platform (Windows, macOS) reported by the client'",
    "COMMENT ON COLUMN devices.archived IS 'Soft deletion flag - when TRUE, device is hidden from default views but data remains in database'",
    "COMMENT ON COLUMN devices.archived_at IS 'Timestamp when device was archived'",
    "CREATE INDEX idx_devices_last_seen ON devices(last_seen)",
    "CREATE INDEX idx_devices_status ON devices(status)",
    "CREATE INDEX idx_devices_platform ON devices(platform)",
    "CREATE INDEX idx_devices_archived_status ON devices(archived, status)",
    "CREATE INDEX idx_devices_serial ON devices(serial_number)",
    "CREATE INDEX idx_devices_archived ON devices(archived)",
]

_EVENTS = [
    """CREATE TABLE events (
        id SERIAL PRIMARY KEY,
        device_id VARCHAR(255) NOT NULL,
        event_type VARCHAR(20) NOT NULL CHECK (event_type IN ('success', 'warning', 'error', 'info', 'system')),
        module_id VARCHAR(50),
        message TEXT,
        details JSONB,
        timestamp TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX idx_events_event_type ON events(event_type)",
    "CREATE INDEX idx_events_timestamp ON events(timestamp)",
    "CREATE INDEX idx_events_timestamp_desc ON events(timestamp DESC)",
    "CREATE INDEX idx_events_device_id ON events(device_id)",
    "CREATE INDEX idx_events_type_timestamp_desc ON events(event_type, timestamp DESC)",
    "CREATE INDEX idx_events_device_module ON events(device_id, module_id) WHERE module_id IS NOT NULL",
]

# Module table -> (has a device_id index, has a (device_id, updated_at) index).
_MODULES = {
    "applications": (True, True),
    "displays": (False, False),
    "hardware": (True, True),
    "identity": (True, False),
    "installs": (True, True),
    "inventory": (True, True),
    "management": (True, True),
    "network": (True, True),
    "peripherals": (True, False),
    "printers": (False, False),
    "profiles": (True, True),
    "security": (True, True),
    "system": (True, True),
}


def _module(table: str, device_index: bool, updated_index: bool) -> list[str]:
    statements = [
        f"""CREATE TABLE {table} (
            id SERIAL PRIMARY KEY,
            device_id VARCHAR(255) NOT NULL,
            data JSONB NOT NULL,
            collected_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
            FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
            CONSTRAINT unique_{table}_per_device UNIQUE(device_id)
        )"""
    ]
    if table == "installs":
        statements += [
            f"ALTER TABLE installs ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0"
            for column in ("cimian_errors", "cimian_warnings", "munki_errors", "munki_warnings")
        ]
    if device_index:
        statements.append(f"CREATE INDEX idx_{table}_device_id ON {table}(device_id)")
    if updated_index:
        statements.append(
            f"CREATE INDEX idx_{table}_device_updated ON {table}(device_id, updated_at DESC)"
        )
    return statements


_TOUCH_FUNCTION = """DO $do$ BEGIN
IF to_regprocedure('update_updated_at_column()') IS NULL THEN
    CREATE FUNCTION update_updated_at_column() RETURNS TRIGGER AS $fn$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$fn$ LANGUAGE plpgsql;
END IF;
END $do$"""


def _if_absent(table: str, statements: list[str], touched: bool) -> str:
    """One block that runs the statements only when the table does not exist."""
    if touched:
        statements = statements + [
            f"CREATE TRIGGER update_{table}_updated_at BEFORE UPDATE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()"
        ]
    body = ";\n".join(statements)
    return f"DO $do$ BEGIN\nIF to_regclass('{table}') IS NULL THEN\n{body};\nEND IF;\nEND $do$"


def upgrade() -> None:
    op.execute(_TOUCH_FUNCTION)
    # devices first: every other table references it.
    op.execute(_if_absent("devices", _DEVICES, touched=True))
    op.execute(_if_absent("events", _EVENTS, touched=False))
    for table, (device_index, updated_index) in _MODULES.items():
        op.execute(_if_absent(table, _module(table, device_index, updated_index), touched=True))


def downgrade() -> None:
    # These tables hold the fleet's data and predate this revision on most
    # databases, so a downgrade leaves them.
    pass
