"""Alembic migration tests.

The offline-render test always runs (no database). The apply tests need a real
Postgres and run only when TEST_DATABASE_URL is set; otherwise they skip.
"""

import os

import pytest


def test_baseline_renders_offline():
    # `alembic upgrade --sql` renders the migration to SQL without a database,
    # which proves the revision imports and its DDL is syntactically emit-able.
    import io
    from contextlib import redirect_stdout

    from alembic import command
    from alembic.config import Config

    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = Config(os.path.join(here, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(here, "alembic"))

    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(cfg, "head", sql=True)
    sql = buf.getvalue()
    assert "usage_history" in sql
    assert "api_keys" in sql
    assert "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ" in sql
    assert "idempotency_keys" in sql
    assert "device_ingest_state" in sql
    assert "last_accepted_at" in sql
    assert "device_inventory_state" in sql
    assert "admin_audit" in sql
    # 0008 drops the module GIN indexes the baseline created; both sides must
    # render so the drop is versioned and reversible rather than ad hoc.
    assert "CREATE INDEX IF NOT EXISTS idx_applications_data_gin" in sql
    assert "DROP INDEX IF EXISTS idx_applications_data_gin" in sql
    assert "DROP INDEX IF EXISTS idx_printers_data_gin" in sql


_TEST_DB = os.getenv("TEST_DATABASE_URL")
integration = pytest.mark.skipif(
    not _TEST_DB, reason="TEST_DATABASE_URL not set; skipping live-DB migration tests"
)


@pytest.fixture
def migrated(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", _TEST_DB)
    monkeypatch.setenv("DB_SSL", "false")
    yield


@integration
def test_upgrade_creates_app_tables_and_stamps_version(migrated):
    import pg8000

    from migrations import run_migrations

    run_migrations()
    run_migrations()  # idempotent — must not raise

    # Connect and assert the expected objects exist.
    from urllib.parse import urlparse

    u = urlparse(_TEST_DB)
    conn = pg8000.connect(
        host=u.hostname,
        port=u.port or 5432,
        database=u.path.lstrip("/"),
        user=u.username,
        password=u.password,
    )
    cur = conn.cursor()
    cur.execute("SELECT version_num FROM alembic_version")
    # Resolve head from the script directory rather than naming a revision.
    # This assertion said "0001" long after 0002 and 0003 were added: it never
    # ran in CI (no database, so it skipped and reported as passing), so
    # nothing forced it to keep up. Deriving head means adding a migration
    # cannot silently stale it out again.
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = Config(os.path.join(here, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(here, "alembic"))
    expected_head = ScriptDirectory.from_config(cfg).get_current_head()
    assert cur.fetchone()[0] == expected_head
    cur.execute(
        "SELECT count(*) FROM information_schema.tables "
        "WHERE table_name IN ('usage_history','api_keys','api_key_audit',"
        "'app_settings','idempotency_keys','device_ingest_state')"
    )
    assert cur.fetchone()[0] == 6
    cur.close()
    conn.close()


@integration
def test_api_key_lookup_respects_expiry(migrated, monkeypatch):
    from uuid import uuid4

    from dependencies import get_api_key_record, get_db_connection
    from migrations import run_migrations

    monkeypatch.setattr("dependencies.DATABASE_URL", _TEST_DB)
    run_migrations()
    prefix = f"expiry-test-{uuid4()}"
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """INSERT INTO api_keys (id, client_id, key_hash, expires_at)
            VALUES (%s, 'legacy', 'fixture', NULL),
                   (%s, 'valid', 'fixture', NOW() + INTERVAL '1 day'),
                   (%s, 'expired', 'fixture', NOW() - INTERVAL '1 day')""",
            (prefix + "-legacy", prefix + "-valid", prefix + "-expired"),
        )
        conn.commit()

        assert get_api_key_record(prefix + "-legacy")["client_id"] == "legacy"
        assert get_api_key_record(prefix + "-valid")["client_id"] == "valid"
        assert get_api_key_record(prefix + "-expired") is None
    finally:
        cursor.execute("DELETE FROM api_keys WHERE id IN (%s, %s, %s)",
                       (prefix + "-legacy", prefix + "-valid", prefix + "-expired"))
        conn.commit()
        conn.close()
