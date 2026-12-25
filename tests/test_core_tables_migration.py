"""The core tables migration on a real PostgreSQL.

Runs only when TEST_DATABASE_URL is set. Each test uses a database of its own.
"""

import os
import uuid

import pytest

DATABASE = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE, reason="TEST_DATABASE_URL not set")

CORE = (
    "devices", "events", "applications", "displays", "hardware", "identity", "installs",
    "inventory", "management", "network", "peripherals", "printers", "profiles",
    "security", "system",
)

CATALOG = """
SELECT table_name, column_name, data_type, column_default, is_nullable
  FROM information_schema.columns WHERE table_schema = 'public'
UNION ALL
SELECT tablename, indexname, indexdef, NULL, NULL FROM pg_indexes WHERE schemaname = 'public'
UNION ALL
SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid), NULL, NULL
  FROM pg_constraint WHERE connamespace = 'public'::regnamespace
UNION ALL
SELECT tgrelid::regclass::text, tgname, oid::text, NULL, NULL FROM pg_trigger WHERE NOT tgisinternal
ORDER BY 1, 2, 3
"""


def _connect(url: str):
    import pg8000.dbapi

    from dependencies import _parse_database_url

    conn = pg8000.dbapi.connect(**_parse_database_url(url))
    conn.autocommit = True
    return conn


def _query(url: str, sql: str):
    conn = _connect(url)
    try:
        cursor = conn.cursor()
        cursor.execute(sql)
        return [tuple(row) for row in cursor.fetchall()] if cursor.description else []
    finally:
        conn.close()


@pytest.fixture
def database(monkeypatch):
    name = f"core_tables_{uuid.uuid4().hex[:8]}"
    url = f"{DATABASE.split('?')[0].rsplit('/', 1)[0]}/{name}"
    _query(DATABASE, f"CREATE DATABASE {name}")
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("DB_SSL", "false")
    try:
        yield url
    finally:
        _query(DATABASE, f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


def _upgrade(revision: str) -> None:
    from alembic import command
    from alembic.config import Config

    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = Config(os.path.join(here, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(here, "alembic"))
    command.upgrade(cfg, revision)


def test_empty_database_gets_every_core_table(database):
    _upgrade("head")
    tables = {row[0] for row in _query(database, "SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
    assert set(CORE) <= tables
    _query(database, "INSERT INTO devices (id, device_id, serial_number) VALUES ('S1', 'U1', 'S1')")
    _query(database, "INSERT INTO installs (device_id, data) VALUES ('S1', '{}')")
    assert _query(database, "SELECT munki_errors, cimian_warnings FROM installs") == [(0, 0)]


def test_database_that_already_has_the_tables_is_not_changed(database):
    _upgrade("head")
    # What an operator's own schema may look like: an index gone, another added.
    _query(database, "DROP INDEX idx_hardware_device_id")
    _query(database, "CREATE INDEX idx_own ON devices(model)")
    before = _query(database, CATALOG)
    _query(database, "UPDATE alembic_version SET version_num = '0013'")
    _upgrade("head")
    assert _query(database, CATALOG) == before


def test_only_the_missing_table_is_created(database):
    _upgrade("head")
    _query(database, "DROP TABLE printers")
    _query(database, "UPDATE alembic_version SET version_num = '0013'")
    _upgrade("head")
    assert _query(database, "SELECT to_regclass('printers') IS NOT NULL") == [(True,)]
