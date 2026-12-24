"""general.showInstalls: when readers show the Installs section."""

import json
import os
from unittest.mock import MagicMock
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from dependencies import invalidate_caches, load_sql
from main import app
from routers import settings

URL = "/api/v1/settings"
HEADERS = {"X-Internal-Secret": "test-internal-secret"}
client = TestClient(app)


class FakeCursor:
    """Answers the three reads of GET /settings: document, installs table, installs data."""

    def __init__(self, document, reported):
        row = (document, 1, None, None) if document is not None else None
        self.rows = [row, (True,), (reported,)]

    def execute(self, sql, params=None):
        pass

    def fetchone(self):
        return self.rows.pop(0)


def installs(monkeypatch, document, reported):
    conn = MagicMock()
    conn.cursor.return_value = FakeCursor(document, reported)
    monkeypatch.setattr(settings, "get_db_connection", lambda: conn)
    invalidate_caches()
    try:
        resp = client.get(URL, headers=HEADERS)
    finally:
        invalidate_caches()
    assert resp.status_code == 200, resp.text
    return resp.json()["installs"]


@pytest.mark.parametrize(
    "setting, reported, show",
    [
        ("auto", True, True),
        ("auto", False, False),
        ("on", False, True),
        ("off", True, False),
    ],
)
def test_the_setting_decides_whether_installs_shows(monkeypatch, setting, reported, show):
    result = installs(monkeypatch, {"general": {"showInstalls": setting}}, reported)
    assert result == {"setting": setting, "hasData": reported, "show": show}


@pytest.mark.parametrize("document", [None, {}, {"general": None}, {"general": {"showInstalls": "x"}}])
def test_without_a_setting_it_is_auto(monkeypatch, document):
    assert installs(monkeypatch, document, False) == {"setting": "auto", "hasData": False, "show": False}


def test_installs_stays_visible_when_the_check_fails():
    cursor = MagicMock()
    cursor.execute.side_effect = RuntimeError("statement timeout")
    assert settings._installs_reported(cursor) is None
    assert settings._installs_visibility(None, None)["show"] is True


def test_a_new_database_without_an_installs_table_has_no_data():
    cursor = MagicMock()
    cursor.fetchone.return_value = (False,)
    assert settings._installs_reported(cursor) is False


def test_an_unknown_value_is_refused():
    resp = client.put(URL, headers=HEADERS, json={"general": {"showInstalls": "sometimes"}})
    assert resp.status_code == 422
    assert "showInstalls" in resp.text


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="PostgreSQL test URL required")
@pytest.mark.parametrize(
    "data, archived, expected",
    [
        ({"munki": {"isInstalled": True}}, False, True),
        ({"cimian": {"isInstalled": True}}, None, True),
        ({"munki": {"isInstalled": True}}, True, False),
        ({"munki": {"isInstalled": False}, "cimian": None}, False, False),
        ({}, False, False),
    ],
)
def test_the_query_finds_munki_or_cimian_on_a_computer_in_use(data, archived, expected):
    import pg8000

    url = urlparse(os.environ["TEST_DATABASE_URL"])
    conn = pg8000.connect(
        host=url.hostname,
        port=url.port or 5432,
        user=url.username,
        password=url.password,
        database=url.path.lstrip("/"),
    )
    try:
        cursor = conn.cursor()
        # Temporary tables hide the real ones for this connection only.
        cursor.execute("CREATE TEMP TABLE devices (id TEXT, archived BOOLEAN)")
        cursor.execute("CREATE TEMP TABLE installs (device_id TEXT, data JSONB)")
        cursor.execute("INSERT INTO devices VALUES ('A', %s)", (archived,))
        cursor.execute("INSERT INTO installs VALUES ('A', %s::jsonb)", (json.dumps(data),))
        cursor.execute(load_sql("settings/installs_reported"))
        assert cursor.fetchone()[0] is expected
    finally:
        conn.close()
