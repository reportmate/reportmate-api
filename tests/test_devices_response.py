"""GET /devices sends every field its handler builds.

The route names a response_model, which drops anything the model does not list.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from dependencies import invalidate_caches
from main import app
from routers import devices

WHEN = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

ROW = (
    1, "UUID-1", "Stored Name", "SERIAL-1", WHEN, WHEN, "active", "Model", "Maker",
    None, "macOS", "15.1.0", True, WHEN, "macOS",
    {"deviceName": "Studio One", "assetTag": "A-1", "serialNumber": "SERIAL-1",
     "location": "Room 1", "department": "Design", "usage": "Shared",
     "catalog": "Staff", "owner": "Someone"},
    {"hostname": "studio-one"},
    "macOS",
)


def get_devices(monkeypatch):
    cursor = MagicMock()
    cursor.fetchone.return_value = (1,)
    cursor.fetchall.return_value = [ROW]
    conn = MagicMock()
    conn.cursor.return_value = cursor
    monkeypatch.setattr(devices, "get_db_connection", lambda: conn)
    monkeypatch.setattr(devices, "fetch_inventory_states", lambda conn: {})
    invalidate_caches()
    try:
        response = TestClient(app).get(
            "/api/v1/devices?includeArchived=true",
            headers={"X-Internal-Secret": "test-internal-secret"},
        )
    finally:
        invalidate_caches()
    assert response.status_code == 200, response.text
    return response.json()


def test_archive_state_and_network_reach_the_client(monkeypatch):
    device = get_devices(monkeypatch)["devices"][0]
    assert device["archived"] is True
    assert device["archivedAt"] == WHEN.isoformat()
    assert device["modules"]["network"] == {"hostname": "studio-one"}


def test_nothing_the_handler_builds_is_dropped(monkeypatch):
    built = {}
    monkeypatch.setattr(devices, "cache_set", lambda name, payload, key: built.update(payload))
    sent = get_devices(monkeypatch)

    def missing(a, b, path=""):
        if isinstance(a, dict):
            for key, value in a.items():
                if key not in b:
                    yield f"{path}{key}"
                else:
                    yield from missing(value, b[key], f"{path}{key}.")
        elif isinstance(a, list):
            for left, right in zip(a, b):
                yield from missing(left, right, path)

    assert built["devices"]
    assert list(missing(built, sent)) == []
