"""The response models in response_schemas.py describe what routes send.

Two promises. Naming a model in ``responses=`` leaves the JSON exactly as it
was. And each model lists what its route sends, so renaming or retyping a field
in one without the other fails here, before a client is generated from it.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import response_schemas
from dependencies import invalidate_caches, verify_authentication
from main import app
from routers import auth_config, events, settings

WHEN = datetime(2026, 1, 2, 3, 4, 5, 123000, tzinfo=timezone.utc)

EVENT_ROWS = [
    (7, "SERIAL-1", "Studio One", "A-1", "warning", "Update pending", WHEN, "macOS"),
    (8, "SERIAL-2", None, None, "info", None, None, None),
]

FAILURE_ROWS = [
    (1, WHEN, "auth", "invalid_passphrase", "bad", 401, "/api/v1/events", "192.0.2.1",
     "agent", "SERIAL-1", "uuid-1", "Studio One", "macOS", "1.0", False),
    (2, None, "validation", "empty_body", None, None, None, None,
     None, None, None, None, None, None, True),
]


class FakeCursor:
    """Answers reads in the order a route makes them."""

    def __init__(self, *answers):
        self.answers = list(answers)

    def execute(self, sql, params=None):
        pass

    def fetchone(self):
        return self.answers.pop(0)

    fetchall = fetchone


def events_answers():
    return [(2,), EVENT_ROWS]


def failures_answers():
    return [(2,), (1, 1, 0), [("empty_body", 3, 2, WHEN), ("rate_limited", 1, 1, None)], FAILURE_ROWS]


CASES = {
    "settings": (
        "/api/v1/settings", settings, response_schemas.SettingsResponse,
        lambda: [({"general": {"fleetName": "Lab"}}, 1, WHEN, "admin@example.com"), (True,), (True,)],
    ),
    "settings-empty": (
        "/api/v1/settings", settings, response_schemas.SettingsResponse,
        lambda: [None, (False,)],
    ),
    "events": ("/api/v1/events", events, response_schemas.EventsResponse, events_answers),
    "failures": ("/api/v1/events/failures", events, response_schemas.IngestFailuresResponse, failures_answers),
    "auth-config": ("/api/v1/auth/config", None, response_schemas.AuthConfigResponse, None),
}


def get(application, url, module, answers, monkeypatch):
    if module is not None:
        conn = MagicMock()
        conn.cursor.return_value = FakeCursor(*answers())
        monkeypatch.setattr(module, "get_db_connection", lambda: conn)
    invalidate_caches()
    try:
        response = TestClient(application).get(url, headers={"X-Internal-Secret": "test-internal-secret"})
    finally:
        invalidate_caches()
    assert response.status_code == 200, response.text
    return response


def route_for(url):
    router = {"/api/v1/settings": settings, "/api/v1/auth/config": auth_config}.get(url, events).router
    path = url.removeprefix("/api/v1")
    return next(r for r in router.routes if r.path == path and "GET" in r.methods)


@pytest.mark.parametrize("name", CASES)
def test_documenting_a_response_leaves_its_json_unchanged(name, monkeypatch):
    url, module, _, answers = CASES[name]
    route = route_for(url)
    assert route.response_model is None

    # The same handler registered the way it was before it had a model.
    before = FastAPI()
    before.add_api_route(url, route.endpoint, methods=["GET"])
    before.dependency_overrides[verify_authentication] = lambda: {"method": "internal_secret"}

    old = get(before, url, module, answers, monkeypatch)
    new = get(app, url, module, answers, monkeypatch)
    assert new.content == old.content


@pytest.mark.parametrize("name", CASES)
def test_the_model_lists_exactly_what_the_route_sends(name, monkeypatch):
    url, module, model, answers = CASES[name]
    body = get(app, url, module, answers, monkeypatch).json()
    # An unlisted or renamed field drops out of the dump; a retyped one changes.
    assert model.model_validate(body, strict=True).model_dump(exclude_unset=True) == body


@pytest.mark.parametrize("name", CASES)
def test_the_spec_publishes_the_model(name):
    url, _, model, _ = CASES[name]
    schema = app.openapi()["paths"][url]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": f"#/components/schemas/{model.__name__}"}


def test_a_renamed_field_is_caught():
    body = {"success": True, "events": [], "total": 0, "totalEvents": 0, "count": 0, "limit": 1, "skip": 0}
    with pytest.raises(ValueError):
        response_schemas.EventsResponse.model_validate(body, strict=True)
