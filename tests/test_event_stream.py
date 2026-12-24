"""The change stream: who may open it, what it sends, and how it ends."""

import asyncio

import pytest
from fastapi.testclient import TestClient

import dependencies
import event_stream
from main import app

PATH = "/api/v1/events/stream"
WEB = {"X-Internal-Secret": "test-internal-secret"}


@pytest.fixture
def api(monkeypatch):
    # No "with": the lifespan, and so the database listener, does not run.
    monkeypatch.setattr(dependencies, "DISABLE_AUTH", False)
    monkeypatch.setattr(event_stream, "ENABLED", True)
    hub = event_stream.Hub()
    hub.listening = True
    monkeypatch.setattr(event_stream, "hub", hub)
    # A stream that ends by itself, so the test client can read it to the end.
    monkeypatch.setattr(event_stream, "MAX_SECONDS", 0.3)
    monkeypatch.setattr(event_stream, "HEARTBEAT_SECONDS", 0.1)
    return TestClient(app)


def test_refuses_a_caller_without_sign_in(api):
    assert api.get(PATH).status_code == 401
    assert api.get(PATH, headers={"X-Client-Passphrase": "wrong"}).status_code == 401
    assert api.get(PATH, headers={"X-Internal-Secret": "wrong"}).status_code == 401
    assert event_stream.hub.count == 0


def test_refuses_a_key_without_read_access(api, monkeypatch):
    monkeypatch.setattr(
        dependencies,
        "verify_api_key",
        lambda key, client_host=None: {"method": "api_key", "key_id": "k", "scopes": ["ingest"]},
    )
    assert api.get(PATH, headers={"X-API-Key": "rm_k_secret"}).status_code == 403
    assert event_stream.hub.count == 0


def test_is_not_there_when_off(api, monkeypatch):
    monkeypatch.setattr(event_stream, "ENABLED", False)
    assert api.get(PATH, headers=WEB).status_code == 404


def test_is_unavailable_without_a_listener(api):
    event_stream.hub.listening = False
    assert api.get(PATH, headers=WEB).status_code == 503


def test_streams_unbuffered_and_uncompressed_then_frees_the_slot(api):
    response = api.get(PATH, headers={**WEB, "Accept-Encoding": "gzip"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "no-transform" in response.headers["cache-control"]
    assert response.headers["x-accel-buffering"] == "no"
    assert "content-encoding" not in response.headers
    assert "etag" not in response.headers
    assert response.text.startswith("retry: 5000\nevent: hello\n")
    assert "event: ping" in response.text
    assert event_stream.hub.count == 0


def test_limits_each_viewer_and_the_total(api, monkeypatch):
    monkeypatch.setattr(event_stream, "MAX_PER_VIEWER", 1)
    monkeypatch.setattr(event_stream, "MAX_TOTAL", 2)
    event_stream.hub.subscribe("web:a")

    again = api.get(PATH, headers={**WEB, "X-Stream-Viewer": "a"})
    assert again.status_code == 429
    assert again.headers["retry-after"]
    assert api.get(PATH, headers={**WEB, "X-Stream-Viewer": "b"}).status_code == 200

    event_stream.hub.subscribe("web:b")
    assert api.get(PATH, headers={**WEB, "X-Stream-Viewer": "c"}).status_code == 503


def test_the_viewer_header_is_only_believed_from_the_web_app(api, monkeypatch):
    monkeypatch.setattr(event_stream, "MAX_PER_VIEWER", 1)
    event_stream.hub.subscribe("ip:testclient")
    response = api.get(
        PATH, headers={"X-Client-Passphrase": "test-passphrase", "X-Stream-Viewer": "someone-else"}
    )
    assert response.status_code == 429


def test_changes_are_coalesced_and_drop_the_events_cache(monkeypatch):
    monkeypatch.setattr(event_stream, "_DEBOUNCE_SECONDS", 0.02)
    monkeypatch.setattr(event_stream, "MIN_INTERVAL_SECONDS", 0.2)
    dependencies.cache_set("events", {"old": True}, ("k",))
    dependencies.cache_set("dashboard", {"kept": True}, ("k",))

    async def run():
        hub = event_stream.Hub()
        viewer = hub.subscribe()
        for _ in range(20):
            hub.changed()
        await asyncio.sleep(0.05)
        first = viewer.wake.is_set()
        viewer.wake.clear()
        hub.changed()
        await asyncio.sleep(0.05)
        early = viewer.wake.is_set()
        await asyncio.sleep(0.25)
        return first, early, viewer.wake.is_set()

    assert asyncio.run(run()) == (True, False, True)
    assert dependencies.cache_get("events", ("k",)) is None
    assert dependencies.cache_get("dashboard", ("k",)) == {"kept": True}


def test_closing_ends_an_open_stream(monkeypatch):
    async def run():
        hub = event_stream.Hub()
        body = hub.messages(hub.subscribe())
        await body.__anext__()
        hub.close()
        return [message async for message in body]

    assert asyncio.run(run()) == []


def test_ingest_notifies_only_when_on(monkeypatch):
    ran = []

    class Cursor:
        def execute(self, sql, params):
            ran.append((sql, params))

    monkeypatch.setattr(event_stream, "ENABLED", False)
    event_stream.notify_change(Cursor())
    assert ran == []
    monkeypatch.setattr(event_stream, "ENABLED", True)
    event_stream.notify_change(Cursor())
    assert ran == [("SELECT pg_notify(%s, '')", ("reportmate_changes",))]


@pytest.mark.parametrize(
    "auth, expected",
    [
        ({"method": "oidc", "principal": "p1"}, "oidc:p1"),
        ({"method": "api_key", "key_id": "k1"}, "api_key:k1"),
        ({"method": "managed_identity", "principal_id": "m1"}, "managed_identity:m1"),
    ],
)
def test_a_signed_in_caller_is_counted_by_its_own_name(auth, expected):
    from types import SimpleNamespace

    from routers.event_stream import _viewer

    assert _viewer(SimpleNamespace(headers={}), auth) == expected


def test_people_sharing_the_web_apps_key_are_counted_apart():
    from types import SimpleNamespace

    from routers.event_stream import _viewer

    auth = {"method": "api_key", "key_id": "k1"}
    one = _viewer(SimpleNamespace(headers={"X-Stream-Viewer": "a"}), auth)
    two = _viewer(SimpleNamespace(headers={"X-Stream-Viewer": "b"}), auth)
    assert (one, two) == ("api_key:k1:a", "api_key:k1:b")
