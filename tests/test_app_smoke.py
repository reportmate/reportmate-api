"""App-level smoke tests + a regression guard for the /api/v1/<module> rename.

TestClient is used WITHOUT a context manager so the on_event startup handlers
(which open the database to ensure indexes) do not fire — these tests must run
with no database available.
"""

import importlib.util
import re

from fastapi.testclient import TestClient

import main
from main import app


def test_root_endpoint():
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["name"] == "ReportMate API"
    assert body["apiVersion"] == "v1"


def test_openapi_exposes_canonical_module_paths():
    paths = app.openapi()["paths"]
    for module in (
        "hardware",
        "applications",
        "network",
        "security",
        "system",
        "installs",
        "management",
        "inventory",
        "identity",
        "peripherals",
    ):
        assert f"/api/v1/{module}" in paths, f"missing canonical /api/v1/{module}"


def test_no_stale_nested_device_module_paths():
    # The migration renamed /api/v1/devices/<module> -> /api/v1/<module>.
    # The deprecated aliases are include_in_schema=False, so the published
    # schema must contain zero nested device-module routes.
    paths = app.openapi()["paths"]
    nested = [p for p in paths if re.match(r"^/api/v1/devices/[a-z]", p)]
    assert (
        nested == []
    ), f"stale nested device-module paths leaked into schema: {nested}"


def test_cors_preflight_allows_put_and_api_key_header(monkeypatch):
    allowed = "https://dashboard.example.com"
    monkeypatch.setenv("CORS_ORIGINS", allowed)

    # main reads CORS_ORIGINS when it is imported, so execute a private copy
    # under these origins and leave the shared app untouched.
    spec = importlib.util.spec_from_file_location("main_cors_test", main.__file__)
    cors_main = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cors_main)
    client = TestClient(cors_main.app)

    def preflight(origin):
        return client.options(
            "/settings",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "PUT",
                "Access-Control-Request-Headers": "x-api-key",
            },
        )

    resp = preflight(allowed)
    assert resp.status_code == 200, resp.text
    assert resp.headers["access-control-allow-origin"] == allowed
    assert "PUT" in resp.headers["access-control-allow-methods"]
    assert "x-api-key" in resp.headers["access-control-allow-headers"].lower()

    refused = preflight("https://elsewhere.example.net")
    assert refused.status_code == 400
    assert "access-control-allow-origin" not in refused.headers
