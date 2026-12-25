"""Scope checks use the path the router matched."""

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import URL
from starlette.requests import HTTPConnection

from main import app

PASSPHRASE = {"X-Client-Passphrase": "test-passphrase"}
ADMIN_ROUTE = "/api/v1/admin/api-keys"


@pytest.mark.parametrize("host", ["server/api/v1/events?", "server/api/v1/events#", "server?"])
def test_scope_is_the_same_for_any_host_header(host):
    response = TestClient(app).post(ADMIN_ROUTE, json={}, headers={**PASSPHRASE, "Host": host})
    assert response.status_code in (400, 403)


def test_scope_is_not_read_from_the_request_url(monkeypatch):
    monkeypatch.setattr(HTTPConnection, "url", property(lambda self: URL("http://server/api/v1/events")))
    response = TestClient(app).post(ADMIN_ROUTE, json={}, headers=PASSPHRASE)
    assert response.status_code == 403
