"""Who may call what: sign-in tokens, API keys and the internal secret.

Runs against the mounted app, so each case goes through the same dependency the
deployment uses. Tokens are signed with a throwaway key and the database is a
stand-in, so an allowed request may answer anything except 401 or 403.
"""

import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import dependencies
import main
import oidc_auth

ISSUER = "https://issuer.example/tenant/v2.0"
AUDIENCE = "api://reportmate"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

SECRET = {"X-Internal-Secret": "test-internal-secret"}

READS = [("GET", "/api/v1/devices"), ("GET", "/api/v1/settings")]
WRITES = [
    ("PATCH", "/api/v1/device/SERIAL1/archive"),
    ("PATCH", "/api/v1/device/SERIAL1/unarchive"),
    ("DELETE", "/api/v1/device/SERIAL1"),
    ("PUT", "/api/v1/inventory-state"),
    ("PUT", "/api/v1/settings"),
    ("DELETE", "/api/v1/admin/installs/clear-errors"),
    ("POST", "/api/v1/admin/installs/reclassify"),
    ("POST", "/api/v1/admin/security/certificates/reclassify"),
    ("POST", "/api/v1/admin/usage-history/reset-baseline"),
    ("DELETE", "/api/v1/admin/usage-history/cleanup"),
    ("DELETE", "/api/v1/admin/orphans"),
    ("POST", "/api/v1/admin/api-keys"),
    ("DELETE", "/api/v1/admin/api-keys/abc"),
]
ADMIN_READS = [
    ("GET", "/api/v1/admin/api-keys"),
    ("GET", "/api/v1/admin/orphans"),
    ("GET", "/api/v1/settings/inventory/discover"),
]


def token(roles=None, aud=AUDIENCE, lifetime=3600, **claims):
    now = datetime.now(timezone.utc)
    payload = {
        "iss": ISSUER,
        "aud": aud,
        "sub": "subject-1",
        "oid": "object-1",
        "preferred_username": "person@example.org",
        "iat": now,
        "exp": now + timedelta(seconds=lifetime),
        **claims,
    }
    if roles is not None:
        payload["roles"] = roles
    return {"Authorization": "Bearer " + jwt.encode(payload, KEY, algorithm="RS256")}


@pytest.fixture
def database(monkeypatch):
    """Stand in for the database in every module that borrows a connection."""
    connection = MagicMock()
    cursor = connection.cursor.return_value
    cursor.fetchone.return_value = None
    cursor.fetchall.return_value = []
    cursor.rowcount = 0
    for name, module in list(sys.modules.items()):
        if name == "dependencies" or name.startswith("routers."):
            if hasattr(module, "get_db_connection"):
                monkeypatch.setattr(module, "get_db_connection", lambda: connection)
    return connection


@pytest.fixture
def client(monkeypatch, database):
    monkeypatch.setattr(dependencies, "DISABLE_AUTH", False)
    monkeypatch.setattr(oidc_auth, "ENABLE_OIDC_AUTH", True)
    monkeypatch.setattr(oidc_auth, "OIDC_ISSUERS", (ISSUER,))
    monkeypatch.setattr(oidc_auth, "OIDC_AUDIENCES", (AUDIENCE,))
    monkeypatch.setattr(oidc_auth, "OIDC_DEFAULT_SCOPES", ("read",))
    monkeypatch.setattr(
        oidc_auth, "_signing_key_for_token", lambda *_: KEY.public_key()
    )
    return TestClient(main.app, raise_server_exceptions=False)


def status(client, route, headers=None):
    method, path = route
    body = {} if method in ("POST", "PUT", "PATCH") else None
    return client.request(method, path, headers=headers or {}, json=body).status_code


def allowed(client, route, headers):
    return status(client, route, headers) not in (401, 403)


@pytest.mark.parametrize("route", READS + WRITES + ADMIN_READS)
def test_a_rejected_token_is_not_rescued_by_the_internal_secret(client, route):
    for bad in (token(["admin"], aud="api://other"), token(["admin"], lifetime=-3600)):
        assert status(client, route, {**bad, **SECRET}) == 401


@pytest.mark.parametrize("route", WRITES + ADMIN_READS)
def test_a_user_token_decides_over_the_internal_secret(client, route):
    assert status(client, route, {**token([]), **SECRET}) == 403


@pytest.mark.parametrize("route", WRITES)
def test_a_user_token_decides_over_the_platform_header(client, monkeypatch, route):
    monkeypatch.setattr(dependencies, "TRUST_EASYAUTH_PRINCIPAL_HEADER", True)
    headers = {**token([]), "X-MS-CLIENT-PRINCIPAL-ID": "someone"}
    assert status(client, route, headers) == 403


def test_the_secret_still_works_when_tokens_are_not_configured(client, monkeypatch):
    monkeypatch.setattr(oidc_auth, "ENABLE_OIDC_AUTH", False)
    headers = {**token([]), **SECRET}
    assert allowed(client, ("DELETE", "/api/v1/device/SERIAL1"), headers)
