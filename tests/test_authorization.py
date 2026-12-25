"""Who may call what: sign-in tokens, API keys and the internal secret.

Runs against the mounted app, so each case goes through the same dependency the
deployment uses. Tokens are signed with a throwaway key and the database is a
stand-in, so an allowed request may answer anything except 401 or 403.
"""

import re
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
    ("GET", "/api/v1/debug/database"),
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


@pytest.fixture
def api_key(monkeypatch):
    """Register a key with the given scopes and return its header."""
    records = {}
    monkeypatch.setattr(dependencies, "get_api_key_record", records.get)
    monkeypatch.setattr(dependencies, "_touch_api_key_last_used", lambda _: None)

    def _make(*scopes):
        key_id, secret, full = dependencies.generate_api_key()
        records[key_id] = {
            "client_id": "job",
            "key_hash": dependencies._hash_secret(secret),
            "scopes": list(scopes),
            "active": True,
        }
        return {"X-API-Key": full}

    return _make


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


@pytest.mark.parametrize("route", READS + WRITES + ADMIN_READS)
def test_no_credential_is_refused(client, route):
    assert status(client, route) == 401


@pytest.mark.parametrize("route", READS + WRITES + ADMIN_READS)
def test_a_wrong_audience_or_expired_token_is_refused(client, route):
    assert status(client, route, token(["admin"], aud="api://other")) == 401
    assert status(client, route, token(["admin"], lifetime=-3600)) == 401
    assert status(client, route, token(["admin"], iss="https://elsewhere")) == 401


@pytest.mark.parametrize("route", READS)
def test_a_user_reads(client, route):
    assert allowed(client, route, token([]))
    assert allowed(client, route, token(["user"]))


@pytest.mark.parametrize("route", WRITES + ADMIN_READS)
def test_a_user_cannot_write_or_read_admin_data(client, route):
    assert status(client, route, token([])) == 403
    assert status(client, route, token(["user"])) == 403
    assert status(client, route, token(["reportmate.read"])) == 403


@pytest.mark.parametrize("route", READS + WRITES + ADMIN_READS)
def test_an_admin_is_let_through(client, route):
    assert allowed(client, route, token(["admin"]))


@pytest.mark.parametrize("route", READS)
def test_an_api_key_reads_only_with_the_scope(client, api_key, route):
    assert allowed(client, route, api_key("read"))
    assert status(client, route, api_key("ingest")) == 403


@pytest.mark.parametrize("route", WRITES + ADMIN_READS)
def test_an_api_key_needs_the_admin_scope(client, api_key, route):
    assert status(client, route, api_key("read", "ingest")) == 403
    assert allowed(client, route, api_key("read", "admin"))


def test_reporting_needs_the_ingest_scope(client, api_key):
    route = ("POST", "/api/v1/events")
    assert status(client, route) == 401
    assert status(client, route, token([])) == 403
    assert status(client, route, api_key("read")) == 403
    assert allowed(client, route, api_key("ingest"))


@pytest.mark.parametrize("route", [("PUT", "/api/v1/settings"), ADMIN_READS[2]])
def test_the_passphrase_and_platform_header_cannot_reach_settings(
    client, monkeypatch, route
):
    monkeypatch.setattr(dependencies, "TRUST_EASYAUTH_PRINCIPAL_HEADER", True)
    assert status(client, route, {"X-Client-Passphrase": "test-passphrase"}) == 403
    assert status(client, route, {"X-MS-CLIENT-PRINCIPAL-ID": "someone"}) == 403


def test_every_write_route_needs_admin():
    """A new write route must not fall to a lesser scope than admin."""
    from fastapi.routing import APIRoute

    from tests.test_route_auth import ROUTER_MODULES

    for module in ROUTER_MODULES:
        for route in module.router.routes:
            if not isinstance(route, APIRoute):
                continue
            for method in route.methods - {"GET", "HEAD", "OPTIONS"}:
                if (method, route.path) == ("POST", "/events"):
                    continue
                scope = dependencies._required_scope(method, "/api/v1" + route.path)
                assert scope == "admin", f"{method} {route.path} needs only {scope}"


def test_the_passphrase_and_platform_header_cannot_reach_diagnostics(
    client, monkeypatch
):
    monkeypatch.setattr(dependencies, "TRUST_EASYAUTH_PRINCIPAL_HEADER", True)
    route = ("GET", "/api/v1/debug/database")
    assert status(client, route, {"X-Client-Passphrase": "test-passphrase"}) == 403
    assert status(client, route, {"X-MS-CLIENT-PRINCIPAL-ID": "someone"}) == 403


def test_every_route_tagged_admin_refuses_a_read_key(client, api_key):
    """The admin tag must not promise more than the route checks."""
    routes = [
        (method.upper(), re.sub(r"{[^}]+}", "x", path))
        for path, operations in main.app.openapi()["paths"].items()
        for method, operation in operations.items()
        if "admin" in operation.get("tags", [])
    ]
    assert routes
    headers = api_key("read")
    let_in = [r for r in routes if status(client, r, headers) != 403]
    assert let_in == []


def audit_rows(database):
    """The rows written to admin_audit."""
    calls = database.cursor.return_value.execute.call_args_list
    return [c.args[1] for c in calls if "INSERT INTO admin_audit" in str(c.args[0])]


def test_an_admin_write_records_the_person(client, database):
    client.delete(
        "/api/v1/device/SERIAL1?confirm=true",
        headers={**token(["admin"]), "X-Updated-By": "someone-else@example.org"},
    )
    [row] = audit_rows(database)
    actor, actor_id, auth_method, method, path, query, status_code = row
    assert actor == "person@example.org"
    assert actor_id == "object-1"
    assert (auth_method, method) == ("oidc", "DELETE")
    assert (path, query) == ("/api/v1/device/SERIAL1", "confirm=true")
    assert status_code not in (401, 403)


def test_a_refused_write_is_recorded(client, database):
    client.delete("/api/v1/device/SERIAL1", headers=token(["user"]))
    [row] = audit_rows(database)
    assert (row[0], row[-1]) == ("person@example.org", 403)


def test_an_api_key_write_records_the_key(client, database, api_key):
    client.patch("/api/v1/device/SERIAL1/archive", headers=api_key("admin"))
    [row] = audit_rows(database)
    assert (row[0], row[2]) == ("job", "api_key")


def test_a_proxied_write_records_the_name_the_proxy_gives(client, database):
    headers = {**SECRET, "X-Updated-By": "admin@example.org"}
    client.patch("/api/v1/device/SERIAL1/archive", headers=headers)
    client.patch("/api/v1/device/SERIAL1/archive", headers=SECRET)
    assert [r[0] for r in audit_rows(database)] == [
        "admin@example.org",
        "internal_secret",
    ]


def test_reads_reporting_and_anonymous_calls_are_not_recorded(client, database, api_key):
    client.get("/api/v1/admin/api-keys", headers=token(["admin"]))
    client.post("/api/v1/events", headers=api_key("ingest"), json={})
    client.delete("/api/v1/device/SERIAL1")
    assert audit_rows(database) == []


@pytest.mark.parametrize(
    "credential, expected",
    [("token", "person@example.org"), ("secret", "claimed@example.org")],
)
def test_settings_name_their_author(client, database, credential, expected):
    database.cursor.return_value.fetchone.return_value = ({}, 1, None, expected)
    headers = token(["admin"]) if credential == "token" else dict(SECRET)
    headers["X-Updated-By"] = "claimed@example.org"
    client.put("/api/v1/settings", headers=headers, json={})
    [saved] = [
        c.args[1]
        for c in database.cursor.return_value.execute.call_args_list
        if len(c.args) > 1 and isinstance(c.args[1], dict) and "updated_by" in c.args[1]
    ]
    assert saved["updated_by"] == expected


@pytest.mark.parametrize("route", READS + WRITES + ADMIN_READS)
def test_the_secret_works_by_default(client, route):
    assert dependencies.ALLOW_INTERNAL_SECRET
    assert allowed(client, route, SECRET)


@pytest.mark.parametrize("route", READS + WRITES + ADMIN_READS)
def test_the_secret_is_refused_once_turned_off(client, monkeypatch, route):
    monkeypatch.setattr(dependencies, "ALLOW_INTERNAL_SECRET", False)
    assert status(client, route, SECRET) == 401
    assert allowed(client, route, token(["admin"]))


def test_turned_off_the_secret_does_not_mask_another_credential(
    client, monkeypatch, api_key
):
    monkeypatch.setattr(dependencies, "ALLOW_INTERNAL_SECRET", False)
    headers = {**SECRET, **api_key("read")}
    assert allowed(client, ("GET", "/api/v1/devices"), headers)
    assert status(client, ("DELETE", "/api/v1/device/SERIAL1"), headers) == 403


@pytest.mark.parametrize(
    "value, accepted",
    [(None, True), ("true", True), ("false", False), ("off", False), ("", False)],
)
def test_how_the_setting_is_read(value, accepted):
    import os
    import subprocess

    env = {k: v for k, v in os.environ.items() if k != "ALLOW_INTERNAL_SECRET"}
    if value is not None:
        env["ALLOW_INTERNAL_SECRET"] = value
    out = subprocess.run(
        [sys.executable, "-c", "import dependencies as d; print(d.ALLOW_INTERNAL_SECRET)"],
        env=env,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == str(accepted)
