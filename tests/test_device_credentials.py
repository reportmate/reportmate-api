"""Per-device certificate headers on POST /events."""

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import dependencies
import device_identity
import oidc_auth
import routers.events as events_router
from main import app

SERIAL = "TESTSERIAL0001"
PROXY_SECRET = "test-proxy-secret"
FINGERPRINT = "ab" * 20
PAYLOAD = {
    "metadata": {
        "deviceId": "11111111-2222-3333-4444-555555555555",
        "serialNumber": SERIAL,
        "platform": "Windows",
        "collectionType": "Full",
    }
}
PASSPHRASE = {"X-Client-Passphrase": "test-passphrase"}


def cert_headers(**changes):
    headers = {
        "X-Device-Proxy-Secret": PROXY_SECRET,
        "X-Client-Cert-Verify": "SUCCESS",
        "X-Client-Cert-Subject": f"CN={SERIAL},O=Example",
        "X-Client-Cert-Fingerprint": FINGERPRINT,
        "X-Client-Cert-Not-After": "Jan  5 10:00:00 2099 GMT",
    }
    headers.update(changes)
    return {k: v for k, v in headers.items() if v is not None}


class Cursor:
    """Records statements; answers the binding lookup with `bound`."""

    rowcount = 0

    def __init__(self, bound=None, stored=None):
        self.bound = bound
        self.stored = stored
        self.queries = []
        self.last = ""

    def execute(self, query, params=None):
        self.last = query
        self.queries.append((query, params))

    def fetchone(self):
        if "FROM device_credentials" in self.last:
            return self.bound
        if "UPPER(TRIM(serial_number))" in self.last:
            return (self.stored,) if self.stored else None
        return None

    def fetchall(self):
        return []

    def written(self, table):
        return [p for q, p in self.queries if f"INSERT INTO {table}" in q]


class Connection:
    def __init__(self, bound=None, stored=None):
        self.cur = Cursor(bound, stored)

    def cursor(self):
        return self.cur

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def failures(monkeypatch):
    recorded = []
    record = lambda **kwargs: recorded.append(kwargs)
    monkeypatch.setattr(events_router, "record_ingest_failure", record)
    monkeypatch.setattr("dependencies.record_ingest_failure", record)

    async def no_broadcast(_):
        pass

    monkeypatch.setattr(events_router, "broadcast_event", no_broadcast)
    return recorded


@pytest.fixture
def accept(monkeypatch, failures):
    monkeypatch.setattr(device_identity, "MODE", "accept")
    monkeypatch.setattr(device_identity, "PROXY_SECRET", PROXY_SECRET)


def post(monkeypatch, headers, bound=None, payload=PAYLOAD, stored=None):
    conn = Connection(bound, stored)
    monkeypatch.setattr(events_router, "get_db_connection", lambda: conn)
    response = TestClient(app).post("/api/v1/events", json=payload, headers=headers)
    return response, conn.cur


def assert_refused(response, cursor, failures, status, reason):
    assert response.status_code == status
    assert [f["reason"] for f in failures] == [reason]
    assert not any("INSERT" in q or "UPDATE" in q for q, _ in cursor.queries)


# -- off by default -----------------------------------------------------------

def test_default_is_off():
    assert device_identity.MODE == "off"


def test_off_ignores_certificate_headers_and_records_nothing(monkeypatch, failures):
    headers = {**PASSPHRASE, **cert_headers(**{"X-Device-Proxy-Secret": "wrong"})}
    response, cursor = post(monkeypatch, headers)
    assert response.status_code == 200
    assert not any("device_credentials" in q or "device_auth_state" in q for q, _ in cursor.queries)


def test_off_certificate_alone_is_not_a_credential(monkeypatch, failures):
    monkeypatch.setattr(device_identity, "PROXY_SECRET", PROXY_SECRET)
    response, _ = post(monkeypatch, cert_headers())
    assert response.status_code == 401


# -- passphrase path ----------------------------------------------------------

def test_passphrase_still_works_and_is_recorded(monkeypatch, accept):
    response, cursor = post(monkeypatch, PASSPHRASE)
    assert response.status_code == 200
    assert cursor.written("device_auth_state") == [(SERIAL, "passphrase")]
    assert not cursor.written("device_credentials")


def test_proxy_reporting_no_certificate_is_the_passphrase_path(monkeypatch, accept):
    headers = {**PASSPHRASE, "X-Device-Proxy-Secret": PROXY_SECRET, "X-Client-Cert-Verify": "NONE"}
    response, cursor = post(monkeypatch, headers)
    assert response.status_code == 200
    assert cursor.written("device_auth_state") == [(SERIAL, "passphrase")]


def test_wrong_passphrase_is_still_refused(monkeypatch, accept):
    response, _ = post(monkeypatch, {"X-Client-Passphrase": "nope"})
    assert response.status_code == 401


# -- certificate --------------------------------------------------------------

VARIANT = f"  {SERIAL.lower()} "


def variant_payload():
    return {
        "metadata": {**PAYLOAD["metadata"], "serialNumber": VARIANT},
        "inventory": {"deviceName": "Lab PC"},
    }


@pytest.mark.parametrize("stored", [SERIAL, None])
def test_one_spelling_of_the_serial_is_written(monkeypatch, accept, stored):
    response, cursor = post(
        monkeypatch, {**PASSPHRASE, **cert_headers()}, payload=variant_payload(), stored=stored
    )
    assert response.status_code == 200
    assert response.json()["serial_number"] == SERIAL
    writes = [p for q, p in cursor.queries if "INSERT INTO" in q or "UPDATE " in q]
    assert writes
    assert not any(VARIANT in (params or ()) for params in writes)
    assert cursor.written("devices")[0][0] == SERIAL
    assert cursor.written("inventory")[0][0] == SERIAL


def test_a_stored_serial_keeps_its_spelling(monkeypatch, accept):
    response, cursor = post(monkeypatch, cert_headers(), stored=SERIAL.lower())
    assert response.status_code == 200
    assert cursor.written("devices")[0][0] == SERIAL.lower()


@pytest.mark.parametrize("extra", [{}, PASSPHRASE])
def test_verified_certificate_is_bound(monkeypatch, accept, extra):
    response, cursor = post(monkeypatch, {**extra, **cert_headers()})
    assert response.status_code == 200
    assert cursor.written("device_credentials")[0][:2] == (FINGERPRINT, SERIAL)
    assert cursor.written("device_auth_state") == [(SERIAL, "certificate")]


@pytest.mark.parametrize("secret", [None, "wrong", ""])
def test_forged_headers_are_refused_despite_passphrase(monkeypatch, accept, failures, secret):
    headers = {**PASSPHRASE, **cert_headers(**{"X-Device-Proxy-Secret": secret})}
    response, cursor = post(monkeypatch, headers)
    assert_refused(response, cursor, failures, 401, "device_certificate_forged")


def test_forged_headers_alone_do_not_authenticate(monkeypatch, accept):
    response, cursor = post(monkeypatch, cert_headers(**{"X-Device-Proxy-Secret": "wrong"}))
    assert response.status_code == 401
    assert not cursor.queries


def test_a_header_sent_twice_is_refused(monkeypatch, accept, failures):
    headers = list({**PASSPHRASE, **cert_headers()}.items())
    headers.append(("X-Client-Cert-Subject", "CN=OTHERSERIAL99"))
    response, cursor = post(monkeypatch, headers)
    assert_refused(response, cursor, failures, 401, "device_certificate_forged")


def test_certificate_for_another_serial_is_refused(monkeypatch, accept, failures):
    headers = {**PASSPHRASE, **cert_headers(**{"X-Client-Cert-Subject": "CN=OTHERSERIAL99"})}
    response, cursor = post(monkeypatch, headers)
    assert_refused(response, cursor, failures, 403, "device_certificate_serial_mismatch")


def test_certificate_bound_to_another_serial_is_refused(monkeypatch, accept, failures):
    response, cursor = post(monkeypatch, cert_headers(), bound=("OTHERSERIAL99", None))
    assert_refused(response, cursor, failures, 403, "device_certificate_serial_mismatch")


@pytest.mark.parametrize("extra", [{}, PASSPHRASE])
def test_expired_certificate_is_refused(monkeypatch, accept, failures, extra):
    headers = {**extra, **cert_headers(**{"X-Client-Cert-Not-After": "Jan  5 10:00:00 2020 GMT"})}
    response, cursor = post(monkeypatch, headers)
    assert_refused(response, cursor, failures, 403, "device_certificate_expired")


@pytest.mark.parametrize("extra", [{}, PASSPHRASE])
def test_revoked_certificate_is_refused(monkeypatch, accept, failures, extra):
    revoked = (SERIAL, datetime(2026, 1, 1, tzinfo=timezone.utc))
    response, cursor = post(monkeypatch, {**extra, **cert_headers()}, bound=revoked)
    assert_refused(response, cursor, failures, 403, "device_certificate_revoked")


def test_certificate_the_proxy_did_not_verify_is_refused(monkeypatch, accept, failures):
    headers = {**PASSPHRASE, **cert_headers(**{"X-Client-Cert-Verify": "FAILED:certificate revoked"})}
    response, cursor = post(monkeypatch, headers)
    assert_refused(response, cursor, failures, 403, "device_certificate_unverified")


@pytest.mark.parametrize("change", [
    {"X-Client-Cert-Subject": "O=Example"},
    {"X-Client-Cert-Subject": f"CN={SERIAL},CN=OTHERSERIAL99"},
    {"X-Client-Cert-Fingerprint": None},
    {"X-Client-Cert-Not-After": "soon"},
])
def test_unusable_certificate_is_refused(monkeypatch, accept, failures, change):
    response, cursor = post(monkeypatch, {**PASSPHRASE, **cert_headers(**change)})
    assert_refused(response, cursor, failures, 403, "device_certificate_unusable")


def test_certificate_gives_no_read_access(monkeypatch, accept):
    response = TestClient(app).get("/api/v1/events", headers=cert_headers())
    assert response.status_code == 401


# -- parsing and configuration ------------------------------------------------

def test_subject_escapes_do_not_split_a_value():
    assert device_identity.parse_subject(r"CN=a\,CN\=b,O=Caf\C3\A9") == [
        ("CN", "a,CN=b"), ("O", "Caf\u00e9")]
    assert device_identity.parse_subject("/O=Example/CN=ABC") == [("O", "Example"), ("CN", "ABC")]


def test_serial_attribute_is_a_setting(monkeypatch, accept):
    monkeypatch.setattr(device_identity, "SERIAL_ATTRIBUTE", "serialNumber")
    headers = cert_headers(**{"X-Client-Cert-Subject": f"CN=host,serialNumber={SERIAL.lower()}"})
    response, _ = post(monkeypatch, headers)
    assert response.status_code == 200


@pytest.mark.parametrize("mode,secret,starts", [
    ("off", "", True), ("accept", "s", True), ("accept", "", False), ("require", "s", False),
])
def test_startup_refuses_a_setting_it_cannot_honour(monkeypatch, mode, secret, starts):
    monkeypatch.setattr(device_identity, "MODE", mode)
    monkeypatch.setattr(device_identity, "PROXY_SECRET", secret)
    if starts:
        device_identity.validate_config()
    else:
        with pytest.raises(RuntimeError):
            device_identity.validate_config()


# -- admin --------------------------------------------------------------------

@pytest.mark.parametrize("method,path", [
    ("get", "/api/v1/admin/device-credentials/report"),
    ("get", "/api/v1/admin/device-credentials"),
    ("post", "/api/v1/admin/device-credentials/revoke"),
])
def test_passphrase_cannot_reach_the_admin_calls(method, path, failures):
    response = getattr(TestClient(app), method)(path, headers=PASSPHRASE)
    assert response.status_code == 403


ADMIN = {"X-Internal-Secret": "test-internal-secret"}


def test_report_counts_who_still_uses_the_passphrase(monkeypatch):
    import routers.device_credentials as router

    rows = [("A1", "passphrase", None, True), ("B2", "certificate", None, True),
            ("C3", None, None, False)]
    conn = Connection()
    conn.cur.fetchall = lambda: rows
    monkeypatch.setattr(router, "get_db_connection", lambda: conn)
    body = TestClient(app).get("/api/v1/admin/device-credentials/report", headers=ADMIN).json()
    assert body["summary"] == {
        "total": 3, "passphrase": 1, "certificate": 1, "other": 0, "unknown": 1}


@pytest.mark.parametrize("body,rowcount,status", [
    ({"fingerprint": "AB:" * 19 + "AB"}, 1, 200),
    ({"serialNumber": " testserial0001 "}, 2, 200),
    ({"serialNumber": SERIAL}, 0, 404),
    ({}, 0, 400),
    ({"serialNumber": SERIAL, "fingerprint": FINGERPRINT}, 0, 400),
])
def test_revoke(monkeypatch, body, rowcount, status):
    import routers.device_credentials as router

    conn = Connection()
    conn.cur.rowcount = rowcount
    monkeypatch.setattr(router, "get_db_connection", lambda: conn)
    response = TestClient(app).post(
        "/api/v1/admin/device-credentials/revoke", json=body, headers=ADMIN)
    assert response.status_code == status
    if status == 200:
        assert conn.cur.queries[-1][1][1] in (FINGERPRINT, SERIAL)


def test_a_refused_sign_in_token_is_not_replaced_by_the_certificate(monkeypatch, accept):
    monkeypatch.setattr(oidc_auth, "oidc_enabled", lambda: True)
    monkeypatch.setattr(dependencies, "verify_oidc_bearer", lambda *a, **k: None)
    response, cursor = post(monkeypatch, {**cert_headers(), "Authorization": "Bearer not-a-token"})
    assert response.status_code == 401
    assert not cursor.queries
