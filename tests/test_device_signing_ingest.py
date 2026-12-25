"""Signed reports through POST /events, against a real database.

Runs only when TEST_DATABASE_URL is set; it makes a database of its own next to
that one and drops it afterwards.
"""

import datetime as dt
import gzip
import hashlib
import json
import os
import ssl
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

import device_identity
from tests.test_device_identity import write_crl
from tests.device_signing_support import (
    b64, ec_key, make_ca, make_certificate, pem, public_der, rsa_key, sign, signed_headers, trust_json,
)

_TEST_DB = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not _TEST_DB, reason="TEST_DATABASE_URL not set")

PASSPHRASE = {"X-Client-Passphrase": "test-passphrase"}
ADMIN = {"X-Internal-Secret": "test-internal-secret"}
ADMIN_API = "/api/v1/admin/device-credentials"


def _connect(database=None):
    import pg8000

    url = urlsplit(_TEST_DB)
    return pg8000.connect(
        host=url.hostname or "localhost",
        port=url.port or 5432,
        database=database or url.path.lstrip("/"),
        user=url.username or os.getenv("PGUSER"),
        password=url.password,
    )


@pytest.fixture(scope="module")
def database():
    name = f"signing_{uuid.uuid4().hex[:10]}"
    server = _connect()
    server.autocommit = True
    server.cursor().execute(f"CREATE DATABASE {name}")
    patch = pytest.MonkeyPatch()
    url = urlsplit(_TEST_DB)
    patch.setenv("DATABASE_URL", urlunsplit(url._replace(path=f"/{name}")))
    patch.setenv("DB_SSL", "false")
    try:
        from migrations import run_migrations

        run_migrations()
        yield name
    finally:
        patch.undo()
        server.cursor().execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        server.close()


@pytest.fixture(scope="module")
def ca():
    return make_ca()


@pytest.fixture
def site(database, monkeypatch, ca):
    import dependencies
    import main
    import routers.admin
    import routers.device_credentials
    import routers.events

    for module in (dependencies, routers.events, routers.device_credentials, routers.admin):
        monkeypatch.setattr(module, "get_db_connection", lambda: _connect(database))
    monkeypatch.setattr(dependencies, "ALLOW_INTERNAL_SECRET", True)

    class Site:
        client = TestClient(main.app)

        def configure(self, mode, **settings):
            values = {"MODE": mode, "APPROVAL": "off", "ENFORCE_AFTER_DAYS": "7",
                      "CLOCK_SKEW_SECONDS": "900", "TRUST_FILE": "",
                      "TRUST_JSON": trust_json(ca), "SERVER_NAMES": ""}
            values.update(settings)
            for name, value in values.items():
                monkeypatch.setattr(device_identity, name, value)
            device_identity.validate_config()

        def send(self, serial, key=None, certificate=None, backup=None,
                 passphrase=True, headers=None, compress=False,
                 body=None):
            body = body or self.body(serial)
            sent = {"Content-Type": "application/json"}
            if compress:
                body = gzip.compress(body)
                sent["Content-Encoding"] = "gzip"
            if key is not None:
                sent.update(signed_headers(body, serial, key, certificate, backup,
                                           encoding=sent.get("Content-Encoding", "")))
            sent.update(headers or {})
            if passphrase:
                sent.update(PASSPHRASE)
            return self.client.post("/api/v1/events", content=body, headers=sent)

        def body(self, serial):
            return json.dumps({"metadata": {
                "deviceId": str(uuid.uuid4()), "serialNumber": serial,
                "platform": "macOS", "collectionType": "Full"}}).encode()

        def query(self, sql, *parameters):
            conn = _connect(database)
            cursor = conn.cursor()
            cursor.execute(sql, parameters)
            rows = cursor.fetchall() if cursor.description else []
            conn.commit()
            conn.close()
            return rows

        def days_pass(self, serial, days):
            self.query(
                "UPDATE device_auth_state SET signing_since = signing_since - "
                "make_interval(days => %s), last_signed_at = last_signed_at - "
                "make_interval(days => %s) WHERE serial_number = %s", days, days, serial)
            self.query(
                "UPDATE device_credentials SET first_seen_at = first_seen_at - "
                "make_interval(days => %s) WHERE serial_number = %s", days, serial)

        def device(self, serial):
            report = self.client.get(f"{ADMIN_API}/report", headers=ADMIN).json()
            return next(d for d in report["devices"] if d["serialNumber"] == serial)

        def keys(self, serial):
            found = self.client.get(ADMIN_API, headers=ADMIN).json()["credentials"]
            return [k for k in found if k["serialNumber"] == serial]

        def admin(self, action, **body):
            return self.client.post(f"{ADMIN_API}/{action}", json=body, headers=ADMIN)

    yield Site()
    monkeypatch.undo()
    device_identity.validate_config()


def _fingerprint(key):
    return hashlib.sha256(public_der(key)).hexdigest()


def serial():
    return "SN" + uuid.uuid4().hex[:10].upper()


def reason(site, serial_number):
    return site.query(
        "SELECT reason FROM ingest_failures WHERE serial_number = %s ORDER BY id DESC LIMIT 1",
        serial_number)[0][0]


def test_off_ignores_signatures_and_records_nothing(site):
    site.configure("off")
    name = serial()
    assert site.send(name, key=ec_key()).status_code == 200
    assert site.send(name, key=ec_key(), headers={"X-Device-Signature": "junk"}).status_code == 200
    assert site.send(name, key=ec_key(), passphrase=False).status_code == 401
    assert site.keys(name) == []
    assert not site.query("SELECT 1 FROM device_auth_state WHERE serial_number = %s", name)


def test_record_binds_and_refuses_nothing(site):
    site.configure("record", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name).status_code == 200
    assert site.send(name, key=key, compress=True).status_code == 200
    assert [k["status"] for k in site.keys(name)] == ["approved"]
    device = site.device(name)
    assert device["signs"] and not device["enforced"]

    # A broken signature, a stale one, another key and no signature all get in.
    assert site.send(name, key=key, headers={"X-Device-Nonce": "f" * 32}).status_code == 200
    assert site.device(name)["lastProblem"] == "device_signature_invalid"
    assert site.send(name, key=ec_key()).status_code == 200
    assert site.send(name).status_code == 200
    assert not site.device(name)["signs"]

    report = site.client.get(f"{ADMIN_API}/report", headers=ADMIN).json()
    assert report["mode"] == "record" and report["enforcing"] is False
    assert "NOTHING IS ENFORCED" in report["statement"]
    assert report["summary"]["enforced"] == 0
    alerts = site.query(
        "SELECT reason FROM ingest_failures WHERE serial_number = %s AND failure_type = %s",
        name, "device_key")
    assert [list(row) for row in alerts] == [["device_key_changed"]]


def test_a_replay_is_not_counted_and_is_refused_without_the_passphrase(site):
    site.configure("record", APPROVAL="first-use")
    name, key = serial(), ec_key()
    body = site.body(name)
    headers = signed_headers(body, name, key)
    assert site.send(name, body=body, headers=headers).status_code == 200
    assert site.send(name, body=body, headers=headers, passphrase=False).status_code == 401
    assert reason(site, name) == "device_signature_replayed"
    assert site.send(name, body=body, headers=headers).status_code == 200
    assert not site.device(name)["signs"]


def test_enforcement_starts_after_the_configured_days_of_signing(site):
    site.configure("enforce", APPROVAL="first-use")
    name, key, other = serial(), ec_key(), serial()
    assert site.send(name, key=key).status_code == 200
    assert site.send(name).status_code == 200  # not yet enforced
    assert site.send(name, key=key).status_code == 200
    site.days_pass(name, 6)
    assert site.send(name, key=key).status_code == 200
    assert not site.device(name)["enforced"]
    site.days_pass(name, 1)
    assert site.send(name, key=key).status_code == 200
    assert site.device(name)["enforced"]

    assert site.send(name).status_code == 403
    assert reason(site, name) == "device_signature_required"
    assert site.send(name.lower()).status_code == 403
    assert site.send(f"  {name} ").status_code == 403
    assert site.send(name, key=ec_key()).status_code == 403
    assert site.send(name, key=key).status_code == 200
    assert site.send(other).status_code == 200  # a device that has not been updated


def test_an_unsigned_device_holds_back_a_key_first_use_trusted(site):
    site.configure("enforce", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    site.days_pass(name, 30)
    assert site.send(name).status_code == 200  # the count starts again
    assert site.send(name, key=key).status_code == 200
    assert not site.device(name)["enforced"]
    assert site.send(name).status_code == 200


def test_a_competing_claim_holds_enforcement_back(site):
    """Someone signs for a serial first; the real device's claim is contested."""
    site.configure("enforce", APPROVAL="first-use")
    name, first, real = serial(), ec_key(), ec_key()
    assert site.send(name, key=first).status_code == 200
    assert site.send(name, key=real).status_code == 200  # waits, report kept
    site.days_pass(name, 10)
    assert site.send(name, key=first).status_code == 200
    device = site.device(name)
    assert device["contested"] and not device["enforced"]
    assert site.send(name, key=real).status_code == 200

    waiting = next(k for k in site.keys(name) if k["status"] == "pending")
    assert site.admin("approve", fingerprint=waiting["fingerprint"]).status_code == 200
    assert site.send(name, key=real).status_code == 200


def test_a_wiped_device_comes_back_by_approval_or_release(site):
    site.configure("enforce", APPROVAL="first-use", ENFORCE_AFTER_DAYS="0")
    name, old, new = serial(), ec_key(), ec_key()
    assert site.send(name, key=old).status_code == 200
    assert site.send(name).status_code == 403

    assert site.send(name, key=new).status_code == 403
    assert reason(site, name) in ("device_key_pending", "device_key_changed")
    assert site.device(name)["pendingKeys"] == 1
    waiting = next(k for k in site.keys(name) if k["status"] == "pending")
    assert site.admin("approve", fingerprint=waiting["fingerprint"]).status_code == 200
    assert site.send(name, key=new).status_code == 200
    assert site.send(name, key=old).status_code == 403

    assert site.admin("release", serialNumber=name).status_code == 200
    assert site.send(name).status_code == 200
    assert site.send(name, key=ec_key()).status_code == 200
    assert site.device(name)["enforced"]


def test_revoking_takes_effect_at_once_and_stays(site):
    site.configure("enforce", APPROVAL="first-use", ENFORCE_AFTER_DAYS="0")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    assert site.admin("revoke", serialNumber=name).status_code == 200
    assert site.send(name, key=key).status_code == 403
    assert site.send(name).status_code == 403
    assert site.send(name, key=ec_key()).status_code == 403  # no first use again

    assert site.admin("release", serialNumber=name).status_code == 200
    assert site.send(name, key=key).status_code == 200  # accepted unsigned by passphrase
    assert not site.device(name)["signs"]  # but the revoked key stays revoked


def test_a_key_answers_for_one_serial_only(site):
    site.configure("require", APPROVAL="first-use")
    name, other, key = serial(), serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    assert site.send(other, key=key).status_code == 403
    body = site.body(other)  # signed for one serial, reporting another
    assert site.send(name, body=body, headers=signed_headers(body, name, key)).status_code == 403


def test_require_refuses_unsigned_and_accepts_a_known_key_alone(site):
    site.configure("require", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name).status_code == 403
    assert site.send(name, key=key, passphrase=False).status_code == 401
    assert site.keys(name) == []  # a stranger leaves nothing behind
    assert site.send(name, key=key).status_code == 200  # first claim, with passphrase
    assert site.send(name, key=key, passphrase=False).status_code == 200
    assert site.send(name, key=ec_key(), passphrase=False).status_code == 401


def test_a_signature_gives_no_other_access(site):
    site.configure("require", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    headers = signed_headers(b"", name, key)
    assert site.client.get("/api/v1/devices", headers=headers).status_code == 401
    assert site.client.get(f"{ADMIN_API}/report", headers=PASSPHRASE).status_code == 403
    assert site.client.post(f"{ADMIN_API}/release", json={"serialNumber": name},
                            headers=PASSPHRASE).status_code == 403


def test_manual_approval_holds_a_new_key(site):
    site.configure("require", APPROVAL="manual")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 403
    (waiting,) = site.keys(name)
    assert waiting["status"] == "pending"
    assert site.admin("approve", fingerprint=waiting["fingerprint"]).status_code == 200
    assert site.send(name, key=key).status_code == 200


def test_self_made_keys_can_be_turned_off(site):
    site.configure("require")
    name = serial()
    assert site.send(name, key=ec_key()).status_code == 403
    assert site.keys(name) == []


def test_certificate_renewal_and_a_different_identity(site, ca):
    site.configure("require")
    name = serial()
    identity = f"id-{name}"
    first, renewed, stranger = ec_key(), rsa_key(), ec_key()
    assert site.send(name, key=first,
                     certificate=make_certificate(ca, first, identity)).status_code == 200
    assert site.send(name, key=renewed,
                     certificate=make_certificate(ca, renewed, identity)).status_code == 200
    assert sorted(k["status"] for k in site.keys(name)) == ["approved", "replaced"]
    assert site.send(name, key=stranger,
                     certificate=make_certificate(ca, stranger, "id-other")).status_code == 403
    # The same identity cannot be claimed for a second serial.
    assert site.send(serial(), key=renewed,
                     certificate=make_certificate(ca, renewed, identity)).status_code == 403
    again = ec_key()
    assert site.send(serial(), key=again,
                     certificate=make_certificate(ca, again, identity)).status_code == 403


def test_a_certificate_naming_the_serial_must_match_it(site, ca):
    site.configure("require", TRUST_JSON=trust_json(ca, identity_is="serial"))
    name, key = serial(), ec_key()
    wrong = make_certificate(ca, key, serial())
    assert site.send(name, key=key, certificate=wrong).status_code == 403
    right = make_certificate(ca, key, name.lower())
    assert site.send(name, key=key, certificate=right, passphrase=False).status_code == 200


def test_the_second_key_takes_over_when_the_certificate_goes(site, ca):
    site.configure("enforce", ENFORCE_AFTER_DAYS="0")  # self-made keys otherwise off
    name, agent, own = serial(), rsa_key(), ec_key()
    certificate = make_certificate(ca, agent, f"id-{name}")
    assert site.send(name, key=agent, certificate=certificate, backup=own).status_code == 200
    assert site.send(name, key=own).status_code == 200
    assert site.device(name)["enforced"]


def test_a_new_certificate_is_vouched_for_by_the_second_key(site, ca):
    """A device enrolled again keeps the key it made for itself."""
    site.configure("enforce", ENFORCE_AFTER_DAYS="0")
    name, agent, own, replacement = serial(), ec_key(), ec_key(), ec_key()
    assert site.send(name, key=agent, certificate=make_certificate(ca, agent, f"a-{name}"),
                     backup=own).status_code == 200
    new = make_certificate(ca, replacement, f"b-{name}")
    assert site.send(name, key=replacement, certificate=new, backup=own).status_code == 200
    assert [k["identity"] for k in site.keys(name)
            if k["status"] == "approved" and k["kind"] == "certificate"] == [f"b-{name}"]


def test_deleting_a_device_forgets_its_key(site):
    site.configure("enforce", APPROVAL="first-use", ENFORCE_AFTER_DAYS="0")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    assert site.client.delete(f"/api/v1/device/{name}?confirm=true",
                              headers=ADMIN).status_code == 200
    assert site.keys(name) == []
    assert site.send(name).status_code == 200


def test_concurrent_first_claims_trust_one_key(site):
    from concurrent.futures import ThreadPoolExecutor

    site.configure("require", APPROVAL="first-use")
    for _ in range(5):
        name = serial()
        with ThreadPoolExecutor(4) as pool:
            codes = list(pool.map(lambda k: site.send(name, key=k).status_code,
                                  [ec_key() for _ in range(4)]))
        assert codes.count(200) == 1, codes
        assert [k["status"] for k in site.keys(name)].count("approved") == 1


def test_a_certificate_alone_cannot_leave_claims_on_other_serials(site, ca):
    site.configure("require")
    name, key, stranger = serial(), ec_key(), ec_key()
    assert site.send(name, key=key,
                     certificate=make_certificate(ca, key, f"id-{name}")).status_code == 200
    other = make_certificate(ca, stranger, "id-unbound")
    assert site.send(name, key=stranger, certificate=other,
                     passphrase=False).status_code == 403
    assert [k["status"] for k in site.keys(name)] == ["approved"]


def test_nobody_in_between_can_enrol_a_second_key(site, ca):
    site.configure("record")
    name, agent, own, thief = serial(), ec_key(), ec_key(), ec_key()
    certificate = make_certificate(ca, agent, f"id-{name}")
    body = site.body(name)
    real = signed_headers(body, name, agent, certificate, backup=own)

    def extra_key():
        forged = signed_headers(body, name, agent, certificate, backup=thief,
                                nonce=real["X-Device-Nonce"],
                                timestamp=int(real["X-Device-Timestamp"]))
        return {k: v for k, v in forged.items() if k.startswith("X-Device-Backup")}

    def old_version():
        old = "\n".join((
            "ReportMate-Signature-v1", "POST", "/api/v1/events",
            hashlib.sha256(body).hexdigest(), name, real["X-Device-Timestamp"],
            real["X-Device-Nonce"], real["X-Device-Server"])).encode()
        return {**real, "X-Device-Signature": b64(sign(agent, old)),
                "X-Device-Backup-Signature": b64(sign(own, old))}

    stripped = {k: v for k, v in real.items() if not k.startswith("X-Device-Backup")}
    for headers in ({**real, **extra_key()}, stripped, {**stripped, **extra_key()},
                    old_version()):
        # Record mode keeps the report and trusts nothing from it.
        assert site.send(name, body=body, headers=headers).status_code == 200
        assert site.keys(name) == []
    assert site.send(name, body=body, headers=real).status_code == 200
    assert sorted(k["kind"] for k in site.keys(name)) == ["certificate", "key"]


def test_a_captured_report_cannot_move_the_second_key_to_another_first_key(site, ca):
    site.configure("require")
    name, agent, own, thief = serial(), ec_key(), ec_key(), ec_key()
    certificate = make_certificate(ca, agent, f"id-{name}")
    body = site.body(name)
    assert site.send(name, key=agent, certificate=certificate, backup=own).status_code == 200
    captured = signed_headers(body, name, agent, certificate, backup=own)
    # Someone with a certificate from the same CA signs the captured report and
    # keeps the device's second signature.
    forged = signed_headers(body, name, thief, make_certificate(ca, thief, "id-thief"),
                            backup=own, nonce=captured["X-Device-Nonce"],
                            timestamp=int(captured["X-Device-Timestamp"]))
    forged["X-Device-Backup-Signature"] = captured["X-Device-Backup-Signature"]
    for passphrase in (False, True):
        response = site.send(name, body=body, headers=forged, passphrase=passphrase)
        # The second time round the nonce is already spent.
        assert response.status_code in (401, 403)
    assert _fingerprint(thief) not in {
        k["fingerprint"] for k in site.keys(name) if k["status"] == "approved"}
    assert len([k for k in site.keys(name) if k["status"] == "approved"]) == 2


def test_a_bare_key_cannot_add_or_give_way_to_a_second_key(site):
    site.configure("require", APPROVAL="first-use")
    name, key, other = serial(), ec_key(), ec_key()
    assert site.send(name, key=key, backup=other).status_code == 200
    assert [k["fingerprint"] for k in site.keys(name)] == [_fingerprint(key)]
    assert site.send(name, key=other, backup=key).status_code == 403


def test_a_certificate_key_is_not_accepted_without_its_certificate(site, ca):
    """Otherwise an expired or revoked certificate's key would still report."""
    site.configure("require", APPROVAL="first-use")
    name, agent, own = serial(), ec_key(), ec_key()
    certificate = make_certificate(ca, agent, f"id-{name}")
    assert site.send(name, key=agent, certificate=certificate).status_code == 200
    assert site.send(name, key=agent).status_code == 403
    assert site.send(name, key=agent, passphrase=False).status_code == 401
    # Nor can it vouch for another key from the second place.
    assert site.send(name, key=own, backup=agent).status_code == 403
    site.configure("require", APPROVAL="first-use", TRUST_JSON="")
    assert site.send(name, key=agent, certificate=certificate).status_code == 403
    assert site.send(name, key=agent).status_code == 403


@pytest.mark.parametrize("how", ["revoked", "expired"])
def test_a_dead_certificates_key_is_no_good_bare_as_first_or_second_key(site, ca, how, tmp_path):
    site.configure("require", APPROVAL="first-use")
    name, agent, own = serial(), ec_key(), ec_key()
    identity = f"id-{name}"
    assert site.send(name, key=agent,
                     certificate=make_certificate(ca, agent, identity)).status_code == 200
    if how == "revoked":
        site.admin("revoke", fingerprint=_fingerprint(agent))
        dead = make_certificate(ca, agent, identity)
    else:
        dead = make_certificate(ca, agent, identity, start=-30, days=29)
    assert site.send(name, key=agent, certificate=dead).status_code in (401, 403)
    for passphrase in (True, False):
        assert site.send(name, key=agent, passphrase=passphrase).status_code in (401, 403)
        # As the second key it vouches for nothing.
        assert site.send(name, key=own, backup=agent,
                         passphrase=passphrase).status_code in (401, 403)
    assert _fingerprint(own) not in {
        k["fingerprint"] for k in site.keys(name) if k["status"] == "approved"}


def test_a_self_made_key_is_not_accepted_inside_a_certificate_later(site, ca):
    site.configure("require", APPROVAL="first-use")
    name, own = serial(), ec_key()
    assert site.send(name, key=own).status_code == 200
    wrapped = make_certificate(ca, own, f"id-{name}")
    assert site.send(name, key=own, certificate=wrapped).status_code == 403


def test_a_client_that_cannot_sign_says_so(site):
    site.configure("record")
    name = serial()
    assert site.send(name, headers={"X-Device-Problem": "no_key"}).status_code == 200
    assert site.device(name)["lastProblem"] == "unverified_client_no_key"
    assert site.send(name, headers={"X-Device-Problem": "<script>"}).status_code == 200
    assert site.device(name)["lastProblem"] is None
    site.configure("require")
    refused = site.send(name, headers={"X-Device-Problem": "signing_failed"})
    assert refused.status_code == 403 and "unverified: signing_failed" in refused.text
    assert site.device(name)["lastProblem"] == "unverified_client_signing_failed"


def _signed(site, name, key, problem=""):
    body = site.body(name)
    return body, signed_headers(body, name, key, problem=problem)


def _alerts(site, name):
    return site.query(
        "SELECT detail FROM ingest_failures WHERE detail LIKE %s",
        f"The client of {name} replaced a key%")


def test_a_signed_problem_label_is_shown_as_proved_and_kept(site):
    site.configure("record", APPROVAL="first-use")
    name, key = serial(), ec_key()
    body, headers = _signed(site, name, key, "untrusted_key_replaced")
    assert site.send(name, body=body, headers=headers).status_code == 200
    assert site.device(name)["lastProblem"] == "client_untrusted_key_replaced"
    assert site.send(name, key=key).status_code == 200
    assert site.device(name)["lastProblem"] is None
    assert len(_alerts(site, name)) == 1


@pytest.mark.parametrize("tamper", ["added", "removed", "changed"])
def test_the_problem_label_cannot_be_touched_on_the_way(site, tamper):
    site.configure("require", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    body, headers = _signed(site, name, key, "" if tamper == "added" else "untrusted_key_replaced")
    if tamper == "removed":
        del headers["X-Device-Problem"]
    else:
        headers["X-Device-Problem"] = "no_key"
    refused = site.send(name, body=body, headers=headers)
    assert refused.status_code == 401 and "does not match" in refused.text


def test_an_unproved_label_never_changes_enforcement(site):
    site.configure("enforce", APPROVAL="first-use", ENFORCE_AFTER_DAYS="0")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    assert site.device(name)["enforced"]
    for label in ("no_key", "signing_failed", "untrusted_key_replaced"):
        assert site.send(name, headers={"X-Device-Problem": label}).status_code == 403
        assert site.device(name)["enforced"]
    assert not _alerts(site, name), "a refused report is sent again by its client"
    other = serial()
    assert site.send(other, headers={"X-Device-Problem": "no_key"}).status_code == 200
    assert not site.device(other)["enforced"]


def test_a_replaced_key_waiting_for_approval_is_not_lost(site):
    site.configure("record", APPROVAL="first-use")
    name = serial()
    assert site.send(name, key=ec_key()).status_code == 200
    body, headers = _signed(site, name, ec_key(), "untrusted_key_replaced")
    assert site.send(name, body=body, headers=headers).status_code == 200
    assert site.device(name)["lastProblem"] == (
        "device_key_pending; unverified_client_untrusted_key_replaced")
    assert len(_alerts(site, name)) == 1


@pytest.mark.parametrize("mode,status", [("record", 200), ("require", 401)])
def test_an_earlier_signature_version_is_an_ordinary_bad_signature(site, monkeypatch, mode, status):
    site.configure(mode, APPROVAL="first-use")
    name, key = serial(), ec_key()
    body = site.body(name)
    current = device_identity.signed_text

    def version_2(*args, **kwargs):
        lines = current(*args, **kwargs).split(b"\n")[:-1]
        return b"\n".join([b"ReportMate-Signature-v2", *lines[1:]])

    with monkeypatch.context() as patch:
        patch.setattr(device_identity, "signed_text", version_2)
        headers = signed_headers(body, name, key)
    assert site.send(name, body=body, headers=headers).status_code == status
    if mode == "record":
        assert site.device(name)["lastProblem"] == "device_signature_invalid"
        assert not site.keys(name)


def _revoked(site, name):
    return {k["fingerprint"] for k in site.keys(name) if k["status"] == "revoked"}


def test_revoking_a_key_revokes_every_key_it_endorsed(site, ca):
    site.configure("require", APPROVAL="first-use")
    name, first, own, later = serial(), ec_key(), ec_key(), ec_key()
    certificate = make_certificate(ca, first, f"id-{name}")
    assert site.send(name, key=first, certificate=certificate, backup=own).status_code == 200
    # The endorsed key endorses in turn: a certificate of another identity.
    second = make_certificate(ca, later, f"new-{name}")
    assert site.send(name, key=later, certificate=second, backup=own).status_code == 200

    answer = site.admin("revoke", fingerprint=_fingerprint(first)).json()
    assert answer["revoked"] == 3 and answer["stillApproved"] == []
    assert {k["fingerprint"] for k in answer["alsoRevoked"]} == {
        _fingerprint(own), _fingerprint(later)}
    assert site.send(name, key=own).status_code == 403
    assert site.send(name, key=later, certificate=second).status_code == 403


def test_revoking_an_endorsed_key_leaves_the_one_that_endorsed_it(site, ca):
    site.configure("require", APPROVAL="first-use")
    name, first, own = serial(), ec_key(), ec_key()
    certificate = make_certificate(ca, first, f"id-{name}")
    assert site.send(name, key=first, certificate=certificate, backup=own).status_code == 200
    answer = site.admin("revoke", fingerprint=_fingerprint(own)).json()
    assert answer["alsoRevoked"] == []
    assert [k["fingerprint"] for k in answer["stillApproved"]] == [_fingerprint(first)]


@pytest.mark.parametrize("presented", ["the certificate", "only the endorsed key"])
def test_a_revocation_list_reaches_the_keys_a_certificate_endorsed(site, ca, tmp_path, presented):
    path = tmp_path / "ca.crl"
    lists = write_crl(path, ca)
    site.configure("require", APPROVAL="first-use", TRUST_JSON=trust_json(ca, revocation_list=lists))
    name, first, own = serial(), ec_key(), ec_key()
    certificate = make_certificate(ca, first, f"id-{name}")
    assert site.send(name, key=first, certificate=certificate, backup=own).status_code == 200
    write_crl(path, ca, [certificate.serial_number])

    if presented == "the certificate":
        assert site.send(name, key=first, certificate=certificate).status_code == 403
    else:
        assert site.send(name, key=own).status_code == 403
    assert _revoked(site, name) == {_fingerprint(first), _fingerprint(own)}


def test_an_old_certificate_revoked_as_superseded_takes_nothing_with_it(site, ca, tmp_path):
    path = tmp_path / "ca.crl"
    lists = write_crl(path, ca)
    site.configure("require", APPROVAL="first-use", TRUST_JSON=trust_json(ca, revocation_list=lists))
    name, old_key, new_key, own = serial(), ec_key(), ec_key(), ec_key()
    old = make_certificate(ca, old_key, f"id-{name}")
    new = make_certificate(ca, new_key, f"id-{name}")
    assert site.send(name, key=old_key, certificate=old, backup=own).status_code == 200
    assert site.send(name, key=new_key, certificate=new, backup=own).status_code == 200
    write_crl(path, ca, [old.serial_number])

    assert site.send(name, key=own).status_code == 200
    assert site.send(name, key=new_key, certificate=new).status_code == 200


def test_an_out_of_date_list_is_flagged_in_record_and_refused_when_required(site, ca, tmp_path):
    path = tmp_path / "ca.crl"
    lists = write_crl(path, ca)
    site.configure("record", TRUST_JSON=trust_json(ca, revocation_list=lists))
    name, key = serial(), ec_key()
    certificate = make_certificate(ca, key, f"id-{name}")
    write_crl(path, ca, next_update=-1)
    assert site.send(name, key=key, certificate=certificate).status_code == 200
    assert site.device(name)["lastProblem"] == "device_revocation_unavailable"
    site.configure("require", TRUST_JSON=trust_json(ca, revocation_list=lists))
    assert site.send(name, key=key, certificate=certificate).status_code == 403


def test_deleting_one_spelling_of_a_serial_keeps_the_others_keys(site):
    site.configure("record", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    other = name.lower()
    site.query(
        "INSERT INTO devices (id, device_id, serial_number) VALUES (%s, %s, %s)",
        other, str(uuid.uuid4()), other)

    delete = "/api/v1/device/{}?confirm=true"
    assert site.client.delete(delete.format(other), headers=ADMIN).status_code == 200
    assert [k["status"] for k in site.keys(name)] == ["approved"]
    assert site.client.delete(delete.format(name), headers=ADMIN).status_code == 200
    assert site.keys(name) == []


def test_only_a_kept_label_is_answered_as_recorded(site):
    recorded = "X-Device-Problem-Recorded"
    site.configure("record", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert recorded not in site.send(name, key=key).headers
    body, headers = _signed(site, name, key, "untrusted_key_replaced")
    headers["Idempotency-Key"] = ""
    answer = site.send(name, body=body, headers=headers)
    assert answer.status_code == 200 and answer.headers[recorded] == "untrusted_key_replaced"
    site.configure("off")
    off = site.send(name, headers={"X-Device-Problem": "untrusted_key_replaced"})
    assert off.status_code == 200 and recorded not in off.headers
    site.configure("require", APPROVAL="first-use")
    refused = site.send(serial(), headers={"X-Device-Problem": "untrusted_key_replaced"})
    assert refused.status_code == 403 and recorded not in refused.headers


def test_a_renewed_certificate_stays_in_the_revocation_tree(site, ca):
    site.configure("require", APPROVAL="first-use")
    name, first, own = serial(), ec_key(), ec_key()
    later, renewed = ec_key(), ec_key()
    certificate = make_certificate(ca, first, f"id-{name}")
    assert site.send(name, key=first, certificate=certificate, backup=own).status_code == 200
    second = make_certificate(ca, later, f"new-{name}")
    assert site.send(name, key=later, certificate=second, backup=own).status_code == 200
    third = make_certificate(ca, renewed, f"new-{name}")
    assert site.send(name, key=renewed, certificate=third).status_code == 200

    site.admin("revoke", fingerprint=_fingerprint(first))
    assert _fingerprint(renewed) in _revoked(site, name)
    assert site.send(name, key=renewed, certificate=third).status_code == 403


def test_a_voucher_whose_issuer_is_gone_vouches_for_nothing(site, ca):
    site.configure("require", APPROVAL="first-use")
    name, first, own = serial(), ec_key(), ec_key()
    certificate = make_certificate(ca, first, f"id-{name}")
    assert site.send(name, key=first, certificate=certificate, backup=own).status_code == 200
    site.configure("require", APPROVAL="first-use", TRUST_JSON=trust_json(make_ca("Other CA")))

    assert site.send(name, key=own).status_code == 403
    assert reason(site, name) == "device_certificate_untrusted"
    assert site.admin("approve", fingerprint=_fingerprint(own)).status_code == 200
    assert site.send(name, key=own).status_code == 200


def test_the_same_key_cannot_take_on_another_identity(site, ca):
    site.configure("require")
    name, other, key, theirs = serial(), serial(), ec_key(), ec_key()
    certificate = make_certificate(ca, key, f"id-{name}")
    assert site.send(name, key=key, certificate=certificate).status_code == 200
    taken = make_certificate(ca, theirs, f"id-{other}")
    assert site.send(other, key=theirs, certificate=taken).status_code == 200

    for identity, expected in ((f"new-{name}", "device_identity_changed"),
                               (f"id-{other}", "device_identity_in_use")):
        changed = make_certificate(ca, key, identity)
        assert site.send(name, key=key, certificate=changed).status_code == 403
        assert reason(site, name) == expected
    assert [k["identity"] for k in site.keys(name)] == [f"id-{name}"]


def test_a_replaced_certificate_does_not_renew_its_way_back(site, ca):
    site.configure("require")
    name, old, new = serial(), ec_key(), ec_key()
    first = make_certificate(ca, old, f"id-{name}")
    second = make_certificate(ca, new, f"id-{name}")
    assert site.send(name, key=old, certificate=first).status_code == 200
    assert site.send(name, key=new, certificate=second).status_code == 200
    assert site.send(name, key=old, certificate=first).status_code == 403
    assert site.send(name, key=new, certificate=second).status_code == 200


def test_an_admin_cannot_approve_an_identity_bound_elsewhere(site, ca):
    site.configure("require")
    name, other, key, theirs = serial(), serial(), ec_key(), ec_key()
    assert site.send(name, key=key, certificate=make_certificate(ca, key, "shared-" + name)).status_code == 200
    assert site.admin("release", serialNumber=name).status_code == 200
    taken = make_certificate(ca, theirs, "shared-" + name)
    assert site.send(other, key=theirs, certificate=taken).status_code == 200
    site.query(
        "INSERT INTO device_credentials (fingerprint, serial_number, kind, identity, issuer) "
        "VALUES (%s, %s, 'certificate', %s, 'test-ca')",
        _fingerprint(key), name, "shared-" + name)
    assert site.admin("approve", fingerprint=_fingerprint(key)).status_code == 409


_SIGNING_TABLES = ("device_auth_state", "device_credentials", "device_nonces")


@pytest.fixture
def no_signing_tables(site):
    """The schema as it is when the upgrade did not run."""
    for table in _SIGNING_TABLES:
        site.query(f"ALTER TABLE {table} RENAME TO {table}_away")
    try:
        yield
    finally:
        for table in _SIGNING_TABLES:
            site.query(f"ALTER TABLE {table}_away RENAME TO {table}")


def _stored(site, name):
    return site.query("SELECT COUNT(*) FROM devices WHERE serial_number = %s", name)[0][0]


def test_record_takes_the_report_when_the_signing_tables_are_missing(
    site, no_signing_tables, caplog, monkeypatch
):
    monkeypatch.setattr(device_identity, "_failure_logged", None)
    site.configure("record", APPROVAL="first-use")
    name, other = serial(), serial()
    assert site.send(name).status_code == 200
    assert site.send(other, key=ec_key()).status_code == 200
    assert _stored(site, name) == 1 and _stored(site, other) == 1
    assert caplog.text.count("reports are accepted unchecked") == 1
    # With nothing but a signature, what cannot be checked is not let in.
    assert site.send(serial(), key=ec_key(), passphrase=False).status_code == 401


def test_enforce_does_not_take_a_report_it_cannot_check(site, no_signing_tables):
    site.configure("enforce", APPROVAL="first-use")
    name = serial()
    assert site.send(name).status_code == 500
    assert _stored(site, name) == 0


@pytest.mark.parametrize("mode", ["off", "record"])
def test_a_device_is_deleted_when_the_signing_tables_are_missing(site, mode):
    site.configure("off")
    name = serial()
    assert site.send(name).status_code == 200
    for table in _SIGNING_TABLES:
        site.query(f"ALTER TABLE {table} RENAME TO {table}_away")
    try:
        site.configure(mode)
        assert site.client.delete(f"/api/v1/device/{name}?confirm=true",
                                  headers=ADMIN).status_code == 200
    finally:
        for table in _SIGNING_TABLES:
            site.query(f"ALTER TABLE {table}_away RENAME TO {table}")
    assert _stored(site, name) == 0


def test_status_says_the_stage_without_reading_the_signing_tables(site, no_signing_tables):
    site.configure("record", TRUST_JSON="{")
    status = site.client.get(f"{ADMIN_API}/status", headers=ADMIN).json()
    assert status["configured"] == "record" and status["stage"] == "off"
    assert "could not be read" in status["configError"]
    assert status["migrations"] in ("current", "failed", "not_run")
    assert site.client.get(f"{ADMIN_API}/status", headers=PASSPHRASE).status_code == 403


def test_record_stores_the_serial_as_off_does(site):
    name = serial()
    site.configure("off")
    assert site.send(name).status_code == 200
    spelled = f"{name.lower()} "
    site.configure("record")
    assert site.send(spelled).status_code == 200
    assert _stored(site, spelled) == 1 and _stored(site, name) == 1


@pytest.mark.parametrize("first,then", [("off", "record"), ("record", "off")])
def test_a_retry_across_the_switch_is_still_a_duplicate(site, first, then):
    name = serial()
    retry = {"Idempotency-Key": uuid.uuid4().hex}
    body = site.body(name)
    site.configure(first)
    assert site.send(name, body=body, headers=retry).status_code == 200
    site.configure(then)
    assert site.send(name, body=body, headers=retry).json()["status"] == "duplicate"


@pytest.mark.parametrize("space", ["\t", "\n", "\u00a0"])
def test_a_stored_serial_with_odd_whitespace_is_still_the_same_device(site, space):
    name = serial()
    site.configure("off")
    assert site.send(name + space).status_code == 200
    site.configure("enforce", APPROVAL="first-use")
    assert site.send(name, key=ec_key()).status_code == 200
    assert site.query("SELECT COUNT(*) FROM devices WHERE serial_number LIKE %s",
                      name + "%")[0][0] == 1
    assert site.device(name + space)["signs"]


@pytest.mark.parametrize("how", ["certificate", "approved key"])
def test_unsigned_reports_do_not_reset_a_vouched_for_device(site, ca, how):
    site.configure("enforce", APPROVAL="manual")
    name, key = serial(), ec_key()
    certificate = make_certificate(ca, key, f"id-{name}") if how == "certificate" else None
    assert site.send(name, key=key, certificate=certificate).status_code == 200
    if how == "approved key":
        assert site.admin("approve", fingerprint=_fingerprint(key)).status_code == 200
        assert site.send(name, key=key).status_code == 200
    site.days_pass(name, 30)
    assert site.send(name).status_code == 200
    assert site.device(name)["lastProblem"] == "unsigned_report"
    assert site.send(name, key=key, certificate=certificate).status_code == 200
    assert site.device(name)["enforced"]
    assert site.send(name).status_code == 403


def test_junk_claims_do_not_shut_the_real_key_out(site):
    site.configure("record", APPROVAL="manual")
    name, first, real = serial(), ec_key(), ec_key()
    assert site.send(name, key=first).status_code == 200
    for _ in range(8):
        assert site.send(name, key=ec_key()).status_code == 200
    assert site.send(name, key=real).status_code == 200
    waiting = {k["fingerprint"] for k in site.keys(name) if k["status"] == "pending"}
    assert len(waiting) == 5
    # The first claim stays, and so does whichever was heard from last.
    assert {_fingerprint(first), _fingerprint(real)} <= waiting
    for _ in range(3):
        assert site.send(name, key=ec_key()).status_code == 200
        assert site.send(name, key=real).status_code == 200
    assert _fingerprint(real) in {k["fingerprint"] for k in site.keys(name)}


def test_a_revoked_key_is_approved_only_on_purpose(site, caplog):
    site.configure("require", APPROVAL="first-use")
    name, key = serial(), ec_key()
    assert site.send(name, key=key).status_code == 200
    assert site.admin("revoke", fingerprint=_fingerprint(key)).status_code == 200
    assert site.admin("approve", fingerprint=_fingerprint(key)).status_code == 409
    assert site.send(name, key=key).status_code == 403
    assert site.admin("approve", fingerprint=_fingerprint(key),
                      overrideRevocation=True).status_code == 200
    assert "Revocation of key" in caplog.text
    assert site.send(name, key=key).status_code == 200


def test_two_serials_cannot_claim_one_identity_at_once(site, database, ca):
    import threading

    site.configure("require")
    name, other, key, theirs = serial(), serial(), ec_key(), ec_key()
    identity = "twin-" + name
    body = site.body(name)
    headers = signed_headers(body, name, key, make_certificate(ca, key, identity))
    conn = _connect(database)
    cursor = conn.cursor()
    assert device_identity.admit(cursor, Headers(headers), body, name, "passphrase").rejected is None
    codes = []
    second = threading.Thread(target=lambda: codes.append(site.send(
        other, key=theirs, certificate=make_certificate(ca, theirs, identity)).status_code))
    second.start()
    second.join(2)
    waited = second.is_alive()
    conn.commit()
    conn.close()
    second.join(30)
    assert waited and codes == [403]
