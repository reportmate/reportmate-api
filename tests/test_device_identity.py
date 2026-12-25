"""Signature and certificate checks for signed reports (no database)."""

import datetime as dt
import hashlib
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.datastructures import Headers

import device_identity
from tests.device_signing_support import (
    TENANT, TENANT_OID, b64, ec_key, make_ca, make_certificate, now, public_der,
    pem, rsa_key, sign, signed_headers, trust_json, with_negative_serial,
)

BODY = b'{"metadata": {"serialNumber": "ABC123456"}}'
SERIAL = "ABC123456"


@pytest.fixture(scope="module")
def ca():
    return make_ca()


@pytest.fixture(scope="module")
def key():
    return ec_key()


@pytest.fixture
def configure(monkeypatch):
    def apply(**settings):
        values = {"MODE": "enforce", "APPROVAL": "off", "ENFORCE_AFTER_DAYS": "7",
                  "CLOCK_SKEW_SECONDS": "900", "TRUST_FILE": "", "TRUST_JSON": "",
                  "SERVER_NAMES": ""}
        values.update(settings)
        for name, value in values.items():
            monkeypatch.setattr(device_identity, name, value)
        device_identity.validate_config()

    apply()
    yield apply
    monkeypatch.undo()
    device_identity.validate_config()


def verify(headers, body=BODY):
    return device_identity.verify(Headers(headers), body)


def refused(headers, body=BODY):
    with pytest.raises(device_identity.CredentialRejected) as caught:
        verify(headers, body)
    return caught.value.reason


def test_signed_text_is_the_one_the_clients_build():
    # The same vector is asserted by the Windows and macOS clients.
    text = device_identity.signed_text(
        b"report", " abc123 ", "1790000000", "00112233445566778899aabbccddeeff",
        "Reports.Example.org", b"primary", b"backup", "GZIP", "key-1",
        "untrusted_key_replaced",
    )
    assert text == (
        b"ReportMate-Signature-v3\n"
        b"POST\n"
        b"/api/v1/events\n"
        b"845e91831319e89c4d656bdb80c278ac09a7230d61e5dfd2e1b1fbb436ac8917\n"
        b"gzip\n"
        b"key-1\n"
        b"ABC123\n"
        b"1790000000\n"
        b"00112233445566778899aabbccddeeff\n"
        b"reports.example.org\n"
        b"986a1b7135f4986150aa5fa0028feeaa66cdaf3ed6a00a355dd86e042f7fb494\n"
        b"54d00d867758cef816bc4685f58e327b949712b07ebd17c3485f3ffc9e9f5133\n"
        b"untrusted_key_replaced"
    )
    alone = device_identity.signed_text(b"report", "ABC123", "1", "n", "s", b"primary")
    assert alone.split(b"\n")[4:6] == [b"identity", b""]
    assert alone.endswith(b"\nnone")


@pytest.mark.parametrize("make", [ec_key, rsa_key])
def test_a_signature_over_the_bytes_sent_verifies(configure, make):
    private = make()
    proof = verify(signed_headers(BODY, SERIAL, private))
    assert proof.primary.kind == "key"
    assert proof.serial_number == SERIAL


def test_any_change_to_what_was_signed_is_refused(configure, key):
    headers = signed_headers(BODY, SERIAL, key)
    assert refused(headers, BODY + b" ") == "device_signature_invalid"
    for name, value in (
        ("X-Device-Serial", "OTHER1234"),
        ("X-Device-Nonce", "f" * 32),
        ("X-Device-Server", "other.example.org"),
        ("X-Device-Timestamp", str(int(headers["X-Device-Timestamp"]) + 1)),
    ):
        assert refused({**headers, name: value}) == "device_signature_invalid", name


def test_another_keys_signature_is_refused(configure, key):
    headers = signed_headers(BODY, SERIAL, key)
    headers["X-Device-Key"] = b64(public_der(ec_key()))
    assert refused(headers) == "device_signature_invalid"


@pytest.mark.parametrize("offset", [-1000, 1000])
def test_a_time_outside_the_window_is_refused_with_the_servers_time(configure, key, offset):
    headers = signed_headers(BODY, SERIAL, key, timestamp=time.time() + offset)
    with pytest.raises(device_identity.CredentialRejected) as caught:
        verify(headers)
    assert caught.value.reason == "device_signature_stale"
    assert "server's, which is 2" in caught.value.detail


def test_a_report_signed_for_another_server_is_refused(configure, key):
    configure(SERVER_NAMES="reports.example.org")
    assert verify(signed_headers(BODY, SERIAL, key))
    other = signed_headers(BODY, SERIAL, key, server="evil.example.net")
    assert refused(other) == "device_signature_other_server"


@pytest.mark.parametrize("make", [
    lambda: ec_key(ec.SECP384R1()),
    lambda: rsa_key(1024),
])
def test_other_key_types_are_refused(configure, make):
    private = make()
    headers = signed_headers(BODY, SERIAL, ec_key())
    headers["X-Device-Key"] = b64(public_der(private))
    assert refused(headers) == "device_key_unsupported"


@pytest.mark.parametrize("change", [
    {"X-Device-Key": "not base64!"},
    {"X-Device-Signature": ""},
    {"X-Device-Nonce": "short"},
    {"X-Device-Timestamp": "-5"},
    {"X-Device-Timestamp": "\u00b2"},
    {"X-Device-Key": "A" * 5000},
    {"X-Device-Certificate": "QUJD"},
])
def test_malformed_headers_are_refused(configure, key, change):
    assert refused({**signed_headers(BODY, SERIAL, key), **change}) == "device_signature_malformed"


def test_a_repeated_header_is_refused(configure, key):
    headers = signed_headers(BODY, SERIAL, key)
    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    raw.append((b"x-device-signature", b"QUJD"))
    with pytest.raises(device_identity.CredentialRejected) as caught:
        device_identity.verify(Headers(raw=raw), BODY)
    assert caught.value.reason == "device_signature_malformed"


def test_a_certificate_from_a_listed_ca_proves_its_identity(configure, ca):
    configure(TRUST_JSON=trust_json(ca, require={f"extension:{TENANT_OID}": TENANT.upper()}))
    private = rsa_key()
    certificate = make_certificate(ca, private, "device-id-1")
    key = verify(signed_headers(BODY, SERIAL, private, certificate)).primary
    assert (key.kind, key.identity, key.identity_is, key.issuer) == (
        "certificate", "device-id-1", "device-id", "test-ca")


def test_certificate_checks(configure, ca):
    configure(TRUST_JSON=trust_json(ca, require={f"extension:{TENANT_OID}": TENANT}))
    private = ec_key()

    def reason(certificate, signer=private):
        return refused(signed_headers(BODY, SERIAL, signer, certificate))

    impostor = make_ca()  # same name as the listed CA, another key
    assert reason(make_certificate(impostor, private, "d")) == "device_certificate_untrusted"
    assert reason(make_certificate(ca, private, "d", start=-10, days=5)) == "device_certificate_expired"
    assert reason(make_certificate(ca, private, "d", start=2)) == "device_certificate_expired"
    assert reason(make_certificate(ca, private, "d", client_auth=False)) == "device_certificate_unusable"
    assert reason(make_certificate(ca, private, "d", is_ca=True)) == "device_certificate_unusable"
    wrong = "99999999-2222-3333-4444-555555555555"
    assert reason(make_certificate(ca, private, "d", tenant=wrong)) == "device_certificate_untrusted"
    assert reason(make_certificate(ca, private, "d", tenant=None)) == "device_certificate_untrusted"
    # A good certificate presented by someone without its private key.
    assert reason(make_certificate(ca, private, "d"), ec_key()) == "device_signature_invalid"


def test_a_certificate_is_untrusted_without_a_trust_list(configure, ca):
    private = ec_key()
    certificate = make_certificate(ca, private, "d")
    assert refused(signed_headers(BODY, SERIAL, private, certificate)) == "device_certificate_untrusted"


def test_a_ca_with_a_serial_number_that_is_not_positive_is_still_loaded(configure, ca):
    # See requirements.txt: if this fails after a cryptography upgrade, a site that
    # lists such a CA would no longer start.
    authority = with_negative_serial(ca)
    assert authority[1].serial_number < 0
    configure(TRUST_JSON=trust_json(authority))
    private = ec_key()
    certificate = make_certificate(authority, private, "device-1")
    assert verify(signed_headers(BODY, SERIAL, private, certificate))


def write_crl(path, authority, serials=(), *, signer=None, next_update=1):
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(authority[1].subject)
               .last_update(now() - dt.timedelta(days=30))
               .next_update(now() + dt.timedelta(days=next_update)))
    for serial in serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial)
            .revocation_date(now() - dt.timedelta(days=1)).build())
    crl = builder.sign(signer or authority[0], hashes.SHA256())
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    time.sleep(0.01)
    return str(path)


def test_the_issuers_revocation_list_is_honoured_and_reread(configure, ca, tmp_path):
    private = ec_key()
    certificate = make_certificate(ca, private, "d")
    path = write_crl(tmp_path / "ca.crl", ca)
    configure(TRUST_JSON=trust_json(ca, revocation_list=path))
    assert verify(signed_headers(BODY, SERIAL, private, certificate))
    write_crl(tmp_path / "ca.crl", ca, [certificate.serial_number])
    assert refused(signed_headers(BODY, SERIAL, private, certificate)) == "device_certificate_revoked"


@pytest.mark.parametrize("fault", ["bad signature", "another CA's", "out of date", "gone", "junk"])
def test_without_a_current_signed_list_the_certificate_is_refused(configure, ca, tmp_path, fault):
    private = ec_key()
    certificate = make_certificate(ca, private, "d")
    path = tmp_path / "ca.crl"
    configure(TRUST_JSON=trust_json(ca, revocation_list=write_crl(path, ca)))
    if fault == "bad signature":
        write_crl(path, ca, signer=rsa_key())
    elif fault == "another CA's":
        write_crl(path, make_ca("Another CA"))
    elif fault == "out of date":
        write_crl(path, ca, next_update=-1)
    elif fault == "gone":
        path.unlink()
    else:
        path.write_text("-----BEGIN nothing")
    headers = signed_headers(BODY, SERIAL, private, certificate)
    assert refused(headers) == "device_revocation_unavailable"


def test_every_ca_of_an_entry_needs_a_list_it_signed(configure, ca, tmp_path):
    other = make_ca("Another CA")
    both = {"ca_certificates": [pem(ca[1]), pem(other[1])]}
    first = write_crl(tmp_path / "first.crl", ca)
    second = write_crl(tmp_path / "second.crl", other)
    with pytest.raises(RuntimeError, match="no revocation list signed by"):
        configure(TRUST_JSON=trust_json(ca, revocation_list=first, **both))
    with pytest.raises(RuntimeError, match="bad signature"):
        forged = write_crl(tmp_path / "forged.crl", ca, signer=other[0])
        configure(TRUST_JSON=trust_json(ca, revocation_list=forged))
    configure(TRUST_JSON=trust_json(ca, revocation_list=[first, second], **both))
    private = ec_key()
    assert verify(signed_headers(BODY, SERIAL, private, make_certificate(other, private, "d")))


def test_a_partial_list_is_not_taken_for_the_whole_one(configure, ca, tmp_path):
    crl = (x509.CertificateRevocationListBuilder()
           .issuer_name(ca[1].subject)
           .last_update(now()).next_update(now() + dt.timedelta(days=1))
           .add_extension(x509.DeltaCRLIndicator(1), critical=True)
           .sign(ca[0], hashes.SHA256()))
    path = tmp_path / "delta.crl"
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(RuntimeError, match="partial revocation list"):
        configure(TRUST_JSON=trust_json(ca, revocation_list=str(path)))


def test_two_cas_of_one_name_each_have_their_own_list(configure, tmp_path):
    old, new = make_ca(), make_ca()
    lists = [write_crl(tmp_path / "old.crl", old), write_crl(tmp_path / "new.crl", new)]
    configure(TRUST_JSON=trust_json(
        old, revocation_list=lists, ca_certificates=[pem(old[1]), pem(new[1])]))
    for authority in (old, new):
        private = ec_key()
        certificate = make_certificate(authority, private, "d")
        assert verify(signed_headers(BODY, SERIAL, private, certificate))


def test_a_bad_second_key_does_not_cost_the_report_its_first(configure, key):
    headers = signed_headers(BODY, SERIAL, key, backup=ec_key())
    headers["X-Device-Backup-Signature"] = b64(sign(ec_key(), b"other"))
    proof = verify(headers)
    assert proof.backup is None


@pytest.mark.parametrize("settings, message", [
    ({"APPROVAL": "yes"}, "not supported"),
    ({"ENFORCE_AFTER_DAYS": "-1"}, "DEVICE_ENFORCE_AFTER_DAYS"),
    ({"CLOCK_SKEW_SECONDS": "86400"}, "DEVICE_CLOCK_SKEW_SECONDS"),
    ({"MODE": "require"}, "would refuse every report"),
    ({"TRUST_JSON": "{"}, "could not be read"),
    ({"TRUST_JSON": '[{"name": "x", "ca_certificates": [], "requires": {}}]'}, "unknown field"),
    ({"TRUST_JSON": '[{"name": "x", "ca_certificates": []}]'}, "at least one CA"),
])
def test_settings_that_would_not_do_what_they_say_are_refused(configure, settings, message):
    with pytest.raises(RuntimeError, match=message):
        configure(**settings)


@pytest.mark.parametrize("settings", [
    {"APPROVAL": "yes"},
    {"ENFORCE_AFTER_DAYS": "-1"},
    {"CLOCK_SKEW_SECONDS": "soon"},
    {"TRUST_JSON": "{"},
    {"TRUST_JSON": "[1]"},
    {"TRUST_JSON": '[{"name": "x", "ca_certificates": [1]}]'},
    {"TRUST_JSON": '[{"name": "x", "ca_certificates": ["-----BEGIN CERTIFICATE-----"]}]'},
    {"TRUST_FILE": "/nowhere/trust.json"},
])
def test_a_bad_setting_stops_only_the_stages_that_can_refuse(configure, settings, caplog):
    for mode in ("enforce", "require"):
        with pytest.raises(Exception):
            configure(MODE=mode, **settings)
    configure(MODE="record", **settings)
    assert not device_identity.enabled() and device_identity.stage() == "off"
    assert device_identity.config_error()
    assert "Signed reports are turned off" in caplog.text
    caplog.clear()
    configure(MODE="off", **settings)
    assert not device_identity.enabled() and device_identity.config_error() is None
    assert caplog.text == ""


def test_an_unknown_stage_starts_with_signing_off(configure):
    configure(MODE="accept")
    assert device_identity.stage() == "off"
    assert "not supported" in device_identity.config_error()


def test_a_certificate_signed_with_a_weak_hash_is_refused(configure, key, ca):
    configure(TRUST_JSON=trust_json(ca))
    weak = make_certificate(ca, key, "id-weak", algorithm=hashes.SHA224())
    headers = signed_headers(BODY, SERIAL, key, weak)
    assert refused(headers) == "device_certificate_unusable"


def test_a_guid_extension_reads_the_same_wrapped_or_raw():
    import uuid

    raw = uuid.UUID(TENANT).bytes_le
    assert TENANT in device_identity._extension_forms(raw)
    assert TENANT in device_identity._extension_forms(b"\x04\x10" + raw)
    assert "device-1" in device_identity._extension_forms(b"\x0c\x08device-1")


def test_a_swapped_second_key_breaks_the_first_signature(configure, key):
    headers = signed_headers(BODY, SERIAL, key, backup=ec_key())
    other = signed_headers(BODY, SERIAL, ec_key(), backup=ec_key(),
                           nonce=headers["X-Device-Nonce"],
                           timestamp=int(headers["X-Device-Timestamp"]))
    swapped = {**headers,
               "X-Device-Backup-Key": other["X-Device-Backup-Key"],
               "X-Device-Backup-Signature": other["X-Device-Backup-Signature"]}
    assert refused(swapped) == "device_signature_invalid"


def test_second_key_headers_cannot_be_stripped_or_added(configure, key):
    with_backup = signed_headers(BODY, SERIAL, key, backup=ec_key())
    stripped = {k: v for k, v in with_backup.items() if not k.startswith("X-Device-Backup")}
    assert refused(stripped) == "device_signature_invalid"
    alone = signed_headers(BODY, SERIAL, key)
    added = {**alone,
             "X-Device-Backup-Key": with_backup["X-Device-Backup-Key"],
             "X-Device-Backup-Signature": with_backup["X-Device-Backup-Signature"]}
    assert refused(added) == "device_signature_invalid"


def test_a_second_key_cannot_be_moved_to_another_first_key(configure, key):
    """Someone with a captured report signs it with their own key and keeps the
    device's second signature, hoping the second key vouches for theirs."""
    own = ec_key()
    captured = signed_headers(BODY, SERIAL, key, backup=own)
    thief = signed_headers(BODY, SERIAL, ec_key(), backup=own,
                           nonce=captured["X-Device-Nonce"],
                           timestamp=int(captured["X-Device-Timestamp"]))
    forged = {**thief, "X-Device-Backup-Signature": captured["X-Device-Backup-Signature"]}
    assert verify(forged).backup is None


@pytest.mark.parametrize("change", [
    {"Content-Encoding": "deflate"},
    {"Idempotency-Key": "another"},
])
def test_other_headers_the_server_acts_on_are_signed(configure, key, change):
    headers = signed_headers(BODY, SERIAL, key, encoding="gzip", idempotency_key="one")
    assert verify(headers)
    assert refused({**headers, **change}) == "device_signature_invalid"
    assert refused({k: v for k, v in headers.items() if k not in change}) == "device_signature_invalid"


def test_the_earlier_signature_version_is_not_accepted(configure, key):
    own = ec_key()
    headers = signed_headers(BODY, SERIAL, key, backup=own)
    old = "\n".join((
        "ReportMate-Signature-v1", "POST", "/api/v1/events",
        hashlib.sha256(BODY).hexdigest(), SERIAL, headers["X-Device-Timestamp"],
        headers["X-Device-Nonce"], headers["X-Device-Server"],
    )).encode()
    headers["X-Device-Signature"] = b64(sign(key, old))
    headers["X-Device-Backup-Signature"] = b64(sign(own, old))
    assert refused(headers) == "device_signature_invalid"
