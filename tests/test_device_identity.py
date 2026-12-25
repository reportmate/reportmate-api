"""Signature and certificate checks for signed reports (no database)."""

import datetime as dt
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.datastructures import Headers

import device_identity
from tests.device_signing_support import (
    TENANT, TENANT_OID, b64, ec_key, make_ca, make_certificate, now, public_der,
    rsa_key, sign, signed_headers, trust_json,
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
        values = {"MODE": "record", "APPROVAL": "off", "ENFORCE_AFTER_DAYS": "7",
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
        "Reports.Example.org",
    )
    assert text == (
        b"ReportMate-Signature-v1\nPOST\n/api/v1/events\n"
        b"845e91831319e89c4d656bdb80c278ac09a7230d61e5dfd2e1b1fbb436ac8917\n"
        b"ABC123\n1790000000\n00112233445566778899aabbccddeeff\nreports.example.org"
    )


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


def test_the_issuers_revocation_list_is_honoured_and_reread(configure, ca, tmp_path):
    private = ec_key()
    certificate = make_certificate(ca, private, "d")
    path = tmp_path / "ca.crl"

    def write(serials):
        builder = (x509.CertificateRevocationListBuilder()
                   .issuer_name(ca[1].subject)
                   .last_update(now()).next_update(now() + dt.timedelta(days=1)))
        for serial in serials:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial)
                .revocation_date(now()).build())
        path.write_bytes(builder.sign(ca[0], hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

    write([])
    configure(TRUST_JSON=trust_json(ca, revocation_list=str(path)))
    assert verify(signed_headers(BODY, SERIAL, private, certificate))
    time.sleep(0.01)
    write([certificate.serial_number])
    assert refused(signed_headers(BODY, SERIAL, private, certificate)) == "device_certificate_revoked"


def test_a_bad_second_key_does_not_cost_the_report_its_first(configure, key):
    headers = signed_headers(BODY, SERIAL, key, backup=ec_key())
    headers["X-Device-Backup-Signature"] = b64(sign(ec_key(), b"other"))
    proof = verify(headers)
    assert proof.backup is None


@pytest.mark.parametrize("settings, message", [
    ({"MODE": "accept"}, "not supported"),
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


def test_off_is_the_default_and_loads_nothing(configure):
    configure(MODE="off", TRUST_JSON="not even json")
    assert not device_identity.enabled()


def test_a_guid_extension_reads_the_same_wrapped_or_raw():
    import uuid

    raw = uuid.UUID(TENANT).bytes_le
    assert TENANT in device_identity._extension_forms(raw)
    assert TENANT in device_identity._extension_forms(b"\x04\x10" + raw)
    assert "device-1" in device_identity._extension_forms(b"\x0c\x08device-1")
