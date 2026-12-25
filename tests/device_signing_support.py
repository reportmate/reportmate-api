"""Keys, certificates and signed headers for the signed-report tests."""

import base64
import datetime as dt
import json
import secrets
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import device_identity

TENANT = "11111111-2222-3333-4444-555555555555"
TENANT_OID = "1.3.6.1.4.1.99999.1"


def now():
    return dt.datetime.now(dt.timezone.utc)


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def ec_key(curve=None):
    return ec.generate_private_key(curve or ec.SECP256R1())


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def make_ca(name="Test Device CA"):
    key = rsa_key()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(_name(name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=900))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def with_negative_serial(ca):
    """The CA again with a serial number that is not positive, as some real ones have.

    The library will not build one, so the top bit of the serial is set in the
    encoded certificate and the result is signed again.
    """
    key, _ = ca
    name = _name("Negative Serial CA")
    serial = 0x40 << 120
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=900))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    original = certificate.tbs_certificate_bytes
    encoded = serial.to_bytes(16, "big")
    changed = original.replace(encoded, bytes([0xC0]) + encoded[1:])
    signature = certificate.signature
    der = certificate.public_bytes(serialization.Encoding.DER)
    der = der.replace(original, changed).replace(signature, sign(key, changed))
    return key, x509.load_der_x509_certificate(der)


def make_certificate(
    ca, key, common_name, *, days=365, start=-1, client_auth=True, is_ca=False, tenant=TENANT,
    algorithm=None,
):
    ca_key, ca_certificate = ca
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() + dt.timedelta(days=start))
        .not_valid_after(now() + dt.timedelta(days=start + days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    usage = ExtendedKeyUsageOID.CLIENT_AUTH if client_auth else ExtendedKeyUsageOID.SERVER_AUTH
    builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    if tenant:
        # A GUID stored as 16 raw bytes, the way some issuers write one.
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier(TENANT_OID), uuid.UUID(tenant).bytes_le),
            critical=False,
        )
    return builder.sign(ca_key, algorithm or hashes.SHA256())


def pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def trust_json(ca, **fields):
    entry = {"name": "test-ca", "ca_certificates": [pem(ca[1])], "identity_is": "device-id"}
    entry.update(fields)
    return json.dumps([entry])


def public_der(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def sign(key, text):
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(text, padding.PKCS1v15(), hashes.SHA256())
    return key.sign(text, ec.ECDSA(hashes.SHA256()))


def b64(data):
    return base64.b64encode(data).decode("ascii")


def signed_headers(
    body, serial, key, certificate=None, backup=None,
    timestamp=None, nonce=None, server="reports.example.org",
    encoding="", idempotency_key="", problem="",
):
    timestamp = str(int(time.time() if timestamp is None else timestamp))
    nonce = nonce or secrets.token_hex(16)
    if certificate is None:
        name, der = "X-Device-Key", public_der(key)
    else:
        name, der = "X-Device-Certificate", certificate.public_bytes(serialization.Encoding.DER)
    backup_der = None if backup is None else public_der(backup)
    text = device_identity.signed_text(
        body, serial, timestamp, nonce, server, der, backup_der, encoding, idempotency_key, problem
    )
    headers = {
        "X-Device-Serial": serial,
        "X-Device-Timestamp": timestamp,
        "X-Device-Nonce": nonce,
        "X-Device-Server": server,
        "X-Device-Signature": b64(sign(key, text)),
        name: b64(der),
    }
    if backup is not None:
        headers["X-Device-Backup-Key"] = b64(backup_der)
        headers["X-Device-Backup-Signature"] = b64(sign(backup, text))
    if encoding:
        headers["Content-Encoding"] = encoding
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    if problem:
        headers["X-Device-Problem"] = problem
    return headers
