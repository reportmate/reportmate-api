"""The Amazon RDS certificate bundle the image ships (db_tls.py).

RDS certificates chain to Amazon's RDS authorities, which are not in the system
trust store, so both database connections trust the bundle as well. A throwaway
authority stands in for it here, and the handshakes run in memory.
"""

import datetime
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import db_tls
import dependencies
from test_migration_tls import _connect_args

PATHS = {
    "api": lambda: dependencies._parse_database_url("postgresql://u:p@h/db")["ssl_context"],
    "migration": lambda: _connect_args()["ssl_context"],
}


def _certificate(subject, key, issuer, issuer_key, extensions):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign(issuer_key, hashes.SHA256())


def _pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM)


def _authority(directory, name):
    """A CA file, and the chain and key of a server certificate for ``db.test``."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _certificate(
        name, ca_key, name, ca_key, [(x509.BasicConstraints(True, None), True)]
    )
    key = ec.generate_private_key(ec.SECP256R1())
    server = _certificate(
        "db.test",
        key,
        name,
        ca_key,
        [
            (x509.SubjectAlternativeName([x509.DNSName("db.test")]), False),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
        ],
    )
    ca_file = directory / f"{name}.pem"
    ca_file.write_bytes(_pem(ca))
    server_file = directory / f"{name}-server.pem"
    server_file.write_bytes(
        _pem(server)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(ca_file), str(server_file)


def _handshake(client_context, server_file, host="db.test"):
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(server_file)
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context.wrap_bio(to_client, to_server, server_hostname=host)
    server = server_context.wrap_bio(to_server, to_client, server_side=True)
    pending = [client, server]
    for _ in range(10):
        for side in list(pending):
            try:
                side.do_handshake()
                pending.remove(side)
            except ssl.SSLWantReadError:
                pass
        if not pending:
            return
    raise AssertionError("handshake did not finish")


def _names(context):
    return {dict(pair[0] for pair in c["subject"]).get("commonName") for c in context.get_ca_certs()}


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    for name in ("DB_SSL", "DB_SSL_VERIFY", "DB_SSL_ROOT_CERT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(db_tls, "RDS_CA_BUNDLE", str(tmp_path / "no-bundle.pem"))


@pytest.fixture
def bundle(monkeypatch, tmp_path):
    ca_file, server_file = _authority(tmp_path, "bundled-ca")
    monkeypatch.setattr(db_tls, "RDS_CA_BUNDLE", ca_file)
    return server_file


@pytest.mark.parametrize("path", PATHS)
def test_the_shipped_bundle_is_trusted_by_default(bundle, path):
    context = PATHS[path]()
    assert "bundled-ca" in _names(context)
    _handshake(context, bundle)


@pytest.mark.parametrize("path", PATHS)
def test_the_system_store_stays_trusted_beside_the_bundle(bundle, path):
    system = ssl.create_default_context().cert_store_stats()["x509_ca"]
    assert PATHS[path]().cert_store_stats()["x509_ca"] == system + 1


@pytest.mark.parametrize("path", PATHS)
def test_hostname_is_still_checked(bundle, path):
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(PATHS[path](), bundle, host="other.test")


@pytest.mark.parametrize("path", PATHS)
def test_without_the_bundle_file_the_system_store_is_used(tmp_path, path):
    _, server_file = _authority(tmp_path, "unknown-ca")
    context = PATHS[path]()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(context, server_file)


@pytest.mark.parametrize("path", PATHS)
def test_a_root_certificate_replaces_the_default(monkeypatch, tmp_path, bundle, path):
    ca_file, server_file = _authority(tmp_path, "private-ca")
    monkeypatch.setenv("DB_SSL_ROOT_CERT", ca_file)
    context = PATHS[path]()
    assert _names(context) == {"private-ca"}
    _handshake(context, server_file)
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(context, bundle)


@pytest.mark.parametrize("value", ["false", "0", "no", "disable"])
@pytest.mark.parametrize("path", PATHS)
def test_an_opt_out_ignores_the_bundle(monkeypatch, bundle, path, value):
    monkeypatch.setenv("DB_SSL_VERIFY", value)
    assert PATHS[path]() is True
