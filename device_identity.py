"""Signed reports: which device sent this one.

Each device signs every report with a private key only it holds. The key is a
certificate from an issuer the site lists, or a key the ReportMate client made
for itself. The API checks the signature over the bytes it received and
remembers which key belongs to which serial number.

Off unless DEVICE_CREDENTIALS says otherwise. See wiki/Device-Credentials.md.
"""

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, NamedTuple, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

logger = logging.getLogger(__name__)

#: off: signature headers are ignored.
#: record: signatures are checked and remembered; nothing is refused that
#:     would have been accepted without one.
#: enforce: a serial that has signed for DEVICE_ENFORCE_AFTER_DAYS must keep
#:     signing; every other serial is treated as in record.
#: require: every report must be signed.
MODES = ("off", "record", "enforce", "require")
#: What happens to a self-made key nobody has vouched for.
APPROVALS = ("off", "manual", "first-use")

MODE = os.getenv("DEVICE_CREDENTIALS", "").strip().lower() or "off"
APPROVAL = os.getenv("DEVICE_KEY_APPROVAL", "").strip().lower() or "off"
ENFORCE_AFTER_DAYS = os.getenv("DEVICE_ENFORCE_AFTER_DAYS", "").strip() or "7"
CLOCK_SKEW_SECONDS = os.getenv("DEVICE_CLOCK_SKEW_SECONDS", "").strip() or "900"
TRUST_FILE = os.getenv("DEVICE_TRUST_FILE", "").strip()
TRUST_JSON = os.getenv("DEVICE_TRUST_JSON", "").strip()
#: Host names this server is known by. When set, a report signed for another
#: server is not accepted, so it cannot be passed on from one server to another.
SERVER_NAMES = os.getenv("DEVICE_SERVER_NAMES", "").strip()

SIGNATURE_VERSION = "ReportMate-Signature-v3"
SIGNED_PATH = "/api/v1/events"

CERTIFICATE_HEADER = "X-Device-Certificate"
KEY_HEADER = "X-Device-Key"
SIGNATURE_HEADER = "X-Device-Signature"
BACKUP_KEY_HEADER = "X-Device-Backup-Key"
BACKUP_SIGNATURE_HEADER = "X-Device-Backup-Signature"
TIMESTAMP_HEADER = "X-Device-Timestamp"
NONCE_HEADER = "X-Device-Nonce"
SERIAL_HEADER = "X-Device-Serial"
SERVER_HEADER = "X-Device-Server"
# Not signature headers, but the handler acts on them, so they are signed too.
ENCODING_HEADER = "Content-Encoding"
IDEMPOTENCY_HEADER = "Idempotency-Key"
# A label a client adds when signing did not go as set up. It is a line of the
# signed text, so on a signed report it cannot be added, changed or removed. A
# client that cannot sign sends it bare: a hint nobody has proved, shown as such.
# Like the client version it grants and refuses nothing either way.
PROBLEM_HEADER = "X-Device-Problem"
# Answered on a report whose replaced-key label was kept. A client says the label
# until it sees this: any other success may come from something that never kept it.
RECORDED_HEADER = "X-Device-Problem-Recorded"
REPLACED_KEY = "untrusted_key_replaced"
_CLIENT_PROBLEMS = ("no_key", "signing_failed", "untrusted_key_replaced")

_PROOF_HEADERS = (
    CERTIFICATE_HEADER, KEY_HEADER, SIGNATURE_HEADER,
    BACKUP_KEY_HEADER, BACKUP_SIGNATURE_HEADER,
)

# Bounds on what is read before anything has been authenticated.
_MAX_CERTIFICATE_CHARS = 8192
_MAX_KEY_CHARS = 1024
_MAX_SIGNATURE_CHARS = 1024
_RSA_BITS = (2048, 4096)
_MAX_PENDING_PER_SERIAL = 5
_STRONG_HASHES = (hashes.SHA256, hashes.SHA384, hashes.SHA512)
_FAILURE_LOG_SECONDS = 300

# What str.strip() removes, for the database to remove too.
_SQL_SPACES = "E'" + "".join(
    f"\\u{code:04x}" for code in range(0x3001) if chr(code).isspace()
) + "'"


class CredentialRejected(Exception):
    def __init__(
        self, reason: str, detail: str, status_code: int = 403,
        fingerprint: Optional[str] = None, cert_serial: Optional[str] = None,
    ):
        super().__init__(detail)
        # The key a revoked certificate holds.
        self.fingerprint = fingerprint
        self.cert_serial = cert_serial
        self.reason = reason
        self.detail = detail
        self.status_code = status_code


class Key(NamedTuple):
    fingerprint: str
    kind: str  # "certificate" or "key"
    public_key: str
    identity: Optional[str] = None
    identity_is: Optional[str] = None  # "serial" or "device-id"
    issuer: Optional[str] = None
    subject: Optional[str] = None
    expires_at: Optional[datetime] = None
    # A certificate's own serial number and the listed CA that signed it, kept so
    # the CA's revocation list can be asked about it later.
    cert_serial: Optional[str] = None
    cert_ca: Optional[str] = None


class Proof(NamedTuple):
    primary: Key
    backup: Optional[Key]
    nonce: str
    serial_number: str


class Trust(NamedTuple):
    name: str
    certificates: list
    identity: str
    identity_is: str
    require: dict
    revocation_list: tuple


class Verdict(NamedTuple):
    rejected: Optional[CredentialRejected]
    alerts: List[str]
    # Kept apart from the alerts: the failure list holds one row per reason for a
    # while, and this is said only once.
    replaced: Optional[str] = None


# ── Configuration ───────────────────────────────────────────────

_trust: List[Trust] = []
_crl_cache: dict = {}
# Why signing was turned off at startup, when its settings could not be used.
_config_error: Optional[str] = None
_failure_logged: Optional[float] = None


def enabled() -> bool:
    return _config_error is None and MODE in MODES and MODE != "off"


def stage() -> str:
    """The stage in effect, which is off when the settings could not be used."""
    return MODE if enabled() else "off"


def may_refuse() -> bool:
    """Whether signing is allowed to cost a report. In off and record it never is."""
    return stage() in ("enforce", "require")


def config_error() -> Optional[str]:
    return _config_error


def log_failure(error: Exception) -> None:
    """Say, at most once in a while, that a report went in unchecked."""
    global _failure_logged
    now = time.monotonic()
    if _failure_logged is None or now - _failure_logged >= _FAILURE_LOG_SECONDS:
        _failure_logged = now
        logger.error(
            "[DEVICE-KEY] The signature check failed; reports are accepted unchecked: %s: %s",
            type(error).__name__, error,
        )


def enforce_after() -> timedelta:
    return timedelta(days=int(ENFORCE_AFTER_DAYS))


def skew() -> int:
    return int(CLOCK_SKEW_SECONDS)


def server_names() -> set:
    return {n.strip().lower() for n in SERVER_NAMES.split(",") if n.strip()}


def validate_config() -> None:
    """Load the trust list and check the settings.

    Off reads none of them. A setting that would not do what it says stops the
    start under enforce and require, and otherwise turns signing off.
    """
    global _trust, _config_error
    _trust = []
    _config_error = None
    _crl_cache.clear()
    if MODE == "off":
        return
    try:
        _trust = _check_settings()
    except Exception as error:
        if MODE in ("enforce", "require"):
            raise
        _config_error = str(error)
        logger.error("[DEVICE-KEY] Signed reports are turned off: %s", error)


def _check_settings() -> List[Trust]:
    if MODE not in MODES:
        raise RuntimeError(
            f"DEVICE_CREDENTIALS={MODE!r} is not supported; use one of {', '.join(MODES)}."
        )
    if APPROVAL not in APPROVALS:
        raise RuntimeError(
            f"DEVICE_KEY_APPROVAL={APPROVAL!r} is not supported; use one of {', '.join(APPROVALS)}."
        )
    for name, value, least, most in (
        ("DEVICE_ENFORCE_AFTER_DAYS", ENFORCE_AFTER_DAYS, 0, 3650),
        ("DEVICE_CLOCK_SKEW_SECONDS", CLOCK_SKEW_SECONDS, 30, 3600),
    ):
        if not value.isdigit() or not least <= int(value) <= most:
            raise RuntimeError(f"{name} must be a whole number from {least} to {most}.")
    trust = load_trust()
    if MODE == "require" and not trust and APPROVAL == "off":
        raise RuntimeError(
            "DEVICE_CREDENTIALS=require with no trust list and DEVICE_KEY_APPROVAL=off "
            "would refuse every report."
        )
    return trust


def load_trust() -> List[Trust]:
    if TRUST_FILE and TRUST_JSON:
        raise RuntimeError("Set DEVICE_TRUST_FILE or DEVICE_TRUST_JSON, not both.")
    if not TRUST_FILE and not TRUST_JSON:
        return []
    try:
        if TRUST_FILE:
            with open(TRUST_FILE, encoding="utf-8") as handle:
                entries = json.load(handle)
        else:
            entries = json.loads(TRUST_JSON)
        if not isinstance(entries, list):
            raise ValueError("the trust list must be a JSON array")
        trust = [_trust_entry(entry) for entry in entries]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise RuntimeError(f"The device trust list could not be read: {error}") from error
    if len({entry.name for entry in trust}) != len(trust):
        raise RuntimeError("Two entries in the device trust list have the same name.")
    return trust


def _trust_entry(entry: dict) -> Trust:
    unknown = set(entry) - {
        "name", "ca_certificates", "identity", "identity_is", "require", "revocation_list",
    }
    if unknown:
        # A misspelt "require" would silently trust more than was meant.
        raise ValueError(f"unknown field(s) {', '.join(sorted(unknown))}")
    name = str(entry["name"]).strip()
    certificates = []
    for source in entry["ca_certificates"]:
        if "-----BEGIN" in source:
            pem = source.encode("ascii")
        else:
            with open(source, "rb") as handle:
                pem = handle.read()
        if b"-----BEGIN" in pem:
            certificates.extend(x509.load_pem_x509_certificates(pem))
        else:
            certificates.append(x509.load_der_x509_certificate(pem))
    identity = str(entry.get("identity", "subject:CN"))
    identity_is = str(entry.get("identity_is", "serial"))
    require = dict(entry.get("require") or {})
    if not name or not certificates:
        raise ValueError("each entry needs a name and at least one CA certificate")
    if identity_is not in ("serial", "device-id"):
        raise ValueError("identity_is must be serial or device-id")
    for selector in [identity, *require]:
        _check_selector(selector)
    lists = entry.get("revocation_list") or ()
    lists = (lists,) if isinstance(lists, str) else tuple(lists)
    trust = Trust(name, certificates, identity, identity_is, require, lists)
    if lists:
        # A CA without a list it signed would have every certificate refused.
        now = datetime.now(timezone.utc)
        for authority in certificates:
            found = _lists_signed_by(trust, authority)
            subject = authority.subject.rfc4514_string()
            if not found:
                raise ValueError(f"no revocation list signed by {subject} is given")
            if _out_of_date(found, now):
                logger.warning("[DEVICE-KEY] The revocation list of %s is out of date", subject)
    return trust


def _revocation_lists(path: str) -> list:
    """The CRLs in the file at path, read again when it changes."""
    stamp = os.stat(path).st_mtime_ns
    cached = _crl_cache.get(path)
    if cached and cached[0] == stamp:
        return cached[1]
    with open(path, "rb") as handle:
        data = handle.read()
    if b"-----BEGIN" in data:
        blocks = re.findall(
            rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", data, re.DOTALL
        )
        lists = [x509.load_pem_x509_crl(block) for block in blocks]
    else:
        lists = [x509.load_der_x509_crl(data)]
    if not lists:
        raise ValueError(f"{path} holds no revocation list")
    for crl in lists:
        _refuse_partial_list(path, crl)
    _crl_cache[path] = (stamp, lists)
    return lists


def _refuse_partial_list(path: str, crl) -> None:
    """A delta or partitioned list leaves certificates out, and reading one as
    the whole list would call them good."""
    for extension in crl.extensions:
        value = extension.value
        if isinstance(value, x509.DeltaCRLIndicator) or (
            isinstance(value, x509.IssuingDistributionPoint)
            and (
                value.only_contains_user_certs
                or value.only_contains_ca_certs
                or value.only_contains_attribute_certs
                or value.only_some_reasons
                or value.indirect_crl
            )
        ):
            raise ValueError(f"{path} holds a partial revocation list; give the complete one")


def _lists_signed_by(trust: Trust, authority) -> list:
    """The entry's CRLs that this CA signed.

    A list in the CA's name that no listed CA of that name signed is an error, not
    another CA's list: skipping it would read as nothing revoked.
    """
    found = []
    namesakes = [c for c in trust.certificates if c.subject == authority.subject]
    for path in trust.revocation_list:
        for crl in _revocation_lists(path):
            if crl.issuer != authority.subject:
                continue
            signers = [c for c in namesakes if crl.is_signature_valid(c.public_key())]
            if not signers:
                raise ValueError(f"the revocation list in {path} has a bad signature")
            if authority in signers:
                found.append(crl)
    return found


def _out_of_date(lists: list, now: datetime) -> bool:
    return not any(crl.next_update_utc and now <= crl.next_update_utc for crl in lists)


def _check_revocation(trust: Trust, authority, cert_serial: int, now: datetime) -> None:
    """Refuse a revoked certificate, and any certificate while there is no current
    list to say whether it is. An entry with no revocation_list is not checked."""
    if not trust.revocation_list:
        return
    try:
        lists = _lists_signed_by(trust, authority)
    except (OSError, ValueError, TypeError) as error:
        logger.error("[DEVICE-KEY] A revocation list could not be used: %s", error)
        lists = []
    if any(crl.get_revoked_certificate_by_serial_number(cert_serial) for crl in lists):
        raise CredentialRejected(
            "device_certificate_revoked", "The issuer has revoked the certificate."
        )
    if not lists or _out_of_date(lists, now):
        logger.error("[DEVICE-KEY] No current revocation list for %s", trust.name)
        raise CredentialRejected(
            "device_revocation_unavailable",
            "The server has no current revocation list for the certificate's issuer.",
        )


# ── Certificate fields ──────────────────────────────────────────

_SUBJECT_ATTRIBUTES = {
    "cn": NameOID.COMMON_NAME,
    "serialnumber": NameOID.SERIAL_NUMBER,
    "o": NameOID.ORGANIZATION_NAME,
    "ou": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "uid": NameOID.USER_ID,
}
_SAN_TYPES = {
    "dns": x509.DNSName,
    "uri": x509.UniformResourceIdentifier,
    "email": x509.RFC822Name,
}
_OID = re.compile(r"[0-2](\.\d+)+")


def _check_selector(selector: str) -> None:
    source, _, name = selector.partition(":")
    if source == "subject" and (name.lower() in _SUBJECT_ATTRIBUTES or _OID.fullmatch(name)):
        return
    if source == "san" and name.lower() in _SAN_TYPES:
        return
    if source == "extension" and _OID.fullmatch(name):
        return
    raise ValueError(
        f"{selector!r} is not a certificate field; use subject:CN, san:dns or extension:<oid>"
    )


def _extension(certificate, oid):
    try:
        return certificate.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return None


def _extension_forms(raw: bytes) -> List[str]:
    """The ways a private extension's value can be read: the string it holds, a
    GUID stored as 16 bytes, and the bytes in hex."""
    content = raw
    forms = []
    if len(raw) == 16:
        forms.append(str(uuid.UUID(bytes_le=raw)))
    # One DER wrapper (OCTET STRING or a string type) around the value, if any.
    if len(raw) >= 2 and raw[0] in (0x04, 0x0C, 0x13, 0x16) and raw[1] == len(raw) - 2:
        content = raw[2:]
    try:
        text = content.decode("ascii")
        if text.isprintable() and text:
            forms.append(text)
    except UnicodeDecodeError:
        pass
    if len(content) == 16:
        forms.append(str(uuid.UUID(bytes_le=content)))
    forms.append(content.hex())
    return forms


def _field_values(certificate, selector: str) -> List[List[str]]:
    """Every value of a field, each as the list of ways it can be read."""
    source, _, name = selector.partition(":")
    if source == "subject":
        oid = _SUBJECT_ATTRIBUTES.get(name.lower()) or x509.ObjectIdentifier(name)
        return [[str(a.value)] for a in certificate.subject.get_attributes_for_oid(oid)]
    if source == "san":
        names = _extension(certificate, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        if names is None:
            return []
        return [[value] for value in names.get_values_for_type(_SAN_TYPES[name.lower()])]
    value = _extension(certificate, x509.ObjectIdentifier(name))
    if not isinstance(value, x509.UnrecognizedExtension):
        return []
    return [_extension_forms(value.value)]


def _requirements_met(certificate, require: dict) -> bool:
    for selector, wanted in require.items():
        wanted = str(wanted).casefold()
        if not any(
            wanted in (form.casefold() for form in forms)
            for forms in _field_values(certificate, selector)
        ):
            return False
    return True


# ── Verification (no database) ──────────────────────────────────


def normalize_serial(serial_number: str) -> str:
    return (serial_number or "").strip().upper()


def present(headers) -> bool:
    """Whether a request tries to sign at all."""
    return any(headers.get(name) for name in _PROOF_HEADERS)


def signed_text(
    body: bytes,
    serial_number: str,
    timestamp: str,
    nonce: str,
    server: str,
    key_der: bytes,
    backup_key_der: Optional[bytes] = None,
    content_encoding: str = "",
    idempotency_key: str = "",
    problem: str = "",
) -> bytes:
    """What both keys sign.

    It covers the certificate or key that signs and the second key, so neither
    can be swapped, added or taken away without breaking the signatures.
    """
    return "\n".join(
        (
            SIGNATURE_VERSION,
            "POST",
            SIGNED_PATH,
            hashlib.sha256(body).hexdigest(),
            content_encoding.strip().lower() or "identity",
            idempotency_key.strip(),
            normalize_serial(serial_number),
            timestamp,
            nonce,
            server.lower(),
            hashlib.sha256(key_der).hexdigest(),
            "none" if backup_key_der is None else hashlib.sha256(backup_key_der).hexdigest(),
            problem.strip() or "none",
        )
    ).encode("utf-8")


def _one(headers, name: str, limit: int) -> str:
    """A header's single value, or "" when absent. A repeated or oversized
    header is refused rather than guessed at."""
    values = headers.getlist(name)
    if not values:
        return ""
    if len(values) > 1 or len(values[0]) > limit:
        raise CredentialRejected(
            "device_signature_malformed", f"The {name} header is repeated or too long.", 400
        )
    return values[0].strip()


def _decode(value: str, name: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise CredentialRejected("device_signature_malformed", f"{name} is not base64.", 400)


def _public_key_bytes(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _check_key_type(public_key) -> None:
    """RSA of an ordinary size or ECDSA P-256. The algorithm follows from the
    key, never from anything the sender says."""
    if isinstance(public_key, rsa.RSAPublicKey):
        if (
            _RSA_BITS[0] <= public_key.key_size <= _RSA_BITS[1]
            and public_key.public_numbers().e == 65537
        ):
            return
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        if isinstance(public_key.curve, ec.SECP256R1):
            return
    raise CredentialRejected(
        "device_key_unsupported", "Use an RSA key of 2048 to 4096 bits or an ECDSA P-256 key."
    )


def _verify_signature(public_key, signature: bytes, text: bytes) -> None:
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, text, padding.PKCS1v15(), hashes.SHA256())
        else:
            public_key.verify(signature, text, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise CredentialRejected(
            "device_signature_invalid", "The signature does not match the report.", 401
        )


def _read_certificate(der: bytes, now: datetime) -> Key:
    """Check a certificate against the trust list and return what it proves."""
    try:
        certificate = x509.load_der_x509_certificate(der)
        public_key = certificate.public_key()
        _check_key_type(public_key)
        issued_by = []
        for trust in _trust:
            for authority in trust.certificates:
                try:
                    certificate.verify_directly_issued_by(authority)
                except (InvalidSignature, ValueError, TypeError):
                    continue
                issued_by.append((trust, authority))
                break
        if not issued_by:
            raise CredentialRejected(
                "device_certificate_untrusted", "No listed CA issued this certificate."
            )
        if not isinstance(certificate.signature_hash_algorithm, _STRONG_HASHES):
            raise CredentialRejected(
                "device_certificate_unusable",
                "The certificate must be signed with SHA-256 or stronger.",
            )
        if not (certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc):
            raise CredentialRejected(
                "device_certificate_expired", "The certificate is expired or not yet valid."
            )
        usage = _extension(certificate, ExtensionOID.EXTENDED_KEY_USAGE)
        if usage is None or ExtendedKeyUsageOID.CLIENT_AUTH not in usage:
            raise CredentialRejected(
                "device_certificate_unusable", "The certificate is not for client authentication."
            )
        key_usage = _extension(certificate, ExtensionOID.KEY_USAGE)
        constraints = _extension(certificate, ExtensionOID.BASIC_CONSTRAINTS)
        if (key_usage is not None and not key_usage.digital_signature) or (
            constraints is not None and constraints.ca
        ):
            raise CredentialRejected(
                "device_certificate_unusable", "The certificate may not sign reports."
            )
        for trust, authority in issued_by:
            if not (authority.not_valid_before_utc <= now <= authority.not_valid_after_utc):
                continue
            if not _requirements_met(certificate, trust.require):
                continue
            try:
                _check_revocation(trust, authority, certificate.serial_number, now)
            except CredentialRejected as rejected:
                rejected.fingerprint = hashlib.sha256(_public_key_bytes(public_key)).hexdigest()
                rejected.cert_serial = format(certificate.serial_number, "x")
                raise
            values = _field_values(certificate, trust.identity)
            if len(values) != 1:
                raise CredentialRejected(
                    "device_certificate_unusable",
                    f"The certificate needs exactly one {trust.identity}.",
                )
            identity = values[0][0].strip()
            if trust.identity_is == "serial":
                identity = normalize_serial(identity)
            if not identity:
                raise CredentialRejected(
                    "device_certificate_unusable", f"The certificate's {trust.identity} is empty."
                )
            return Key(
                fingerprint=hashlib.sha256(_public_key_bytes(public_key)).hexdigest(),
                kind="certificate",
                public_key=base64.b64encode(_public_key_bytes(public_key)).decode("ascii"),
                identity=identity,
                identity_is=trust.identity_is,
                issuer=trust.name,
                subject=certificate.subject.rfc4514_string()[:500],
                expires_at=certificate.not_valid_after_utc,
                cert_serial=format(certificate.serial_number, "x"),
                cert_ca=_authority_id(authority),
            )
        raise CredentialRejected(
            "device_certificate_untrusted",
            "The certificate does not carry what the trust list requires of this issuer.",
        )
    except CredentialRejected:
        raise
    except Exception:
        logger.warning("[DEVICE-KEY] A certificate could not be checked", exc_info=True)
        raise CredentialRejected(
            "device_certificate_unusable", "The certificate could not be read."
        )


def _authority_id(authority) -> str:
    return hashlib.sha256(_public_key_bytes(authority.public_key())).hexdigest()


def _read_bare_key(der: bytes) -> Key:
    try:
        public_key = serialization.load_der_public_key(der)
    except Exception:
        raise CredentialRejected("device_signature_malformed", "The public key could not be read.", 400)
    _check_key_type(public_key)
    encoded = _public_key_bytes(public_key)
    return Key(
        fingerprint=hashlib.sha256(encoded).hexdigest(),
        kind="key",
        public_key=base64.b64encode(encoded).decode("ascii"),
    )


def _key_material(headers) -> tuple:
    """The signing certificate or key and the second key, as sent."""
    certificate = _one(headers, CERTIFICATE_HEADER, _MAX_CERTIFICATE_CHARS)
    bare = _one(headers, KEY_HEADER, _MAX_KEY_CHARS)
    if bool(certificate) == bool(bare):
        raise CredentialRejected(
            "device_signature_malformed",
            f"Send one of {CERTIFICATE_HEADER} or {KEY_HEADER}.",
            400,
        )
    primary = _decode(certificate, CERTIFICATE_HEADER) if certificate else _decode(bare, KEY_HEADER)
    backup = _one(headers, BACKUP_KEY_HEADER, _MAX_KEY_CHARS)
    return bool(certificate), primary, _decode(backup, BACKUP_KEY_HEADER) if backup else None


def _signature(headers, name: str) -> bytes:
    value = _one(headers, name, _MAX_SIGNATURE_CHARS)
    if not value:
        raise CredentialRejected("device_signature_malformed", f"{name} is missing.", 400)
    return _decode(value, name)


def _read_primary(headers, is_certificate: bool, der: bytes, text: bytes, now) -> Key:
    signature = _signature(headers, SIGNATURE_HEADER)
    if is_certificate:
        try:
            public_key = x509.load_der_x509_certificate(der).public_key()
        except Exception:
            raise CredentialRejected(
                "device_certificate_unusable", "The certificate could not be read."
            )
        _check_key_type(public_key)
        _verify_signature(public_key, signature, text)
        return _read_certificate(der, now)
    key = _read_bare_key(der)
    _verify_signature(serialization.load_der_public_key(der), signature, text)
    return key


def _read_backup(headers, der: bytes, text: bytes) -> Key:
    signature = _signature(headers, BACKUP_SIGNATURE_HEADER)
    key = _read_bare_key(der)
    _verify_signature(serialization.load_der_public_key(der), signature, text)
    return key


def verify(headers, body: bytes, now: Optional[float] = None) -> Proof:
    """Check the signature headers against the bytes received.

    Says nothing about which serial number the key belongs to; admit() does.
    """
    now = time.time() if now is None else now
    timestamp = _one(headers, TIMESTAMP_HEADER, 20)
    nonce = _one(headers, NONCE_HEADER, 64)
    serial = _one(headers, SERIAL_HEADER, 255)
    server = _one(headers, SERVER_HEADER, 255).lower()
    if not re.fullmatch(r"[0-9]{1,12}", timestamp) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", nonce) or not serial:
        raise CredentialRejected(
            "device_signature_malformed",
            "A signed report needs a timestamp, a nonce and a serial number.",
            400,
        )
    if abs(now - int(timestamp)) > skew():
        raise CredentialRejected(
            "device_signature_stale",
            "The signature's time is too far from the server's, which is "
            f"{datetime.fromtimestamp(now, timezone.utc):%Y-%m-%dT%H:%M:%SZ}. "
            "Check the device's clock.",
            401,
        )
    names = server_names()
    if names and server not in names:
        raise CredentialRejected(
            "device_signature_other_server", "The report was signed for another server name.", 401
        )
    is_certificate, primary_der, backup_der = _key_material(headers)
    text = signed_text(
        body, serial, timestamp, nonce, server, primary_der, backup_der,
        _one(headers, ENCODING_HEADER, 32), _one(headers, IDEMPOTENCY_HEADER, 512),
        _one(headers, PROBLEM_HEADER, 64),
    )
    moment = datetime.fromtimestamp(now, timezone.utc)
    primary = _read_primary(headers, is_certificate, primary_der, text, moment)
    backup = None
    if backup_der is not None:
        try:
            # Only a key the first signature names, holding its private half.
            backup = _read_backup(headers, backup_der, text)
        except CredentialRejected as rejected:
            # The second key is a convenience; it never costs the report its first.
            logger.warning("[DEVICE-KEY] Second key ignored for %s: %s", serial, rejected.reason)
    if backup and backup.fingerprint == primary.fingerprint:
        backup = None
    return Proof(primary, backup, nonce, serial)


# ── Binding a key to a serial number ────────────────────────────


class _Row(NamedTuple):
    serial_number: str
    status: str
    revoked: bool
    kind: str
    expires_at: Optional[datetime]
    issuer: Optional[str]
    identity: Optional[str]
    cert_serial: Optional[str]
    cert_ca: Optional[str]
    endorsed_by: Optional[str]

    def enrolled_as(self, kind: str) -> bool:
        """A key counts only in the form it was enrolled in. A certificate's key
        sent bare would skip the certificate's chain, dates and revocation."""
        if kind == "key" and self.expires_at is not None:
            return False
        return self.kind == kind


def _row(cursor, fingerprint: str) -> Optional[_Row]:
    cursor.execute(
        "SELECT serial_number, status, revoked_at, kind, expires_at, issuer, identity, "
        "cert_serial, cert_ca, endorsed_by FROM device_credentials WHERE fingerprint = %s",
        (fingerprint,),
    )
    row = cursor.fetchone()
    return _Row(row[0], row[1], row[2] is not None, *row[3:]) if row else None


def revoke_keys(cursor, column: str, value: str, reason: Optional[str]) -> List[tuple]:
    """Revoke the keys matching column, and every key they endorsed, and every key
    those endorsed. Returns (fingerprint, serial number) of each newly revoked."""
    if column not in ("fingerprint", "serial_number"):
        raise ValueError(column)
    cursor.execute(
        f"""
        WITH RECURSIVE tree AS (
            SELECT fingerprint FROM device_credentials WHERE {column} = %s
            UNION
            SELECT c.fingerprint FROM device_credentials c
              JOIN tree t ON c.endorsed_by = t.fingerprint
        )
        UPDATE device_credentials SET revoked_at = NOW(), revoked_reason = %s
        WHERE fingerprint IN (SELECT fingerprint FROM tree) AND revoked_at IS NULL
        RETURNING fingerprint, serial_number
        """,
        (value, reason),
    )
    return [tuple(row) for row in cursor.fetchall()]


_CRL_REASON = "issuer revocation list"


def _revoked_at_source(cursor, fingerprint: str, cert_serial: str) -> None:
    """A trusted certificate's holder presented it after its CA revoked it."""
    row = _row(cursor, fingerprint)
    # An older certificate on the same key, revoked as superseded, says nothing
    # about the key the newer one on record holds.
    if row is None or (row.cert_serial and row.cert_serial != cert_serial):
        return
    revoke_keys(cursor, "fingerprint", fingerprint, _CRL_REASON)


def _check_endorsers(cursor, row: _Row) -> None:
    """A key trusted on another key's word is only as good as that key, and as
    the certificate it came in, which the device may never present again.
    Refuses whenever that cannot be established. A key with no endorser, which
    includes every key an admin approved, is not affected."""
    now = datetime.now(timezone.utc)
    seen = set()
    fingerprint = row.endorsed_by
    while fingerprint and fingerprint not in seen:
        seen.add(fingerprint)
        endorser = _row(cursor, fingerprint)
        if endorser is None or endorser.revoked:
            raise CredentialRejected(
                "device_key_revoked", "The key that vouched for this one is no longer trusted."
            )
        if endorser.kind == "certificate":
            try:
                _check_recorded_certificate(endorser, now)
            except CredentialRejected as rejected:
                if rejected.reason != "device_certificate_revoked":
                    raise
                revoke_keys(cursor, "fingerprint", fingerprint, _CRL_REASON)
                raise CredentialRejected(
                    "device_key_revoked",
                    "The certificate that vouched for this key has been revoked.",
                )
        fingerprint = endorser.endorsed_by


def _check_recorded_certificate(row: _Row, now: datetime) -> None:
    """Whether the CA of a certificate on record is still listed, in date, and
    has not revoked it."""
    for trust in _trust:
        if trust.name != row.issuer or not row.cert_serial:
            continue
        for authority in trust.certificates:
            if (
                _authority_id(authority) == row.cert_ca
                and authority.not_valid_before_utc <= now <= authority.not_valid_after_utc
            ):
                _check_revocation(trust, authority, int(row.cert_serial, 16), now)
                return
    raise CredentialRejected(
        "device_certificate_untrusted",
        "The issuer of the certificate that vouched for this key is not listed.",
    )


def _exists(cursor, query: str, parameters: tuple) -> bool:
    cursor.execute(f"SELECT EXISTS (SELECT 1 FROM device_credentials WHERE {query})", parameters)
    return bool(cursor.fetchone()[0])


def lock_identity(cursor, issuer: str, identity: str) -> None:
    """Held to the end of the transaction, so that two serial numbers cannot
    both find a certificate identity free."""
    cursor.execute(
        "SELECT pg_advisory_xact_lock(hashtext(%s))",
        (f"device-identity:{issuer}\x1f{identity}",),
    )


def _identity_taken(cursor, key: Key, serial: str) -> bool:
    return key.kind == "certificate" and _exists(
        cursor,
        "issuer = %s AND identity = %s AND serial_number <> %s AND status = 'approved' "
        "AND revoked_at IS NULL",
        (key.issuer, key.identity, serial),
    )


def _names_another_serial(key: Key, serial: str) -> bool:
    return key.identity_is == "serial" and key.identity != serial


def _store(
    cursor, key: Key, serial: str, status: str, approved_by: Optional[str],
    endorsed_by: Optional[str] = None,
) -> None:
    cursor.execute(
        """
        INSERT INTO device_credentials
            (fingerprint, serial_number, kind, public_key, identity, issuer, subject,
             expires_at, status, approved_at, approved_by, cert_serial, cert_ca, endorsed_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s,
                CASE WHEN %s = 'approved' THEN NOW() END, %s, %s, %s, %s)
        ON CONFLICT (fingerprint) DO UPDATE
        SET kind = EXCLUDED.kind, identity = EXCLUDED.identity, issuer = EXCLUDED.issuer,
            subject = EXCLUDED.subject, expires_at = EXCLUDED.expires_at,
            status = EXCLUDED.status, approved_at = EXCLUDED.approved_at,
            approved_by = EXCLUDED.approved_by, last_seen_at = NOW(),
            cert_serial = EXCLUDED.cert_serial, cert_ca = EXCLUDED.cert_ca,
            endorsed_by = EXCLUDED.endorsed_by
        """,
        (
            key.fingerprint, serial, key.kind, key.public_key, key.identity, key.issuer,
            key.subject, key.expires_at, status, status, approved_by,
            key.cert_serial, key.cert_ca, endorsed_by,
        ),
    )


def _approve(
    cursor, key: Key, serial: str, approved_by: str, endorsed_by: Optional[str] = None
) -> None:
    """Trust a key for a serial, in place of any other key of its kind."""
    _store(cursor, key, serial, "approved", approved_by, endorsed_by)
    cursor.execute(
        "UPDATE device_credentials SET status = 'replaced' "
        "WHERE serial_number = %s AND kind = %s AND status = 'approved' AND fingerprint <> %s",
        (serial, key.kind, key.fingerprint),
    )
    if cursor.rowcount > 0:
        logger.warning("[DEVICE-KEY] The %s for %s changed (%s)", key.kind, serial, approved_by)


def _touch(cursor, key: Key) -> None:
    cursor.execute(
        "UPDATE device_credentials SET last_seen_at = NOW(), "
        "expires_at = COALESCE(%s, expires_at), subject = COALESCE(%s, subject), "
        # One certificate's facts, all together; a bare key brings none.
        "issuer = COALESCE(%s, issuer), identity = COALESCE(%s, identity), "
        "cert_serial = COALESCE(%s, cert_serial), cert_ca = COALESCE(%s, cert_ca) "
        "WHERE fingerprint = %s",
        (
            key.expires_at, key.subject, key.issuer, key.identity, key.cert_serial,
            key.cert_ca, key.fingerprint,
        ),
    )


def _endorse(cursor, primary: Key, backup: Optional[Key], serial: str) -> None:
    """A trusted key vouches for the device's second key, so the device can fall
    back to it without an admin."""
    if backup is None:
        return
    row = _row(cursor, backup.fingerprint)
    if row is not None:
        if row.revoked or row.serial_number != serial or not row.enrolled_as(backup.kind):
            return
        if row.status == "approved":
            _touch(cursor, backup)
            # A renewed certificate takes over from the one it renews, so that
            # revoking the old one as superseded does not take this key with it.
            endorser = row.endorsed_by and _row(cursor, row.endorsed_by)
            current = _row(cursor, primary.fingerprint)
            if (
                endorser
                and current
                and primary.kind == "certificate"
                and (endorser.issuer, endorser.identity) == (primary.issuer, primary.identity)
                # A renewal stands where the old one stood. Anything else
                # would tie the keys into a loop.
                and current.endorsed_by == endorser.endorsed_by
            ):
                cursor.execute(
                    "UPDATE device_credentials SET endorsed_by = %s WHERE fingerprint = %s",
                    (primary.fingerprint, backup.fingerprint),
                )
            return
    if _names_another_serial(backup, serial) or _identity_taken(cursor, backup, serial):
        return
    _approve(cursor, backup, serial, "endorsed", primary.fingerprint)


def _refuse_taken_identity(cursor, key: Key, serial: str, alerts: List[str]) -> None:
    if _identity_taken(cursor, key, serial):
        alerts.append(f"A certificate identity already bound elsewhere reported as {serial}.")
        raise CredentialRejected(
            "device_identity_in_use",
            "The certificate's identity is bound to another serial number.",
        )


def _make_room_for_claim(cursor, serial: str, kind: str) -> None:
    """Keep the list of waiting keys short without shutting a later one out.

    The first claim stays, because it is what holds enforcement back. Of the
    rest, the ones heard from least recently go.
    """
    cursor.execute(
        """
        DELETE FROM device_credentials WHERE fingerprint IN (
            SELECT fingerprint FROM device_credentials
            WHERE serial_number = %s AND kind = %s AND status = 'pending'
              AND revoked_at IS NULL
              AND fingerprint <> (
                  SELECT fingerprint FROM device_credentials
                  WHERE serial_number = %s AND kind = %s AND status = 'pending'
                    AND revoked_at IS NULL
                  ORDER BY first_seen_at, fingerprint LIMIT 1)
            ORDER BY last_seen_at DESC, first_seen_at DESC, fingerprint
            OFFSET %s
        )
        """,
        (serial, kind, serial, kind, _MAX_PENDING_PER_SERIAL - 2),
    )


def _bind(cursor, proof: Proof, serial: str, has_credential: bool, alerts: List[str]) -> None:
    """Accept the proof's key for this serial, or say why not.

    A key that cannot be accepted on its own is kept as a pending claim for an
    admin to approve.
    """
    key, backup = proof.primary, proof.backup
    if key.kind != "certificate":
        # A second key only ever stands beside a certificate. A bare key can
        # neither add another nor be displaced by one.
        backup = None
    else:
        lock_identity(cursor, key.issuer, key.identity)
    row = _row(cursor, key.fingerprint)
    if row is not None and row.revoked:
        raise CredentialRejected("device_key_revoked", "This key has been revoked.")
    if row is not None and row.serial_number != serial:
        alerts.append(f"A key bound to {row.serial_number} signed a report for {serial}.")
        raise CredentialRejected(
            "device_key_serial_mismatch", "This key belongs to another serial number."
        )
    if row is not None and not row.enrolled_as(key.kind):
        raise CredentialRejected(
            "device_key_kind_mismatch",
            f"This key was enrolled as a {row.kind} and is accepted only as one.",
        )
    if _names_another_serial(key, serial):
        raise CredentialRejected(
            "device_key_serial_mismatch",
            "The certificate belongs to a different serial number than the report.",
        )
    if row is not None and row.status == "approved":
        if key.kind == "certificate" and (key.issuer, key.identity) != (row.issuer, row.identity):
            _refuse_taken_identity(cursor, key, serial, alerts)
            alerts.append(f"The certificate identity for {serial} changed on the same key.")
            raise CredentialRejected(
                "device_identity_changed",
                "The certificate names another device than the one this key was enrolled with. "
                "Release the serial number to enroll it again.",
            )
        _check_endorsers(cursor, row)
        _touch(cursor, key)
        _endorse(cursor, key, backup, serial)
        return
    _refuse_taken_identity(cursor, key, serial, alerts)

    # A certificate that has been replaced does not renew its way back.
    if key.kind == "certificate" and (row is None or row.status != "replaced"):
        cursor.execute(
            "SELECT fingerprint FROM device_credentials "
            "WHERE serial_number = %s AND kind = 'certificate' AND issuer = %s "
            "AND identity = %s AND status = 'approved' AND revoked_at IS NULL",
            (serial, key.issuer, key.identity),
        )
        renewed = cursor.fetchone()
        if renewed:
            # The new certificate stands where the old one stood: it passes the
            # same check and is revoked along with whatever vouched for that one.
            old = _row(cursor, renewed[0])
            _check_endorsers(cursor, old)
            _approve(cursor, key, serial, "renewal", old.endorsed_by)
            _endorse(cursor, key, backup, serial)
            return

    if backup is not None:
        second = _row(cursor, backup.fingerprint)
        if (
            second is not None
            and not second.revoked
            and second.enrolled_as(backup.kind)
            and second.status == "approved"
            and second.serial_number == serial
        ):
            _check_endorsers(cursor, second)
            _approve(cursor, key, serial, "endorsed", backup.fingerprint)
            _touch(cursor, backup)
            return

    # A serial that ever had a trusted or revoked key is never given to a new
    # one without an admin.
    taken = _exists(
        cursor,
        "serial_number = %s AND status <> 'released' "
        "AND (revoked_at IS NOT NULL OR status IN ('approved', 'replaced'))",
        (serial,),
    )
    if key.kind == "certificate":
        vouched = has_credential or key.identity_is == "serial"
    else:
        vouched = has_credential and APPROVAL == "first-use"
    if row is None and not taken and vouched:
        _approve(cursor, key, serial, "first-use")
        _endorse(cursor, key, backup, serial)
        return

    if key.kind == "key" and APPROVAL == "off":
        raise CredentialRejected(
            "device_key_not_allowed", "This server does not accept self-made keys on their own."
        )
    if row is not None and row.status == "pending":
        _touch(cursor, key)
    if row is None and (has_credential or key.identity_is == "serial"):
        _make_room_for_claim(cursor, serial, key.kind)
        _store(cursor, key, serial, "pending", None)
        if taken:
            alerts.append(f"The key for {serial} changed; the new one waits for approval.")
    raise CredentialRejected(
        "device_key_pending", "This key is waiting for an administrator's approval."
    )


def _claim_nonce(cursor, nonce: str, serial: str) -> bool:
    cursor.execute(
        "INSERT INTO device_nonces (nonce) VALUES (%s) ON CONFLICT (nonce) DO NOTHING "
        "RETURNING nonce",
        (f"{serial}:{nonce}",),
    )
    claimed = cursor.fetchone() is not None
    if claimed and nonce[-1] in "0123":
        # Older than the window on either side, so the timestamp check refuses them.
        cursor.execute(
            "DELETE FROM device_nonces WHERE seen_at < NOW() - make_interval(secs => %s)",
            (2 * skew() + 60,),
        )
    return claimed


def may_authenticate(cursor, proof: Proof) -> bool:
    """Whether a signature is worth anything without another credential: a
    certificate from a listed CA, or a key already trusted. A key nobody has
    seen gets no further."""
    if proof.primary.kind == "certificate":
        return True
    row = _row(cursor, proof.primary.fingerprint)
    return (
        row is not None
        and row.enrolled_as(proof.primary.kind)
        and row.status == "approved"
        and not row.revoked
    )


def contested_clause(state: str) -> str:
    """SQL: a claim by another key was waiting when the serial would have become
    enforced, so it is not enforced until an admin settles it."""
    return (
        "EXISTS (SELECT 1 FROM device_credentials p "
        f"WHERE p.serial_number = {state}.serial_number AND p.status = 'pending' "
        "AND p.revoked_at IS NULL "
        f"AND p.first_seen_at <= {state}.signing_since + make_interval(days => %s))"
    )


def is_enforced(cursor, serial: str) -> bool:
    """Whether a report for this serial must be signed."""
    if MODE == "require":
        return True
    if MODE != "enforce":
        return False
    days = int(ENFORCE_AFTER_DAYS)
    cursor.execute(
        "SELECT a.last_signed_at >= a.signing_since + make_interval(days => %s) "
        f"AND NOT {contested_clause('a')} "
        "FROM device_auth_state a WHERE a.serial_number = %s",
        (days, days, serial),
    )
    row = cursor.fetchone()
    return bool(row and row[0])


def _keeps_progress(cursor, serial: str) -> bool:
    """Whether the serial has a key that more than the passphrase vouches for.

    A self-made key trusted on first use is only as good as the passphrase, so
    the device's own unsigned reports still have to be able to hold it back.
    """
    return _exists(
        cursor,
        "serial_number = %s AND status = 'approved' AND revoked_at IS NULL "
        "AND (kind = 'certificate' OR approved_by IS DISTINCT FROM 'first-use')",
        (serial,),
    )


def _record(
    cursor, serial: str, signed: bool, method: str, problem: Optional[str], keep: bool = False
) -> None:
    """Note how the latest report authenticated.

    An accepted unsigned report starts the count of signed days again unless
    keep is set.
    """
    cursor.execute(
        """
        INSERT INTO device_auth_state
            (serial_number, last_method, last_seen_at, signing_since, last_signed_at,
             last_problem, last_problem_at)
        VALUES (%s, %s, NOW(),
                CASE WHEN %s THEN NOW() END, CASE WHEN %s THEN NOW() END,
                %s, CASE WHEN %s::text IS NOT NULL THEN NOW() END)
        ON CONFLICT (serial_number) DO UPDATE
        SET last_method = EXCLUDED.last_method,
            last_seen_at = EXCLUDED.last_seen_at,
            signing_since = CASE WHEN %s
                THEN COALESCE(device_auth_state.signing_since, EXCLUDED.signing_since) END,
            last_signed_at = COALESCE(EXCLUDED.last_signed_at, device_auth_state.last_signed_at),
            last_problem = EXCLUDED.last_problem,
            last_problem_at = EXCLUDED.last_problem_at
        """,
        (serial, method, signed, signed, problem, problem, signed or keep),
    )


def admit(cursor, headers, body: bytes, serial_number: str, method: str) -> Verdict:
    """Decide whether a report for serial_number is accepted, and record it.

    method is how the request authenticated apart from any signature;
    "device_signature" means the signature is all it has. The caller commits,
    then raises verdict.rejected when there is one.
    """
    serial = normalize_serial(serial_number)
    has_credential = method != "device_signature"
    alerts: List[str] = []
    proof = None
    problem = None
    if present(headers):
        try:
            proof = verify(headers, body)
            if normalize_serial(proof.serial_number) != serial:
                raise CredentialRejected(
                    "device_key_serial_mismatch",
                    "The signed serial number is not the report's serial number.",
                )
        except CredentialRejected as rejected:
            proof, problem = None, rejected

    # Two first claims for one serial must not both succeed.
    cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"device-key:{serial}",))
    if problem is not None and problem.reason == "device_certificate_revoked":
        _revoked_at_source(cursor, problem.fingerprint, problem.cert_serial)
    enforced = is_enforced(cursor, serial)

    signed = False
    if proof is not None:
        try:
            known = has_credential or proof.primary.kind == "certificate" or (
                _row(cursor, proof.primary.fingerprint) is not None
            )
            if known and not _claim_nonce(cursor, proof.nonce, serial):
                raise CredentialRejected(
                    "device_signature_replayed", "This signature has already been used.", 401
                )
            _bind(cursor, proof, serial, has_credential, alerts)
            signed = True
        except CredentialRejected as rejected:
            problem = rejected

    said = (headers.get(PROBLEM_HEADER) or "").strip()
    said = said if said in _CLIENT_PROBLEMS else None
    # A client reports a replaced key until one report is accepted and then not
    # again, while the last problem is overwritten by the next report. Keep it
    # where it lasts, whether or not it could be proved.
    replaced = None
    if said == REPLACED_KEY and (signed or (has_credential and not enforced)):
        proved = "" if signed else " (not verified)"
        replaced = f"The client of {serial} replaced a key it did not trust{proved}."

    if signed:
        _record(cursor, serial, True, "signature", said and f"client_{said}")
        return Verdict(None, alerts, replaced)

    # Not proved by a trusted key, so it is named as such and never hides what
    # the server itself found.
    hint = said and f"unverified_client_{said}"
    noted = "; ".join(filter(None, (problem and problem.reason, hint))) or None

    if enforced or not has_credential:
        rejected = problem or CredentialRejected(
            "device_signature_required", "Reports for this serial number must be signed."
        )
        cursor.execute(
            "UPDATE device_auth_state SET last_problem = %s, last_problem_at = NOW() "
            "WHERE serial_number = %s",
            (noted or rejected.reason, serial),
        )
        if said:
            rejected = CredentialRejected(
                rejected.reason, f"{rejected.detail} The client said, unverified: {said}.",
                rejected.status_code,
            )
        return Verdict(rejected, alerts)

    keep = _keeps_progress(cursor, serial)
    if keep:
        noted = noted or "unsigned_report"
    _record(cursor, serial, False, method, noted, keep)
    return Verdict(None, alerts, replaced)


def serial_sql(column: str) -> str:
    """SQL: the column spelled as normalize_serial spells it."""
    return f"UPPER(BTRIM({column}, {_SQL_SPACES}))"


def canonical_serial(cursor, serial_number: str) -> str:
    """The one spelling a report is stored under where signing can refuse, so
    that another spelling of an enforced serial is not a way around its key."""
    cursor.execute(
        f"SELECT serial_number FROM devices WHERE {serial_sql('serial_number')} = %s "
        "ORDER BY (serial_number = %s) DESC, created_at LIMIT 1",
        (normalize_serial(serial_number), serial_number),
    )
    row = cursor.fetchone()
    return row[0] if row else serial_number.strip()
