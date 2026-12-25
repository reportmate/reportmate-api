"""Per-device credential: a client certificate checked by a reverse proxy.

The proxy terminates TLS, verifies the device's certificate and passes the
result in request headers, together with a secret only it and the API know.
Without that secret the headers prove nothing and are refused.

Off unless DEVICE_CREDENTIALS=accept. In accept mode a certificate, when one is
sent, is checked and bound to the serial number; the passphrase keeps working.
See wiki/Device-Credentials.md.
"""

import hmac
import os
import re
from datetime import datetime, timezone
from typing import List, NamedTuple, Optional, Tuple

MODES = ("off", "accept")

MODE = os.getenv("DEVICE_CREDENTIALS", "").strip().lower() or "off"
# Comma-separated, so it can be rotated without refusing reports.
PROXY_SECRET = os.getenv("DEVICE_PROXY_SECRET", "")
SERIAL_ATTRIBUTE = os.getenv("DEVICE_CERT_SERIAL_ATTRIBUTE", "").strip() or "CN"

SECRET_HEADER = "X-Device-Proxy-Secret"
VERIFY_HEADER = os.getenv("DEVICE_CERT_VERIFY_HEADER", "").strip() or "X-Client-Cert-Verify"
SUBJECT_HEADER = os.getenv("DEVICE_CERT_SUBJECT_HEADER", "").strip() or "X-Client-Cert-Subject"
FINGERPRINT_HEADER = (
    os.getenv("DEVICE_CERT_FINGERPRINT_HEADER", "").strip() or "X-Client-Cert-Fingerprint"
)
NOT_AFTER_HEADER = (
    os.getenv("DEVICE_CERT_NOT_AFTER_HEADER", "").strip() or "X-Client-Cert-Not-After"
)


class Certificate(NamedTuple):
    fingerprint: str
    serial_number: str
    subject: str
    expires_at: Optional[datetime]


class CredentialRejected(Exception):
    def __init__(self, reason: str, detail: str, status_code: int = 403):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail
        self.status_code = status_code


def enabled() -> bool:
    return MODE == "accept"


def _secrets() -> List[str]:
    return [s.strip() for s in PROXY_SECRET.split(",") if s.strip()]


def validate_config() -> None:
    """Refuse to start on a setting that would not do what it says."""
    if MODE not in MODES:
        raise RuntimeError(
            f"DEVICE_CREDENTIALS={MODE!r} is not supported; use one of {', '.join(MODES)}."
        )
    if enabled() and not _secrets():
        raise RuntimeError(
            "DEVICE_CREDENTIALS is on but DEVICE_PROXY_SECRET is not set: the API "
            "cannot tell the proxy's certificate headers from forged ones."
        )


def normalize_serial(serial_number: str) -> str:
    return (serial_number or "").strip().upper()


def canonical_serial(cursor, serial_number: str, certificate: Optional[Certificate] = None) -> str:
    """The one spelling of a serial number that a report is stored under.

    A serial already in the database is matched without regard to case or
    padding and keeps its stored spelling. A new one takes the certificate's
    spelling when there is a certificate.
    """
    cursor.execute(
        "SELECT serial_number FROM devices WHERE UPPER(TRIM(serial_number)) = %s "
        "ORDER BY (serial_number = %s) DESC, created_at LIMIT 1",
        (normalize_serial(serial_number), serial_number),
    )
    row = cursor.fetchone()
    if row:
        return row[0]
    return (certificate.serial_number if certificate else serial_number).strip()


def parse_subject(subject: str) -> List[Tuple[str, str]]:
    """Split a subject DN into (attribute, value) pairs.

    Reads the RFC 2253 / 4514 form nginx sends ("CN=a,O=b"), including its
    escapes, and the older "/CN=a/O=b" form.
    """
    text = (subject or "").strip()
    separators = ",+;"
    if text.startswith("/"):
        text = text[1:]
        separators = "/"

    pairs: List[Tuple[str, str]] = []
    name: Optional[str] = None
    buffer = bytearray()

    def finish() -> None:
        nonlocal name
        if name is not None:
            pairs.append((name, buffer.decode("utf-8", "replace").strip()))
        name = None
        buffer.clear()

    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            pair = text[i + 1:i + 3]
            if re.fullmatch(r"[0-9A-Fa-f]{2}", pair):
                buffer.append(int(pair, 16))
                i += 3
            else:
                buffer.extend(text[i + 1].encode("utf-8"))
                i += 2
            continue
        if char in separators:
            finish()
        elif char == "=" and name is None:
            name = buffer.decode("utf-8", "replace").strip()
            buffer.clear()
        else:
            buffer.extend(char.encode("utf-8"))
        i += 1
    finish()
    return pairs


def _subject_serial(subject: str) -> str:
    wanted = {SERIAL_ATTRIBUTE.lower()}
    if wanted & {"serialnumber", "2.5.4.5"}:
        wanted = {"serialnumber", "2.5.4.5"}
    values = [value for name, value in parse_subject(subject) if name.lower() in wanted]
    if len(values) != 1 or not values[0]:
        raise CredentialRejected(
            "device_certificate_unusable",
            f"The certificate subject needs exactly one {SERIAL_ATTRIBUTE} "
            "holding the serial number.",
        )
    return values[0]


def _expiry(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        # nginx $ssl_client_v_end: "Jan  5 10:00:00 2027 GMT"
        return datetime.strptime(value, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CredentialRejected(
            "device_certificate_unusable", "The certificate expiry date could not be read."
        )
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def read_certificate(headers) -> Optional[Certificate]:
    """The verified certificate on a request, or None when there is none.

    Raises CredentialRejected for headers that did not come from the proxy and
    for a certificate that cannot be accepted. Revocation and the binding to the
    reported serial are checked by check_binding.
    """
    if not enabled():
        return None

    names = (VERIFY_HEADER, SUBJECT_HEADER, FINGERPRINT_HEADER, NOT_AFTER_HEADER)
    values = [headers.getlist(name) for name in names]
    if not any(v.strip() for found in values for v in found):
        return None

    sent = headers.getlist(SECRET_HEADER)
    presented = sent[0].encode("utf-8") if len(sent) == 1 else b""
    matched = False
    for secret in _secrets():
        matched |= hmac.compare_digest(presented, secret.encode("utf-8"))
    # A repeated header means something appended to what the client sent.
    if not matched or any(len(found) > 1 for found in values):
        raise CredentialRejected(
            "device_certificate_forged",
            "Certificate headers were not set by the trusted proxy.",
            status_code=401,
        )

    verify, subject, fingerprint, not_after = (
        found[0].strip() if found else "" for found in values
    )
    if verify.upper() == "NONE":
        return None
    if verify.upper() != "SUCCESS":
        raise CredentialRejected(
            "device_certificate_unverified", "The proxy did not verify the certificate."
        )

    fingerprint = fingerprint.replace(":", "").lower()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", fingerprint):
        raise CredentialRejected(
            "device_certificate_unusable",
            "The certificate fingerprint is missing or is not SHA-1 or SHA-256.",
        )

    expires_at = _expiry(not_after)
    if expires_at and expires_at <= datetime.now(timezone.utc):
        raise CredentialRejected("device_certificate_expired", "The certificate has expired.")

    return Certificate(fingerprint, _subject_serial(subject), subject, expires_at)


def check_binding(cursor, certificate: Certificate, serial_number: str) -> None:
    """Refuse a certificate that is revoked or belongs to another serial."""
    serial = normalize_serial(serial_number)
    if normalize_serial(certificate.serial_number) != serial:
        raise CredentialRejected(
            "device_certificate_serial_mismatch",
            "The certificate belongs to a different serial number than the report.",
        )
    cursor.execute(
        "SELECT serial_number, revoked_at FROM device_credentials WHERE fingerprint = %s",
        (certificate.fingerprint,),
    )
    row = cursor.fetchone()
    if row is None:
        return
    bound_serial, revoked_at = row
    if revoked_at is not None:
        raise CredentialRejected("device_certificate_revoked", "The certificate has been revoked.")
    if bound_serial != serial:
        raise CredentialRejected(
            "device_certificate_serial_mismatch",
            "The certificate is bound to a different serial number.",
        )


def record_checkin(cursor, serial_number: str, certificate: Optional[Certificate], method: str) -> None:
    """Note how an accepted report authenticated, and bind its certificate."""
    serial = normalize_serial(serial_number)
    if certificate:
        method = "certificate"
        cursor.execute(
            """
            INSERT INTO device_credentials (fingerprint, serial_number, subject, expires_at)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (fingerprint) DO UPDATE
            SET last_seen_at = NOW(), subject = EXCLUDED.subject, expires_at = EXCLUDED.expires_at
            """,
            (certificate.fingerprint, serial, certificate.subject, certificate.expires_at),
        )
    cursor.execute(
        """
        INSERT INTO device_auth_state (serial_number, last_method, last_seen_at)
        VALUES (%s, %s, NOW())
        ON CONFLICT (serial_number) DO UPDATE
        SET last_method = EXCLUDED.last_method, last_seen_at = EXCLUDED.last_seen_at
        """,
        (serial, method),
    )
