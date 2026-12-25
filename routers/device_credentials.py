"""Admin view and control of the keys devices sign their reports with."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

import device_identity
import migrations
from authz import actor_for, require_admin_principal
from dependencies import get_db_connection, logger

router = APIRouter(tags=["admin"])

_STATEMENTS = {
    "off": "Signed reports are off. Nothing is checked or refused.",
    "record": "Record only. Signatures are checked and listed, but NOTHING IS ENFORCED: "
              "an unsigned report is accepted for every device.",
    "enforce": "Enforced per device. A device listed as enforced must sign; every other "
               "device may still report without a signature.",
    "require": "Required. Every report must be signed.",
}


class ApproveRequest(BaseModel):
    fingerprint: str
    #: Needed to approve a key that was revoked, which lifts the revocation.
    overrideRevocation: bool = False


class RevokeRequest(BaseModel):
    """Name one key, or every key seen for a serial number."""

    fingerprint: Optional[str] = None
    serialNumber: Optional[str] = None
    reason: Optional[str] = Field(default=None, max_length=500)


class ReleaseRequest(BaseModel):
    serialNumber: str


def _iso(value):
    return value.isoformat() if value else None


def _fingerprint(value: Optional[str]) -> str:
    return (value or "").replace(":", "").strip().lower()


@router.get("/admin/device-credentials/status", dependencies=[Depends(require_admin_principal)])
def signing_status():
    """The stage in effect and whether the database upgrade ran. Reads no table,
    so it answers when the upgrade failed."""
    return {
        "configured": device_identity.MODE,
        "stage": device_identity.stage(),
        "configError": device_identity.config_error(),
        "migrations": migrations.state,
    }


@router.get("/admin/device-credentials/report", dependencies=[Depends(require_admin_principal)])
def credential_report():
    """Which devices sign their reports, and which of them must.

    `method` is how the device's last accepted report authenticated, and is null
    for a device not heard from since signing was turned on. `enforced` is true
    only when an unsigned report for the device would be refused now.
    """
    days = int(device_identity.ENFORCE_AFTER_DAYS) if device_identity.enabled() else 0
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT d.serial_number, a.last_method, a.last_seen_at, a.signing_since,
                   a.last_signed_at, a.last_problem, a.last_problem_at,
                   a.last_signed_at >= a.signing_since + make_interval(days => %s),
                   {device_identity.contested_clause('a')},
                   (SELECT COUNT(*) FROM device_credentials c
                     WHERE c.serial_number = {device_identity.serial_sql('d.serial_number')}
                       AND c.status = 'approved' AND c.revoked_at IS NULL),
                   (SELECT COUNT(*) FROM device_credentials c
                     WHERE c.serial_number = {device_identity.serial_sql('d.serial_number')}
                       AND c.status = 'pending' AND c.revoked_at IS NULL)
            FROM devices d
            LEFT JOIN device_auth_state a
                   ON a.serial_number = {device_identity.serial_sql('d.serial_number')}
            WHERE d.archived IS NOT TRUE
            ORDER BY d.serial_number
            """,
            (days, days),
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    mode = device_identity.stage()
    devices = []
    for (serial, method, seen, since, signed_at, problem, problem_at,
         sustained, contested, approved, pending) in rows:
        enforced = mode == "require" or (mode == "enforce" and bool(sustained) and not contested)
        devices.append({
            "serialNumber": serial,
            "method": method,
            "lastSeenAt": _iso(seen),
            "signs": method == "signature",
            "enforced": enforced,
            "signingSince": _iso(since),
            "lastSignedAt": _iso(signed_at),
            "approvedKeys": approved,
            "pendingKeys": pending,
            "contested": bool(since and contested),
            "lastProblem": problem,
            "lastProblemAt": _iso(problem_at),
        })

    summary = {
        "total": len(devices),
        "signing": sum(d["signs"] for d in devices),
        "notSigning": sum(1 for d in devices if d["method"] not in (None, "signature")),
        "notHeardFrom": sum(1 for d in devices if d["method"] is None),
        "enforced": sum(d["enforced"] for d in devices),
        "waitingForApproval": sum(1 for d in devices if d["pendingKeys"]),
    }
    return {
        "mode": mode,
        "enforcing": mode in ("enforce", "require"),
        "statement": _STATEMENTS.get(mode, _STATEMENTS["off"]),
        "enforceAfterDays": days if mode == "enforce" else None,
        "summary": summary,
        "devices": devices,
    }


@router.get("/admin/device-credentials", dependencies=[Depends(require_admin_principal)])
def list_credentials():
    """Every key seen so far: trusted, waiting, replaced and revoked."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT fingerprint, serial_number, kind, status, identity, issuer, subject, "
            "expires_at, first_seen_at, last_seen_at, approved_at, approved_by, "
            "revoked_at, revoked_reason "
            "FROM device_credentials ORDER BY serial_number, first_seen_at"
        )
        rows = cursor.fetchall()
    finally:
        conn.close()
    return {
        "credentials": [
            {
                "fingerprint": row[0],
                "serialNumber": row[1],
                "kind": row[2],
                "status": "revoked" if row[12] else row[3],
                "identity": row[4],
                "issuer": row[5],
                "subject": row[6],
                "expiresAt": _iso(row[7]),
                "firstSeenAt": _iso(row[8]),
                "lastSeenAt": _iso(row[9]),
                "approvedAt": _iso(row[10]),
                "approvedBy": row[11],
                "revokedAt": _iso(row[12]),
                "revokedReason": row[13],
            }
            for row in rows
        ]
    }


@router.post("/admin/device-credentials/approve")
def approve_credential(body: ApproveRequest, auth: dict = Depends(require_admin_principal)):
    """Trust a key for the serial number it claimed.

    This is the way back for a wiped or re-enrolled device. The serial's other
    keys stop being trusted and other waiting claims for it are dropped.
    """
    fingerprint = _fingerprint(body.fingerprint)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT serial_number, revoked_at, kind, issuer, identity "
            "FROM device_credentials WHERE fingerprint = %s",
            (fingerprint,),
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="No key with that fingerprint")
        serial, revoked_at, kind, issuer, identity = row
        if revoked_at is not None and not body.overrideRevocation:
            raise HTTPException(
                status_code=409,
                detail="That key was revoked; send overrideRevocation to trust it again",
            )
        if kind == "certificate":
            device_identity.lock_identity(cursor, issuer, identity)
        cursor.execute(
            "SELECT 1 FROM device_credentials k JOIN device_credentials o "
            "ON o.issuer = k.issuer AND o.identity = k.identity "
            "AND o.serial_number <> k.serial_number "
            "WHERE k.fingerprint = %s AND k.kind = 'certificate' "
            "AND o.status = 'approved' AND o.revoked_at IS NULL",
            (fingerprint,),
        )
        if cursor.fetchone():
            raise HTTPException(
                status_code=409,
                detail="The certificate's identity is bound to another serial number; "
                       "revoke or release that one first",
            )
        cursor.execute(
            "UPDATE device_credentials SET status = 'approved', approved_at = NOW(), "
            "approved_by = %s, revoked_at = NULL, revoked_reason = NULL, endorsed_by = NULL "
            "WHERE fingerprint = %s",
            (actor_for(auth) or auth.get("method"), fingerprint),
        )
        cursor.execute(
            "UPDATE device_credentials SET status = 'replaced' "
            "WHERE serial_number = %s AND status = 'approved' AND fingerprint <> %s",
            (serial, fingerprint),
        )
        cursor.execute(
            "DELETE FROM device_credentials WHERE serial_number = %s AND status = 'pending' "
            "AND revoked_at IS NULL",
            (serial,),
        )
        conn.commit()
    finally:
        conn.close()
    if revoked_at is not None:
        logger.warning(
            "[DEVICE-KEY] Revocation of key %s lifted by %s",
            fingerprint[:16], actor_for(auth) or auth.get("method"),
        )
    logger.warning("[DEVICE-KEY] Key %s approved for %s", fingerprint[:16], serial)
    return {"approved": fingerprint, "serialNumber": serial}


@router.post("/admin/device-credentials/revoke")
def revoke_credentials(body: RevokeRequest, auth: dict = Depends(require_admin_principal)):
    """Stop trusting a key, or every key of a serial. Takes effect on the next report.

    Every key the revoked ones endorsed is revoked with them. `alsoRevoked` lists
    those, and `stillApproved` what the serial numbers concerned still trust.

    An enforced serial stays enforced, so it is refused until another key is
    approved or the serial is released.
    """
    fingerprint = _fingerprint(body.fingerprint)
    serial = device_identity.normalize_serial(body.serialNumber or "")
    if bool(fingerprint) == bool(serial):
        raise HTTPException(status_code=400, detail="Give either fingerprint or serialNumber")

    column, value = ("fingerprint", fingerprint) if fingerprint else ("serial_number", serial)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT fingerprint FROM device_credentials WHERE {column} = %s", (value,)
        )
        named = {row[0] for row in cursor.fetchall()}
        revoked = device_identity.revoke_keys(cursor, column, value, body.reason)
        serials = {s for _, s in revoked}
        remaining = []
        for concerned in sorted(serials):
            cursor.execute(
                "SELECT fingerprint, serial_number, kind FROM device_credentials "
                "WHERE serial_number = %s AND status = 'approved' AND revoked_at IS NULL "
                "ORDER BY fingerprint",
                (concerned,),
            )
            remaining += cursor.fetchall()
        conn.commit()
    finally:
        conn.close()
    if not revoked:
        raise HTTPException(status_code=404, detail="No unrevoked key matched")
    logger.warning("[DEVICE-KEY] Revoked %d key(s) by %s", len(revoked), column)
    return {
        "revoked": len(revoked),
        "alsoRevoked": [
            {"fingerprint": f, "serialNumber": s} for f, s in sorted(revoked) if f not in named
        ],
        "stillApproved": [
            {"fingerprint": f, "serialNumber": s, "kind": k} for f, s, k in remaining
        ],
    }


def forget_serial(cursor, serial: str) -> int:
    """Drop a serial's keys and signing history. Revoked keys stay revoked."""
    cursor.execute(
        "DELETE FROM device_credentials WHERE serial_number = %s AND revoked_at IS NULL",
        (serial,),
    )
    keys = max(cursor.rowcount, 0)
    cursor.execute(
        "UPDATE device_credentials SET status = 'released' WHERE serial_number = %s", (serial,)
    )
    cursor.execute("DELETE FROM device_auth_state WHERE serial_number = %s", (serial,))
    return keys + max(cursor.rowcount, 0)


@router.post("/admin/device-credentials/release", dependencies=[Depends(require_admin_principal)])
def release_serial(body: ReleaseRequest):
    """Let a serial start over, as a device never seen: it may report without a
    signature again, and its next key can be accepted."""
    serial = device_identity.normalize_serial(body.serialNumber)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        released = forget_serial(cursor, serial)
        conn.commit()
    finally:
        conn.close()
    if not released:
        raise HTTPException(status_code=404, detail="Nothing is recorded for that serial number")
    logger.warning("[DEVICE-KEY] Released %s", serial)
    return {"released": serial}
