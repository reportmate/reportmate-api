"""Admin view and revocation of per-device credentials.

Every path is under /admin, so the existing scope rule limits it to admin
credentials.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

import device_identity
from dependencies import get_db_connection, logger, verify_authentication

router = APIRouter(tags=["admin"])


class RevokeRequest(BaseModel):
    """Name one certificate, or every certificate seen for a serial number."""

    fingerprint: Optional[str] = None
    serialNumber: Optional[str] = None
    reason: Optional[str] = Field(default=None, max_length=500)


def _iso(value):
    return value.isoformat() if value else None


@router.get("/admin/device-credentials/report", dependencies=[Depends(verify_authentication)])
def credential_report():
    """Which devices still report with the shared passphrase.

    `method` is how the device's last accepted report authenticated, and is null
    for a device not heard from since DEVICE_CREDENTIALS was turned on.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT d.serial_number, a.last_method, a.last_seen_at,
                   EXISTS (
                       SELECT 1 FROM device_credentials c
                       WHERE c.serial_number = UPPER(TRIM(d.serial_number))
                         AND c.revoked_at IS NULL
                         AND (c.expires_at IS NULL OR c.expires_at > NOW())
                   )
            FROM devices d
            LEFT JOIN device_auth_state a
                   ON a.serial_number = UPPER(TRIM(d.serial_number))
            WHERE d.archived IS NOT TRUE
            ORDER BY d.serial_number
            """
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    devices = [
        {
            "serialNumber": serial,
            "method": method,
            "lastSeenAt": _iso(seen),
            "hasCertificate": bool(has_certificate),
        }
        for serial, method, seen, has_certificate in rows
    ]
    summary = {"total": len(devices), "passphrase": 0, "certificate": 0, "other": 0, "unknown": 0}
    for device in devices:
        method = device["method"]
        if method is None:
            summary["unknown"] += 1
        elif method in ("passphrase", "certificate"):
            summary[method] += 1
        else:
            summary["other"] += 1
    return {"mode": device_identity.MODE, "summary": summary, "devices": devices}


@router.get("/admin/device-credentials", dependencies=[Depends(verify_authentication)])
def list_credentials():
    """Every certificate accepted so far, with its binding and revocation."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT fingerprint, serial_number, subject, expires_at, first_seen_at, "
            "last_seen_at, revoked_at, revoked_reason "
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
                "subject": row[2],
                "expiresAt": _iso(row[3]),
                "firstSeenAt": _iso(row[4]),
                "lastSeenAt": _iso(row[5]),
                "revokedAt": _iso(row[6]),
                "revokedReason": row[7],
            }
            for row in rows
        ]
    }


@router.post("/admin/device-credentials/revoke")
def revoke_credentials(body: RevokeRequest, auth: dict = Depends(verify_authentication)):
    """Revoke certificates the API has seen. Takes effect on the next report."""
    fingerprint = (body.fingerprint or "").replace(":", "").strip().lower()
    serial = device_identity.normalize_serial(body.serialNumber or "")
    if bool(fingerprint) == bool(serial):
        raise HTTPException(status_code=400, detail="Give either fingerprint or serialNumber")

    column, value = ("fingerprint", fingerprint) if fingerprint else ("serial_number", serial)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE device_credentials SET revoked_at = NOW(), revoked_reason = %s "
            f"WHERE {column} = %s AND revoked_at IS NULL",
            (body.reason, value),
        )
        revoked = cursor.rowcount
        conn.commit()
    finally:
        conn.close()
    if not revoked:
        raise HTTPException(status_code=404, detail="No unrevoked certificate matched")
    logger.warning(
        "Revoked %d device certificate(s) by %s (%s)", revoked, column, auth.get("method")
    )
    return {"revoked": revoked}
