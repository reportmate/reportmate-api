"""Administrative operations: archive, unarchive, delete devices, diagnostics."""

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from authz import require_admin_principal
from certificate_class import stamp_certificates as _stamp_certificates
from install_status import (
    stamp_items as _stamp_install_items,
    _CIMIAN_ERROR_RE,
    _CIMIAN_WARNING_RE,
    _MUNKI_ERROR_RE,
    install_issue_counts as _install_issue_counts,
)
from dependencies import (
    get_db_connection, get_maintenance_db_connection, invalidate_caches,
    load_sql, logger,
    verify_authentication,
)
import device_identity
from routers.device_credentials import forget_serial

router = APIRouter(tags=["admin"])

# Every table ingest writes a per-device row into, keyed on the serial number.
_MODULE_TABLES = (
    "system", "hardware", "applications", "installs", "network", "security",
    "inventory", "management", "peripherals", "identity", "displays",
    "printers", "profiles",
)


@router.patch("/device/{serial_number}/archive", dependencies=[Depends(verify_authentication)], tags=["devices"])
def archive_device(serial_number: str):
    """
    Archive a device (soft delete).
    
    Archived devices:
    - Are hidden from all bulk endpoints by default
    - Still exist in database with all module data intact
    - Can be unarchived later
    - Do NOT receive new data submissions (rejected at ingestion)
    
    This is useful for:
    - Decommissioned devices
    - Devices being retired/replaced
    - Test devices no longer needed
    - Keeping historical data while hiding from active reports
    
    **Authentication Required:**
    - Windows clients: X-API-PASSPHRASE header
    - Azure resources: X-MS-CLIENT-PRINCIPAL-ID header (Managed Identity)
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Check if device exists
        check_query = load_sql("admin/check_device_archived")
        cursor.execute(check_query, {"serial_number": serial_number})

        device_row = cursor.fetchone()
        if not device_row:
            conn.close()
            raise HTTPException(status_code=404, detail=f"Device {serial_number} not found")

        device_id, currently_archived = device_row

        # Check if already archived
        if currently_archived:
            conn.close()
            return {
                "success": True,
                "message": f"Device {serial_number} is already archived",
                "serialNumber": serial_number,
                "archived": True,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

        # Archive the device
        archive_query = load_sql("admin/archive_device")
        now = datetime.now(timezone.utc)
        cursor.execute(archive_query, {
            "serial_number": serial_number,
            "archived_at": now,
            "updated_at": now
        })

        conn.commit()
        conn.close()
        invalidate_caches()

        logger.info(f"[SUCCESS] Archived device: {serial_number}")

        return {
            "success": True,
            "message": f"Device {serial_number} has been archived",
            "serialNumber": serial_number,
            "archived": True,
            "archivedAt": now.isoformat(),
            "timestamp": now.isoformat()
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to archive device {serial_number}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to archive device: {str(e)}")

@router.patch("/device/{serial_number}/unarchive", dependencies=[Depends(verify_authentication)], tags=["devices"])
def unarchive_device(serial_number: str):
    """
    Unarchive a device (restore from soft delete).
    
    Unarchived devices:
    - Become visible in all bulk endpoints again
    - Can receive new data submissions
    - Restore to 'active' status
    - Retain all historical data
    
    **Authentication Required:**
    - Windows clients: X-API-PASSPHRASE header
    - Azure resources: X-MS-CLIENT-PRINCIPAL-ID header (Managed Identity)
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Check if device exists
        check_query = load_sql("admin/check_device_archived")
        cursor.execute(check_query, {"serial_number": serial_number})

        device_row = cursor.fetchone()
        if not device_row:
            conn.close()
            raise HTTPException(status_code=404, detail=f"Device {serial_number} not found")

        device_id, currently_archived = device_row

        # Check if not archived
        if not currently_archived:
            conn.close()
            return {
                "success": True,
                "message": f"Device {serial_number} is not archived",
                "serialNumber": serial_number,
                "archived": False,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

        # Unarchive the device
        unarchive_query = load_sql("admin/unarchive_device")
        now = datetime.now(timezone.utc)
        cursor.execute(unarchive_query, {
            "serial_number": serial_number,
            "updated_at": now
        })

        conn.commit()
        conn.close()
        invalidate_caches()

        logger.info(f"[SUCCESS] Unarchived device: {serial_number}")

        return {
            "success": True,
            "message": f"Device {serial_number} has been unarchived",
            "serialNumber": serial_number,
            "archived": False,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to unarchive device {serial_number}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to unarchive device: {str(e)}")

@router.delete("/device/{serial_number}", dependencies=[Depends(verify_authentication)], tags=["devices"])
def delete_device(serial_number: str, confirm: bool = Query(False)):
    """
    Permanently delete a device and all its data.
    
    **WARNING: This is a DESTRUCTIVE operation!**
    
    Deletion removes:
    - Device record from devices table
    - Every module row for the device, deleted explicitly: the module tables
      are created by the ingestion path, not by a migration, and none of them
      declares a foreign key to devices, so nothing cascades
    - All events history
    - ALL historical data - cannot be recovered
    
    This should only be used for:
    - Test devices that should not exist
    - Duplicate records
    - Data cleanup/GDPR compliance
    
    **RECOMMENDATION:** Use archive instead of delete to preserve historical data!
    
    Query Parameters:
    - confirm: Must be set to true to confirm deletion (safety check)
    
    **Authentication Required:**
    - Windows clients: X-API-PASSPHRASE header
    - Azure resources: X-MS-CLIENT-PRINCIPAL-ID header (Managed Identity)
    """
    try:
        # Safety check: require explicit confirmation
        if not confirm:
            raise HTTPException(
                status_code=400,
                detail="Deletion requires confirmation. Add ?confirm=true to the request. WARNING: This permanently deletes all device data!"
            )

        conn = get_db_connection()
        cursor = conn.cursor()

        # Check if device exists and get details for logging
        check_query = load_sql("admin/get_device_for_delete")
        cursor.execute(check_query, {"serial_number": serial_number})

        device_row = cursor.fetchone()
        if not device_row:
            conn.close()
            raise HTTPException(status_code=404, detail=f"Device {serial_number} not found")

        device_id, device_uuid, device_name, is_archived = device_row

        # Get module counts for logging
        module_counts = {}

        for table in _MODULE_TABLES:
            try:
                cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE device_id = %s", (device_id,))
                count_result = cursor.fetchone()
                module_counts[table] = count_result[0] if count_result else 0
            except Exception:
                module_counts[table] = 0

        # Get event count
        cursor.execute("SELECT COUNT(*) FROM events WHERE device_id = %s", (device_id,))
        event_count_result = cursor.fetchone()
        event_count = event_count_result[0] if event_count_result else 0

        # Nothing here cascades. The module tables are created by the ingestion
        # path rather than by a migration, and none of them declares a foreign
        # key to devices -- so deleting the device row used to leave every
        # module row and every event behind, unreachable but still present, and
        # this endpoint reported them as deleted anyway. That is where the
        # orphans /admin/orphans finds came from. Each table is therefore
        # cleared explicitly, which is correct whether or not a cascade is ever
        # added.
        cursor.execute("DELETE FROM usage_history WHERE device_id = %s", (device_id,))
        usage_history_deleted = cursor.rowcount

        module_rows_deleted = 0
        for table in _MODULE_TABLES:
            try:
                cursor.execute(f"DELETE FROM {table} WHERE device_id = %s", (device_id,))
                module_rows_deleted += cursor.rowcount
            except Exception:
                # A table this deployment does not have is not an error here.
                conn.rollback()

        cursor.execute("DELETE FROM events WHERE device_id = %s", (device_id,))
        events_deleted = cursor.rowcount

        cursor.execute("""
            DELETE FROM devices
            WHERE serial_number = %s OR id = %s
            RETURNING serial_number
        """, (serial_number, serial_number))

        deleted = cursor.fetchall()
        deleted_count = len(deleted)

        # A deleted device that comes back starts over, with no key on record.
        # Another row spelling the same serial number still relies on its keys.
        # The keys never cost the delete.
        if device_identity.enabled():
            cursor.execute("SAVEPOINT device_keys")
            try:
                for serial in {device_identity.normalize_serial(row[0]) for row in deleted}:
                    cursor.execute(
                        "SELECT 1 FROM devices "
                        f"WHERE {device_identity.serial_sql('serial_number')} = %s LIMIT 1",
                        (serial,),
                    )
                    if cursor.fetchone() is None:
                        forget_serial(cursor, serial)
                cursor.execute("RELEASE SAVEPOINT device_keys")
            except Exception as error:
                cursor.execute("ROLLBACK TO SAVEPOINT device_keys")
                logger.error(
                    f"[DEVICE-KEY] The keys of deleted device {serial_number} "
                    f"could not be forgotten: {error}"
                )

        conn.commit()
        conn.close()
        invalidate_caches()

        if deleted_count == 0:
            raise HTTPException(status_code=404, detail=f"Device {serial_number} not found")

        logger.warning(f"DELETED device: {serial_number} (UUID: {device_uuid}, Name: {device_name})")
        logger.warning(f"   - Archived status: {is_archived}")
        logger.warning(f"   - Events deleted: {events_deleted}")
        logger.warning(f"   - Usage history rows deleted: {usage_history_deleted}")
        logger.warning(f"   - Modules deleted: {module_rows_deleted} records across {len([k for k, v in module_counts.items() if v > 0])} tables")

        return {
            "success": True,
            "message": f"Device {serial_number} and all associated data has been permanently deleted",
            "serialNumber": serial_number,
            "deviceId": device_uuid,
            "deviceName": device_name,
            "wasArchived": is_archived,
            "deletedData": {
                "events": events_deleted,
                "usageHistory": usage_history_deleted,
                "modules": module_counts,
                "totalModuleRecords": module_rows_deleted
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "warning": "This data cannot be recovered"
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete device {serial_number}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to delete device: {str(e)}")

@router.get("/admin/usage-history/date-anomalies", dependencies=[Depends(verify_authentication)], tags=["admin"])
def usage_history_date_anomalies(
    floor: Optional[str] = Query(None, description="Rows dated before this YYYY-MM-DD are implausible (default: 548 days ago, the API's own lookback ceiling)"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum sample rows returned per bucket"),
):
    """
    Rows in usage_history whose `date` could not have been produced by a
    healthy client.

    Read-only. Exists because neither the fleet nor the per-device usage
    endpoint can see these rows: both clamp their lookback to 548 days, so a
    row dated 1976 is invisible to every normal query while still being
    counted by aggregates that scan the whole table.

    Two buckets, each a different defect:

    - **tooOld** - a date below the floor. A client cannot have observed usage
      before it existed, so this is a parsing or conversion fault.
    - **inFuture** - a date after today. Usually a device clock, but it also
      lands rows in windows that have not happened yet, where they will be
      silently included the moment the window arrives.

    `updated_at` is the field that matters when reading the result: it is when
    the row was last written, so it separates a historical mess that a baseline
    reset will clear from a fault that is still occurring and will simply
    repopulate.
    """
    conn = None
    try:
        if floor:
            try:
                floor_date = datetime.strptime(floor, "%Y-%m-%d").date()
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid 'floor' date {floor!r}; expected YYYY-MM-DD",
                )
        else:
            floor_date = (datetime.now(timezone.utc) - timedelta(days=548)).date()

        today = datetime.now(timezone.utc).date()

        conn = get_db_connection()
        cursor = conn.cursor()

        def bucket(where: str, param) -> Dict[str, Any]:
            cursor.execute(
                f"""
                SELECT COUNT(*), COUNT(DISTINCT device_id), COUNT(DISTINCT app_name),
                       MIN(date)::text, MAX(date)::text,
                       MIN(updated_at)::text, MAX(updated_at)::text
                FROM usage_history WHERE {where}
                """,
                (param,),
            )
            c = cursor.fetchone() or (0, 0, 0, None, None, None, None)

            cursor.execute(
                f"""
                SELECT device_id, date::text, app_name, launches,
                       total_seconds, active_seconds, updated_at::text
                FROM usage_history WHERE {where}
                ORDER BY date, device_id, app_name
                LIMIT %s
                """,
                (param, limit),
            )
            rows = [
                {
                    "deviceId": r[0],
                    "date": r[1],
                    "appName": r[2],
                    "launches": int(r[3] or 0),
                    "totalSeconds": float(r[4] or 0),
                    "activeSeconds": float(r[5] or 0),
                    "updatedAt": r[6],
                }
                for r in cursor.fetchall()
            ]

            return {
                "rows": int(c[0] or 0),
                "devices": int(c[1] or 0),
                "applications": int(c[2] or 0),
                "earliestDate": c[3],
                "latestDate": c[4],
                "firstWritten": c[5],
                "lastWritten": c[6],
                "sample": rows,
            }

        too_old = bucket("date < %s", floor_date)
        in_future = bucket("date > %s", today)

        conn.close()
        conn = None

        return {
            "status": "ok",
            "floorDate": str(floor_date),
            "today": str(today),
            "tooOld": too_old,
            "inFuture": in_future,
        }

    except HTTPException:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        raise
    except Exception as e:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        logger.error(f"usage_history date anomaly probe failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


PLATFORM_CASE = """CASE
                WHEN LOWER(COALESCE(d.platform, '')) LIKE '%%mac%%'
                  OR LOWER(COALESCE(d.platform, '')) LIKE '%%darwin%%' THEN 'macOS'
                WHEN LOWER(COALESCE(d.platform, '')) LIKE '%%win%%' THEN 'Windows'
                ELSE 'Other'
            END"""

# One second of slack on the ordering checks: the clients round each counter
# independently, so a session can legitimately carry foreground one second
# above total after rounding. Anything past that is a defect.
ORDERING_SLACK_SECONDS = 1
DAY_SECONDS = 86400


@router.get("/admin/usage-history/integrity", dependencies=[Depends(verify_authentication)], tags=["admin"])
def usage_history_integrity(
    days: int = Query(7, ge=1, le=90, description="Lookback window in days, by row date"),
    sample: int = Query(20, ge=1, le=200, description="Maximum offending device-days returned"),
):
    """
    Physical-plausibility check over recent usage_history rows, per platform.

    The accuracy checks that gated September collection were run by hand
    against the fleet endpoints and per-device histories. This is the same
    check as one query so a timer can run it every day through the term and
    say out loud when a client regression starts inflating the record again.

    Everything here is a hard physical bound, not a heuristic:

    - a duration cannot be negative;
    - foreground cannot exceed total, and active cannot exceed foreground,
      beyond one second of rounding slack;
    - a device cannot accumulate more than 24 hours of foreground or active
      time in one calendar day, summed across its applications.

    The per-platform block for the last complete day gives the day's shape
    (devices with rows, foreground and active hours per device, launches) so
    a check that passes the bounds still shows whether the fleet moved.
    total_seconds is process lifetime with no wall-clock ceiling and is not
    checked against the day; see the usage endpoint for why it is not a
    reportable figure.
    """
    conn = None
    try:
        today = datetime.now(timezone.utc).date()
        cutoff = today - timedelta(days=days)
        # Clients date rows on their local calendar day, so the newest
        # complete day is the one before today everywhere the fleet lives.
        last_complete = today - timedelta(days=1)
        floor_date = today - timedelta(days=548)

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            f"""
            SELECT {PLATFORM_CASE} AS platform,
                   COUNT(*)                                                    AS rows,
                   COUNT(DISTINCT uh.device_id)                                AS devices,
                   COUNT(*) FILTER (WHERE uh.total_seconds < 0
                                       OR uh.active_seconds < 0
                                       OR uh.foreground_seconds < 0)           AS negative_rows,
                   COUNT(*) FILTER (WHERE uh.foreground_seconds
                                          > uh.total_seconds + %s)             AS foreground_over_total,
                   COUNT(*) FILTER (WHERE uh.active_seconds
                                          > uh.foreground_seconds + %s)        AS active_over_foreground,
                   COUNT(*) FILTER (WHERE uh.foreground_seconds > %s
                                       OR uh.active_seconds > %s)              AS rows_over_day
            FROM usage_history uh
            JOIN devices d ON d.serial_number = uh.device_id
            WHERE uh.date >= %s
            GROUP BY 1
            """,
            (ORDERING_SLACK_SECONDS, ORDERING_SLACK_SECONDS, DAY_SECONDS, DAY_SECONDS, cutoff),
        )
        platforms: Dict[str, Dict[str, Any]] = {}
        for row in cursor.fetchall():
            platforms[row[0]] = {
                "rows": int(row[1] or 0),
                "devices": int(row[2] or 0),
                "negativeRows": int(row[3] or 0),
                "foregroundOverTotal": int(row[4] or 0),
                "activeOverForeground": int(row[5] or 0),
                "rowsOverDay": int(row[6] or 0),
            }

        cursor.execute(
            f"""
            SELECT {PLATFORM_CASE} AS platform,
                   uh.device_id, uh.date::text,
                   SUM(uh.foreground_seconds) AS fg, SUM(uh.active_seconds) AS act
            FROM usage_history uh
            JOIN devices d ON d.serial_number = uh.device_id
            WHERE uh.date >= %s
            GROUP BY 1, uh.device_id, uh.date
            HAVING SUM(uh.foreground_seconds) > %s OR SUM(uh.active_seconds) > %s
            ORDER BY GREATEST(SUM(uh.foreground_seconds), SUM(uh.active_seconds)) DESC
            LIMIT %s
            """,
            (cutoff, DAY_SECONDS, DAY_SECONDS, sample),
        )
        over = [
            {
                "platform": r[0],
                "deviceId": r[1],
                "date": r[2],
                "foregroundHours": round(float(r[3] or 0) / 3600, 2),
                "activeHours": round(float(r[4] or 0) / 3600, 2),
            }
            for r in cursor.fetchall()
        ]
        for entry in over:
            platforms.setdefault(entry["platform"], {})
            platforms[entry["platform"]]["deviceDaysOverCeiling"] = (
                platforms[entry["platform"]].get("deviceDaysOverCeiling", 0) + 1
            )
        for stats in platforms.values():
            stats.setdefault("deviceDaysOverCeiling", 0)

        cursor.execute(
            f"""
            SELECT {PLATFORM_CASE} AS platform,
                   COUNT(DISTINCT uh.device_id)          AS devices,
                   SUM(uh.foreground_seconds)            AS fg,
                   SUM(uh.active_seconds)                AS act,
                   SUM(uh.launches)                      AS launches
            FROM usage_history uh
            JOIN devices d ON d.serial_number = uh.device_id
            WHERE uh.date = %s
            GROUP BY 1
            """,
            (last_complete,),
        )
        for row in cursor.fetchall():
            devices = int(row[1] or 0)
            fg_hours = float(row[2] or 0) / 3600
            act_hours = float(row[3] or 0) / 3600
            platforms.setdefault(row[0], {})["lastCompleteDay"] = {
                "date": str(last_complete),
                "devices": devices,
                "foregroundHours": round(fg_hours, 1),
                "activeHours": round(act_hours, 1),
                "foregroundHoursPerDevice": round(fg_hours / devices, 2) if devices else 0.0,
                "activeHoursPerDevice": round(act_hours / devices, 2) if devices else 0.0,
                "launches": int(row[4] or 0),
            }

        cursor.execute(
            """
            SELECT COUNT(*) FILTER (WHERE date < %s) AS too_old,
                   COUNT(*) FILTER (WHERE date > %s) AS in_future
            FROM usage_history
            """,
            (floor_date, today),
        )
        anomalies = cursor.fetchone() or (0, 0)

        conn.close()
        conn = None

        breaches = sum(
            p.get("negativeRows", 0) + p.get("foregroundOverTotal", 0)
            + p.get("activeOverForeground", 0) + p.get("deviceDaysOverCeiling", 0)
            for p in platforms.values()
        ) + int(anomalies[0] or 0) + int(anomalies[1] or 0)

        return {
            "status": "ok",
            "days": days,
            "cutoffDate": str(cutoff),
            "lastCompleteDay": str(last_complete),
            "clean": breaches == 0,
            "platforms": platforms,
            "deviceDaysOverCeiling": over,
            "dateAnomalies": {"tooOld": int(anomalies[0] or 0), "inFuture": int(anomalies[1] or 0)},
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"usage_history integrity probe failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if conn:
            conn.close()


EXPORT_COLUMNS = [
    "device_id", "date", "app_name", "publisher", "launches",
    "total_seconds", "active_seconds", "foreground_seconds", "users", "updated_at",
]
EXPORT_BATCH = 5000


@router.get("/admin/usage-history/export", dependencies=[Depends(verify_authentication)], tags=["admin"])
def usage_history_export(
    start: str = Query(..., alias="from", description="First row date to include, YYYY-MM-DD"),
    end: str = Query(..., alias="to", description="First row date to exclude, YYYY-MM-DD"),
):
    """
    Stream usage_history rows for a date range as CSV.

    usage_history is the one table a device cannot re-report: every other
    module row is a current-state snapshot that self-heals on the next
    check-in. This is the read side of its archive -- the alerts app pulls
    each closed month through here and writes it to blob storage, so the
    record outlives the database's backup window.

    Half-open range ``[from, to)`` on the row date, ordered by date, device
    and application so two exports of the same range are byte-identical.
    Rows stream from a server-side cursor in batches; a month of the current
    fleet is a few hundred thousand rows and never sits in memory at once.
    """
    try:
        start_date = datetime.strptime(start, "%Y-%m-%d").date()
        end_date = datetime.strptime(end, "%Y-%m-%d").date()
    except ValueError:
        raise HTTPException(status_code=400, detail="from/to must be YYYY-MM-DD")
    if end_date <= start_date:
        raise HTTPException(status_code=400, detail="'to' must be after 'from'")

    import csv
    import io

    # Keyset pagination on the ordering key rather than a server-side
    # cursor: the connection is pg8000, which has no named cursors, and
    # a client-side cursor would hold the whole month in memory. Each
    # batch is a bounded query that resumes after the last row sent, so
    # the export is deterministic and the process never holds more than
    # one batch.
    batch_sql = """
        SELECT device_id, date::text, app_name, publisher, launches,
               total_seconds, active_seconds, foreground_seconds,
               COALESCE(users::text, '[]'), updated_at::text
        FROM usage_history
        WHERE date >= %s AND date < %s
          AND (date, device_id, app_name) > (%s, %s, %s)
        ORDER BY date, device_id, app_name
        LIMIT %s
    """

    def fetch_batch(cursor, after):
        cursor.execute(batch_sql, (start_date, end_date, after[0], after[1], after[2], EXPORT_BATCH))
        return cursor.fetchall()

    def encode(batch):
        buf = io.StringIO()
        csv.writer(buf).writerows(batch)
        return buf.getvalue()

    # The first batch is read before the response starts so a database
    # error is a 500, not a 200 with an empty body.
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        first = fetch_batch(cursor, (start_date, "", ""))
    except Exception as e:
        conn.close()
        logger.error(f"usage_history export failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

    def rows():
        try:
            header = io.StringIO()
            csv.writer(header).writerow(EXPORT_COLUMNS)
            yield header.getvalue()
            batch = first
            while batch:
                yield encode(batch)
                if len(batch) < EXPORT_BATCH:
                    break
                last = batch[-1]
                batch = fetch_batch(cursor, (last[1], last[0], last[2]))
        finally:
            conn.close()

    filename = f"usage_history-{start_date}-{end_date}.csv"
    return StreamingResponse(
        rows(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/admin/usage-history/reset-baseline", dependencies=[Depends(verify_authentication)], tags=["admin"])
def reset_usage_history_baseline(
    before: str = Query(..., description="Archive and remove rows dated before this YYYY-MM-DD (exclusive)"),
    confirm: bool = Query(False, description="Must be true to execute; otherwise a preview is returned"),
    reason: str = Query("", description="Recorded on the archived rows so a batch can be identified later"),
    device: Optional[List[str]] = Query(None, description="Limit the reset to these serial numbers; repeat for several"),
):
    """
    Archive and remove usage_history rows before a cutoff date.

    With ``device`` the reset is limited to those serial numbers, for the case
    where one client build wrote bad rows and the rest of the fleet is sound.

    **This is a DESTRUCTIVE operation on the live reporting table.**

    Why it exists: usage_history accumulates client-sent window deltas, so a
    client-side counting defect is written into the table permanently and
    cannot be recomputed from anything the server still holds. Correcting one
    means removing the affected rows. Every row is copied verbatim into
    usage_history_archive first, so the reset is recoverable and "what did we
    report before" stays answerable.

    Not the same as /admin/usage-history/cleanup, which enforces a minimum
    retention of one month and exists for routine ageing-out. This takes an
    explicit cutoff so a term baseline can start clean, and it archives rather
    than discards.

    Without ``confirm=true`` this returns a preview of exactly what would be
    affected and changes nothing. Run the preview first.
    """
    conn = None
    try:
        try:
            cutoff = datetime.strptime(before, "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid 'before' date {before!r}; expected YYYY-MM-DD",
            )

        # A pooled connection's 120s statement_timeout is too short for the
        # table-wide aggregates and the archive copy; use a dedicated one.
        devices = sorted({d.strip() for d in (device or []) if d and d.strip()})
        if devices:
            scope, scope_params = "date < %s AND device_id = ANY(%s)", (cutoff, devices)
        else:
            scope, scope_params = "date < %s", (cutoff,)

        conn = get_maintenance_db_connection()
        cursor = conn.cursor()

        # Preview and execute report the same shape, so what the caller
        # approved is what they can compare the result against.
        cursor.execute(
            """
            SELECT COUNT(*), COUNT(DISTINCT device_id), COUNT(DISTINCT app_name),
                   MIN(date)::text, MAX(date)::text
            FROM usage_history
            WHERE """ + scope,
            scope_params,
        )
        row = cursor.fetchone() or (0, 0, 0, None, None)
        affected = {
            "rows": int(row[0] or 0),
            "devices": int(row[1] or 0),
            "applications": int(row[2] or 0),
            "earliestDate": row[3],
            "latestDate": row[4],
        }

        # What survives the reset, so the caller can see the resulting baseline
        # rather than inferring it.
        cursor.execute(
            "SELECT COUNT(*), MIN(date)::text, MAX(date)::text FROM usage_history WHERE NOT (" + scope + ")",
            scope_params,
        )
        kept = cursor.fetchone() or (0, None, None)
        remaining = {
            "rows": int(kept[0] or 0),
            "earliestDate": kept[1],
            "latestDate": kept[2],
        }

        if not confirm:
            conn.close()
            return {
                "status": "preview",
                "executed": False,
                "cutoffDate": str(cutoff),
                "devices": devices,
                "wouldArchiveAndDelete": affected,
                "wouldRemain": remaining,
                "detail": "Nothing was changed. Re-send with confirm=true to execute.",
            }

        if affected["rows"] == 0:
            conn.close()
            return {
                "status": "ok",
                "executed": True,
                "cutoffDate": str(cutoff),
                "archived": 0,
                "deleted": 0,
                "remaining": remaining,
                "detail": "No rows before the cutoff; nothing to do.",
            }

        # Copy first, then delete, in one transaction: a failure between the
        # two would otherwise destroy rows with no archived copy.
        cursor.execute(
            """
            INSERT INTO usage_history_archive (
                id, device_id, date, app_name, publisher, launches,
                total_seconds, active_seconds, foreground_seconds, users,
                updated_at, reason
            )
            SELECT id, device_id, date, app_name, publisher, launches,
                   total_seconds, active_seconds, foreground_seconds, users,
                   updated_at, %s
            FROM usage_history
            WHERE """ + scope,
            (reason,) + scope_params,
        )
        archived = cursor.rowcount

        cursor.execute("DELETE FROM usage_history WHERE " + scope, scope_params)
        deleted = cursor.rowcount

        # Refuse to commit a partial copy rather than leave rows unrecoverable.
        if archived != deleted:
            conn.rollback()
            conn.close()
            raise HTTPException(
                status_code=500,
                detail=(
                    f"Archived {archived} rows but would delete {deleted}; "
                    "rolled back without changing anything."
                ),
            )

        conn.commit()
        conn.close()
        conn = None

        # The fleet usage endpoints cache their results; without this the
        # report keeps serving the pre-reset numbers.
        invalidate_caches()

        logger.warning(
            "usage_history baseline reset: archived and deleted %s rows before %s devices=%s (reason=%r)",
            deleted, cutoff, devices or "all", reason,
        )

        return {
            "status": "ok",
            "executed": True,
            "cutoffDate": str(cutoff),
            "devices": devices,
            "archived": archived,
            "deleted": deleted,
            "remaining": remaining,
        }

    except HTTPException:
        if conn is not None:
            try:
                conn.rollback()
                conn.close()
            except Exception:
                pass
        raise
    except Exception as e:
        if conn is not None:
            try:
                conn.rollback()
                conn.close()
            except Exception:
                pass
        logger.error(f"usage_history baseline reset failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/admin/usage-history/cleanup", dependencies=[Depends(verify_authentication)], tags=["admin"])
def cleanup_usage_history(
    months: int = Query(default=18, ge=1, le=36, description="Retain data for this many months")
):
    """
    Delete usage_history rows older than the specified retention period.
    Default retention: 18 months. Call via scheduled task or manually.
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cutoff = datetime.now(timezone.utc) - timedelta(days=months * 30)
        cursor.execute("DELETE FROM usage_history WHERE date < %s", (cutoff.date(),))
        deleted = cursor.rowcount
        conn.commit()
        conn.close()
        logger.info(f"Usage history cleanup: deleted {deleted} rows older than {cutoff.date()}")
        return {"deleted": deleted, "cutoffDate": str(cutoff.date()), "retentionMonths": months}
    except Exception as e:
        logger.error(f"Usage history cleanup failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

def _item_is_flagged(item) -> bool:
    """Whether the dashboard counts this Cimian item as an error or a warning.

    Uses the ingest's own matchers rather than a restated set of status
    literals. The restated set is how a cleanup can report success while the
    dashboard does not move: the counter matches any status *containing*
    "error", "failed", "problem" or "warning", so "Install Error", "Removal
    Failed" and "Needs Attention" were all counted and none of them were ever
    cleared.
    """
    if not isinstance(item, dict):
        return False
    status = str(item.get("currentStatus") or "").lower()
    return bool(
        (item.get("lastError") or "").strip()
        or (item.get("lastWarning") or "").strip()
        or (item.get("failureCount", 0) or 0) > 0
        or (item.get("warningCount", 0) or 0) > 0
        or item.get("installLoopDetected", False)
        or item.get("hasInstallLoop", False)
        or _CIMIAN_ERROR_RE.search(status)
        or _CIMIAN_WARNING_RE.search(status)
        or status == "needs_reinstall"
    )


def _clear_cimian_item(item) -> None:
    """Blank one Cimian item's issue fields in place."""
    status = str(item.get("currentStatus") or "").lower()
    item["lastError"] = ""
    item["lastWarning"] = ""
    item["failureCount"] = 0
    item["warningCount"] = 0
    item["installLoopDetected"] = False
    item["hasInstallLoop"] = False
    if (_CIMIAN_ERROR_RE.search(status) or _CIMIAN_WARNING_RE.search(status)
            or status == "needs_reinstall"):
        item["currentStatus"] = "Installed"
        if item.get("mappedStatus"):
            item["mappedStatus"] = "Installed"


def _item_attempt_age_days(item, now) -> float | None:
    """Age in days of the last thing that actually happened to this item.

    An error's age is the age of the attempt that produced it, not the age of the
    device's last check-in. A machine that phones home hourly but has not run a
    managed-install session for a week still carries week-old failures, and
    keying the cleanup on device check-in leaves them on the board forever - one
    lab machine held 45 records dated six days earlier while reporting in daily.
    """
    if not isinstance(item, dict):
        return None
    for key in ("lastAttemptTime", "lastUpdate", "endTime"):
        raw = item.get(key)
        if not raw:
            continue
        try:
            text = str(raw).replace("Z", "+00:00")
            parsed = datetime.fromisoformat(text)
        except (ValueError, TypeError):
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return (now - parsed.astimezone(timezone.utc)).total_seconds() / 86400.0
    return None


def _clear_stale_items_by_age(data, now, max_age_days: float) -> bool:
    """Clear only the flagged items whose own last attempt is older than the cutoff.

    Deliberately narrower than _clear_install_issue_fields: items that were
    attempted recently keep their errors, because those are live.
    """
    if not isinstance(data, dict):
        return False

    modified = False
    for item in (data.get("cimian", {}) or {}).get("items", []) or []:
        if not _item_is_flagged(item):
            continue
        age = _item_attempt_age_days(item, now)
        if age is None or age < max_age_days:
            continue
        _clear_cimian_item(item)
        modified = True

    return modified


def _clear_install_issue_fields(data) -> bool:
    """Blank the error/warning fields of one installs payload in place.

    Returns True when anything changed. Kept as a function so the cleanup
    endpoint and its tests exercise the same rules - a test that restates these
    conditions drifts from them silently, which is how the currentStatus half of
    this cleanup stayed broken once already.
    """
    if not isinstance(data, dict):
        return False

    modified = False

    for item in (data.get("cimian", {}) or {}).get("items", []) or []:
        if not _item_is_flagged(item):
            continue
        _clear_cimian_item(item)
        modified = True

    munki = data.get("munki", {}) or {}
    if munki:
        # errorItems / warningItems are the shape newer clients send and the
        # shape the counter falls back to when no item is individually flagged.
        # Omitting them left every Mac carrying a run-level warning list
        # permanently counted - the cleanup reported success and the Mac
        # warning card did not move.
        for key in ("errors", "warnings", "problemInstalls", "errorItems", "warningItems"):
            value = munki.get(key)
            if isinstance(value, str) and value.strip():
                munki[key] = ""
                modified = True
            elif isinstance(value, list) and value:
                munki[key] = []
                modified = True
        for item in munki.get("items", []) or []:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "").lower()
            cur = str(item.get("currentStatus") or "").lower()
            flagged_status = bool(_MUNKI_ERROR_RE.search(status)) or "warning" in status
            if ((item.get("lastError") or "").strip()
                    or (item.get("lastWarning") or "").strip()
                    or flagged_status
                    or cur in ("error", "warning")):
                item["lastError"] = ""
                item["lastWarning"] = ""
                if flagged_status:
                    item["status"] = "installed"
                if cur in ("error", "warning"):
                    item["currentStatus"] = "Installed"
                modified = True

    return modified


@router.delete("/admin/installs/clear-errors", dependencies=[Depends(verify_authentication)], tags=["admin"])
def clear_stale_installs_errors(
    days: int = Query(default=10, ge=0, le=365, description="Clear errors/warnings from devices that have not reported in this many days; 0 clears every device (they re-report their true state on the next check-in)"),
    item_age_days: float | None = Query(
        default=None, ge=0, le=365,
        description="Also clear individual errors/warnings whose own last attempt is older than this many days, on devices that ARE still checking in. Keying only on device check-in leaves week-old failures on machines that phone home daily."
    )
):
    """
    Clear error and warning fields from installs data for stale devices.

    Targets devices that have not checked in (devices.last_seen) for the
    specified number of days. Clears per-item error/warning fields in Cimian data and
    error/warning strings in Munki data.

    This is a manual maintenance operation - not automated.

    **Authentication Required:**
    - Windows clients: X-API-PASSPHRASE header
    - Azure resources: X-MS-CLIENT-PRINCIPAL-ID header (Managed Identity)
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cutoff = datetime.now(timezone.utc) - timedelta(days=days)

        # Stale means the device itself has not checked in. installs.updated_at
        # is touched on every ingest for every device, so keying on it matched
        # nothing in practice (0 of 300+ devices with dozens idle for weeks);
        # devices.last_seen is the check-in watermark the rest of the API uses.
        cursor.execute(
            """
            SELECT i.device_id, i.data,
                   i.cimian_errors, i.cimian_warnings,
                   i.munki_errors, i.munki_warnings
            FROM installs i
            JOIN devices d ON d.id = i.device_id
            WHERE COALESCE(d.last_seen, i.updated_at) < %s
            """,
            (cutoff,)
        )
        rows = cursor.fetchall()

        cleared_devices = []
        aged_devices = []
        reconciled_devices = []

        # Devices that ARE checking in but carry stale individual failures. The
        # query above cannot see these: their last_seen is current, so nothing
        # about the device is stale - only the errors are.
        if item_age_days is not None:
            cursor.execute("SELECT device_id, data FROM installs")
            for device_id, data in cursor.fetchall():
                if not isinstance(data, dict):
                    continue
                if _clear_stale_items_by_age(data, datetime.now(timezone.utc), item_age_days):
                    ce, cw, me, mw = _install_issue_counts(data)
                    cursor.execute(
                        """
                        UPDATE installs
                        SET data = %s::jsonb,
                            cimian_errors = %s, cimian_warnings = %s,
                            munki_errors = %s, munki_warnings = %s
                        WHERE device_id = %s
                        """,
                        (json.dumps(data), ce, cw, me, mw, device_id)
                    )
                    aged_devices.append(device_id)

        for device_id, data, ce_db, cw_db, me_db, mw_db in rows:
            if not isinstance(data, dict):
                continue

            modified = _clear_install_issue_fields(data)

            # The counter columns are a cache of the payload, and nothing else
            # reconciles them. A row whose payload is already clean but whose
            # columns still say five warnings was skipped entirely - the second
            # full-fleet run cleared 2 devices while the dashboard still showed
            # 275 warning items against payloads with none. Rewrite the columns
            # whenever they disagree with the payload, changed or not.
            ce, cw, me, mw = _install_issue_counts(data)
            stale_counters = (
                (ce, cw, me, mw)
                != (ce_db or 0, cw_db or 0, me_db or 0, mw_db or 0)
            )
            if stale_counters and not modified:
                cursor.execute(
                    """
                    UPDATE installs
                    SET cimian_errors = %s, cimian_warnings = %s,
                        munki_errors = %s, munki_warnings = %s
                    WHERE device_id = %s
                    """,
                    (ce, cw, me, mw, device_id)
                )
                reconciled_devices.append(device_id)

            if modified:
                # The dashboard does not read this JSONB. It sums the
                # precomputed cimian_errors/cimian_warnings/munki_errors/
                # munki_warnings columns that ingest maintains, so rewriting
                # data alone cleared the record everywhere except the place
                # people actually look: /installs/full went clean while the
                # dashboard cards did not move at all. Recompute the counters
                # from the cleared payload with the same helper ingest uses, in
                # the same statement, so the two can never disagree.
                cursor.execute(
                    """
                    UPDATE installs
                    SET data = %s::jsonb,
                        cimian_errors = %s, cimian_warnings = %s,
                        munki_errors = %s, munki_warnings = %s
                    WHERE device_id = %s
                    """,
                    (json.dumps(data), ce, cw, me, mw, device_id)
                )
                cleared_devices.append(device_id)

        conn.commit()
        conn.close()

        if cleared_devices or aged_devices or reconciled_devices:
            invalidate_caches()

        logger.info(
            f"Installs error cleanup: cleared {len(cleared_devices)} devices "
            f"(checked {len(rows)} stale, cutoff {days} days)"
        )

        return {
            "success": True,
            "cleared": len(cleared_devices),
            "clearedByItemAge": len(aged_devices),
            "countersReconciled": len(reconciled_devices),
            "itemAgeDays": item_age_days,
            "clearedByItemAgeDevices": aged_devices,
            "totalStale": len(rows),
            "days": days,
            "cutoffDate": cutoff.isoformat(),
            "clearedDevices": cleared_devices,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    except Exception as e:
        logger.error(f"Installs error cleanup failed: {e}")
        raise HTTPException(status_code=500, detail=f"Installs error cleanup failed: {str(e)}")

@router.post("/admin/installs/reclassify", dependencies=[Depends(verify_authentication)], tags=["admin"])
def reclassify_stored_installs(
    batch: int = Query(default=200, ge=1, le=1000, description="Rows to read per batch; the write is one statement per changed row"),
    limit: int | None = Query(default=None, ge=1, description="Stop after this many rows, for a rehearsal against part of the fleet"),
):
    """
    Re-run the install-item classifier over stored installs rows.

    Every item carries the state ingest decided for it, and the four counter
    columns the dashboard reads are stamped at the same moment. Both therefore
    reflect whatever the classifier said on that device's last check-in, so a
    change to the classifier reaches a device only when it next reports — up to
    an hour for a lab machine, and far longer for a laptop that sleeps.

    This applies the current classifier to what is already stored, so the fleet
    agrees with the code immediately. It is the same two functions ingest calls,
    not a second implementation, and it is idempotent: a row whose stamps and
    counters already match is left untouched, so the JSONB is not rewritten and
    the TOAST churn that would come with it is avoided.

    Batched and manual, never automated — the database is IOPS-constrained and a
    table-wide rewrite belongs off the request path of every other caller.

    **Authentication Required:**
    - Windows clients: X-API-PASSPHRASE header
    - Azure resources: X-MS-CLIENT-PRINCIPAL-ID header (Managed Identity)
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        scanned = 0
        changed = 0
        last_id = 0
        moved = []

        while True:
            remaining = None if limit is None else max(0, limit - scanned)
            if remaining == 0:
                break
            size = batch if remaining is None else min(batch, remaining)
            cursor.execute(
                """
                SELECT id, device_id, data, cimian_errors, cimian_warnings, munki_errors, munki_warnings
                FROM installs
                WHERE id > %s
                ORDER BY id
                LIMIT %s
                """,
                (last_id, size),
            )
            rows = cursor.fetchall()
            if not rows:
                break

            for row_id, device_id, data, ce_old, cw_old, me_old, mw_old in rows:
                last_id = row_id
                scanned += 1
                if not isinstance(data, dict):
                    continue

                before = json.dumps(data, sort_keys=True)
                stamped = _stamp_install_items(data)
                after = json.dumps(stamped, sort_keys=True)
                ce, cw, me, mw = _install_issue_counts(stamped)

                counters_moved = (ce, cw, me, mw) != (ce_old or 0, cw_old or 0, me_old or 0, mw_old or 0)
                if before == after and not counters_moved:
                    continue

                # updated_at is deliberately untouched: /installs/full reports it
                # as collectedAt, so stamping it here would present a maintenance
                # rewrite as a fresh check-in. A sweep over the whole table would
                # otherwise make every long-dead device look like it had just
                # reported, and anything using collectedAt as a freshness key
                # would believe it.
                cursor.execute(
                    """
                    UPDATE installs
                    SET data = %s::jsonb,
                        cimian_errors = %s, cimian_warnings = %s,
                        munki_errors = %s, munki_warnings = %s
                    WHERE id = %s
                    """,
                    (after, ce, cw, me, mw, row_id),
                )
                changed += 1
                if counters_moved and len(moved) < 50:
                    moved.append({
                        "device_id": device_id,
                        "before": {"cimian_errors": ce_old, "cimian_warnings": cw_old,
                                   "munki_errors": me_old, "munki_warnings": mw_old},
                        "after": {"cimian_errors": ce, "cimian_warnings": cw,
                                  "munki_errors": me, "munki_warnings": mw},
                    })

            conn.commit()

        conn.close()
        invalidate_caches()
        logger.info(f"Reclassified stored installs: scanned={scanned} changed={changed}")
        return {
            "success": True,
            "scanned": scanned,
            "changed": changed,
            "countersMoved": len(moved),
            "sample": moved,
        }
    except Exception as e:
        logger.error(f"Failed to reclassify stored installs: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to reclassify stored installs: {e}")


@router.post("/admin/security/certificates/reclassify", dependencies=[Depends(verify_authentication)], tags=["admin"])
def reclassify_stored_certificates(
    batch: int = Query(default=100, ge=1, le=500, description="Rows to read per batch; the write is one statement per changed row"),
    limit: int | None = Query(default=None, ge=1, description="Stop after this many rows, for a rehearsal against part of the fleet"),
):
    """
    Re-run the certificate classifier over stored security rows.

    Ingest stamps every certificate with its class (actionable, system-managed
    or trust-store), a readable name, the issuer's name and its expiry as an
    epoch, so a classifier change reaches a device only on its next check-in.
    This applies the current classifier to what is already stored. It calls the
    same function ingest calls and is idempotent: a row whose stamps already
    match is left untouched.

    Batched and manual, never automated: security rows are large and the
    database is IOPS-constrained.
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        scanned = 0
        changed = 0
        last_id = 0
        classes: Dict[str, int] = {}

        while True:
            remaining = None if limit is None else max(0, limit - scanned)
            if remaining == 0:
                break
            size = batch if remaining is None else min(batch, remaining)
            cursor.execute(
                """
                SELECT s.id, s.data, d.platform
                FROM security s
                LEFT JOIN devices d ON d.serial_number = s.device_id
                WHERE s.id > %s
                ORDER BY s.id
                LIMIT %s
                """,
                (last_id, size),
            )
            rows = cursor.fetchall()
            if not rows:
                break

            for row_id, data, platform in rows:
                last_id = row_id
                scanned += 1
                if not isinstance(data, dict) or not isinstance(data.get("certificates"), list):
                    continue

                try:
                    stamped = _stamp_certificates(data, platform or "")
                except Exception as row_error:
                    logger.warning(f"Skipped certificate reclassify for security row {row_id}: {row_error}")
                    continue
                for cert in stamped["certificates"]:
                    if isinstance(cert, dict):
                        classes[cert["class"]] = classes.get(cert["class"], 0) + 1
                if json.dumps(data, sort_keys=True) == json.dumps(stamped, sort_keys=True):
                    continue

                cursor.execute(
                    "UPDATE security SET data = %s::jsonb, updated_at = %s WHERE id = %s",
                    (json.dumps(stamped), datetime.now(timezone.utc), row_id),
                )
                changed += 1

            conn.commit()

        conn.close()
        invalidate_caches()
        logger.info(f"Reclassified stored certificates: scanned={scanned} changed={changed} classes={classes}")
        return {"success": True, "scanned": scanned, "changed": changed, "certificates": classes}
    except Exception as e:
        logger.error(f"Failed to reclassify stored certificates: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to reclassify stored certificates: {e}")


@router.get("/admin/orphans", dependencies=[Depends(verify_authentication)], tags=["admin"])
def orphaned_module_rows(samples: int = Query(default=5, ge=0, le=50)):
    """
    Module rows whose device no longer exists.

    Every fleet-wide query joins a module table to ``devices``, so a module row
    whose ``device_id`` matches no device contributes to nothing: its errors are
    absent from the dashboard tiles, its items from the installs page, its
    applications from the inventory. The row is still there, still counted by
    the reclassify pass, and still invisible.

    They should not exist -- ingest writes the device row before any module row,
    and deleting a device cascades -- so a non-zero count here is evidence of a
    delete that did not cascade, or of a device row whose id and serial number
    disagree. Read-only: this reports them and removes nothing.
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        tables: Dict[str, Any] = {}
        total = 0
        for table in _MODULE_TABLES:
            try:
                cursor.execute(
                    f"""
                    SELECT COUNT(*) FROM {table} m
                    WHERE NOT EXISTS (
                        SELECT 1 FROM devices d
                        WHERE d.id = m.device_id OR d.serial_number = m.device_id
                    )
                    """
                )
                row = cursor.fetchone()
                count = int(row[0] or 0) if row else 0
            except Exception:
                # A table this deployment does not have is not an orphan story.
                conn.rollback()
                continue
            entry: Dict[str, Any] = {"orphanedRows": count}
            if count and samples:
                cursor.execute(
                    f"""
                    SELECT m.device_id FROM {table} m
                    WHERE NOT EXISTS (
                        SELECT 1 FROM devices d
                        WHERE d.id = m.device_id OR d.serial_number = m.device_id
                    )
                    ORDER BY m.device_id
                    LIMIT %s
                    """,
                    (samples,),
                )
                entry["sample"] = [r[0] for r in cursor.fetchall()]
            tables[table] = entry
            total += count

        # What the invisible installs rows would have contributed, so the size of
        # the gap is reported rather than inferred.
        hidden = {"devices": 0, "errors": 0, "warnings": 0}
        if tables.get("installs", {}).get("orphanedRows"):
            cursor.execute(
                """
                SELECT COUNT(*),
                       COALESCE(SUM(cimian_errors + munki_errors), 0),
                       COALESCE(SUM(cimian_warnings + munki_warnings), 0)
                FROM installs m
                WHERE NOT EXISTS (
                    SELECT 1 FROM devices d
                    WHERE d.id = m.device_id OR d.serial_number = m.device_id
                )
                  AND (cimian_errors + munki_errors + cimian_warnings + munki_warnings) > 0
                """
            )
            row = cursor.fetchone()
            if row:
                hidden = {"devices": int(row[0] or 0),
                          "errors": int(row[1] or 0),
                          "warnings": int(row[2] or 0)}

        conn.close()
        return {
            "success": True,
            "totalOrphanedRows": total,
            "tables": tables,
            "hiddenByOrphanedInstalls": hidden,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except Exception as e:
        logger.error(f"Failed to survey orphaned module rows: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to survey orphaned module rows: {e}")


@router.delete("/admin/orphans", dependencies=[Depends(verify_authentication)], tags=["admin"])
def delete_orphaned_module_rows(
    device_ids: str = Query(..., description="Comma-separated device ids to clean up; each must be an orphan"),
    confirm: bool = Query(False, description="Must be true to delete"),
):
    """
    Delete the module rows of specific orphaned device ids.

    Deliberately not a blanket sweep. An orphan is a module row whose device
    row is gone, and the reason it is gone matters: a machine that is still in
    inventory and might check in again deserves to keep its history, while a
    test id or a hostname-keyed duplicate does not. So the caller names the ids,
    having decided that, and this refuses any id that is not actually an orphan
    -- naming a live device deletes nothing.

    Irreversible, and separate from ``DELETE /device/{serial}``, which is for
    devices that still exist.

    **Authentication Required:**
    - Windows clients: X-API-PASSPHRASE header
    - Azure resources: X-MS-CLIENT-PRINCIPAL-ID header (Managed Identity)
    """
    wanted = [d.strip() for d in device_ids.split(",") if d.strip()]
    if not wanted:
        raise HTTPException(status_code=400, detail="No device ids supplied")
    if not confirm:
        raise HTTPException(
            status_code=400,
            detail="Deletion requires confirmation. Add &confirm=true. This permanently removes the named rows.",
        )

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Refuse anything that still has a device row: this endpoint only ever
        # removes rows that nothing can reach.
        cursor.execute(
            "SELECT id, serial_number FROM devices WHERE id = ANY(%s) OR serial_number = ANY(%s)",
            (wanted, wanted),
        )
        live = {value for row in cursor.fetchall() for value in row if value}
        not_orphans = sorted(set(wanted) & live)
        if not_orphans:
            conn.close()
            raise HTTPException(
                status_code=400,
                detail=f"These device ids still have a device row and are not orphans: {', '.join(not_orphans)}",
            )

        deleted: Dict[str, Dict[str, int]] = {}
        total = 0
        for table in _MODULE_TABLES:
            try:
                cursor.execute(f"DELETE FROM {table} WHERE device_id = ANY(%s)", (wanted,))
            except Exception:
                conn.rollback()
                continue
            if cursor.rowcount:
                deleted.setdefault(table, {})["rows"] = cursor.rowcount
                total += cursor.rowcount

        # Events are keyed the same way and are just as unreachable.
        try:
            cursor.execute("DELETE FROM events WHERE device_id = ANY(%s)", (wanted,))
            if cursor.rowcount:
                deleted.setdefault("events", {})["rows"] = cursor.rowcount
                total += cursor.rowcount
        except Exception:
            conn.rollback()

        conn.commit()
        conn.close()
        invalidate_caches()

        logger.warning("Deleted %d orphaned rows for %s", total, ", ".join(wanted))
        return {
            "success": True,
            "deviceIds": wanted,
            "totalRowsDeleted": total,
            "tables": deleted,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "warning": "This data cannot be recovered",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete orphaned module rows: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to delete orphaned module rows: {e}")


@router.get("/debug/database", dependencies=[Depends(require_admin_principal)], tags=["admin"])
def debug_database():
    """
    Database diagnostic endpoint - analyze storage usage and data cleanup opportunities.
    
    This endpoint helps identify:
    1. Duplicate records per device that should only have 1 row per module
    2. Orphaned records for devices that no longer exist
    3. Historical data retention issues
    4. Table bloat from dead tuples
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        diagnostics = {}

        # 1. Check for duplicate records in module tables (MAJOR ISSUE)
        module_tables = ['inventory', 'system', 'hardware', 'applications', 'network', 
                        'security', 'profiles', 'installs', 'management', 'displays', 'printers', 'peripherals', 'identity']
        duplicates = {}
        total_duplicate_rows = 0

        for table in module_tables:
            try:
                # Each device should have ONLY ONE record per module table
                cursor.execute(f"""
                    SELECT device_id, COUNT(*) as cnt 
                    FROM {table} 
                    GROUP BY device_id 
                    HAVING COUNT(*) > 1
                """)
                dups = cursor.fetchall()
                if dups:
                    device_count = len(dups)
                    total_rows = sum(d[1] for d in dups)
                    excess_rows = total_rows - device_count  # Should only be 1 per device
                    duplicates[table] = {
                        "devicesWithDuplicates": device_count,
                        "totalRows": total_rows,
                        "excessRows": excess_rows,
                        "topOffenders": [{"deviceId": d[0], "count": d[1]} for d in dups[:5]]
                    }
                    total_duplicate_rows += excess_rows
                else:
                    cursor.execute(f"SELECT COUNT(*) FROM {table}")
                    total = cursor.fetchone()[0]
                    duplicates[table] = {
                        "devicesWithDuplicates": 0,
                        "totalRows": total,
                        "excessRows": 0
                    }
            except Exception as e:
                duplicates[table] = {"error": str(e)}

        diagnostics["duplicates"] = duplicates
        diagnostics["totalExcessRows"] = total_duplicate_rows

        # 2. Check for orphaned module records (device doesn't exist)
        orphaned = {}
        total_orphaned = 0
        for table in module_tables:
            try:
                cursor.execute(f"""
                    SELECT COUNT(*) 
                    FROM {table} m
                    LEFT JOIN devices d ON m.device_id = d.serial_number
                    WHERE d.serial_number IS NULL
                """)
                orphan_count = cursor.fetchone()[0]
                if orphan_count > 0:
                    orphaned[table] = orphan_count
                    total_orphaned += orphan_count
            except Exception:
                pass

        diagnostics["orphanedRecords"] = orphaned
        diagnostics["totalOrphanedRecords"] = total_orphaned

        # 3. Check events table - should we have retention policy?
        # Guarded like the per-table stages above: a slow scan degrades this
        # section instead of failing the whole diagnostic with a 500.
        try:
            cursor.execute("SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM events")
            event_row = cursor.fetchone()
            diagnostics["events"] = {
                "totalEvents": event_row[0],
                "oldestEvent": event_row[1].isoformat() if event_row[1] else None,
                "newestEvent": event_row[2].isoformat() if event_row[2] else None
            }
        except Exception as e:
            diagnostics["events"] = {"error": str(e)}

        # 4. Table sizes (guarded: degrade instead of 500 on slow stats)
        try:
            cursor.execute("""
            SELECT 
                relname,
                n_live_tup,
                n_dead_tup,
                pg_size_pretty(pg_total_relation_size(relid)) as total_size
            FROM pg_stat_user_tables 
            WHERE relname IN ('devices', 'events', 'inventory', 'system', 'hardware',
                             'applications', 'profiles', 'network', 'security',
                             'usage_history', 'usage_history_archive', 'installs',
                             'management', 'peripherals', 'identity')
            ORDER BY pg_total_relation_size(relid) DESC
        """)
            table_sizes = []
            for row in cursor.fetchall():
                table_sizes.append({
                    "table": row[0],
                    "liveRows": row[1],
                    "deadRows": row[2],
                    "totalSize": row[3]
                })
            diagnostics["tableSizes"] = table_sizes
        except Exception as e:
            diagnostics["tableSizes"] = {"error": str(e)}

        # 5. Cleanup recommendations
        recommendations = []
        if total_duplicate_rows > 0:
            recommendations.append(f"DELETE {total_duplicate_rows} duplicate rows from module tables (each device should have 1 record per module)")
        if total_orphaned > 0:
            recommendations.append(f"DELETE {total_orphaned} orphaned records (devices no longer exist)")

        diagnostics["recommendations"] = recommendations
        diagnostics["potentialStorageSavings"] = f"~{total_duplicate_rows + total_orphaned} records can be safely removed"

        conn.close()

        return {
            "database": "connected",
            "diagnostics": diagnostics,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    except Exception as e:
        logger.error(f"Database diagnostic failed: {e}")
        raise HTTPException(status_code=500, detail=f"Database diagnostic failed: {str(e)}")
