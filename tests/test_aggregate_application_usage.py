from datetime import datetime, timedelta, timezone
import os
from urllib.parse import urlparse

from fastapi import Response
import pg8000
import pytest

from routers import fleet


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="PostgreSQL test URL required")
def test_usage_and_coverage_release_only_room_aggregates(monkeypatch):
    url = urlparse(os.environ["TEST_DATABASE_URL"])
    conn = pg8000.connect(
        host=url.hostname, port=url.port or 5432, user=url.username,
        password=url.password, database=url.path.lstrip("/"),
    )
    day = datetime.now(timezone.utc).date() - timedelta(days=1)
    cur = conn.cursor()
    cur.execute(
        "CREATE TEMP TABLE devices (id integer, serial_number text, platform text, archived bool)"
    )
    cur.execute("CREATE TEMP TABLE inventory (device_id integer, data jsonb)")
    cur.execute("""
        CREATE TEMP TABLE usage_history (
            device_id text, date date, app_name text, launches integer, active_seconds float8
        )
    """)
    cur.execute("""
        INSERT INTO devices VALUES (1, 'DeviceA', 'Darwin', false),
          (2, 'DeviceB', 'Darwin', false), (3, 'DeviceC', 'Windows', false),
          (4, 'DeviceD', 'Windows', true)
    """)
    cur.execute("""
        INSERT INTO inventory VALUES
           (1, '{"location":"Lab 1","department":"Studio"}'),
           (2, '{"room":"Lab 1","department":"Studio"}')
    """)
    cur.executemany(
        "INSERT INTO usage_history VALUES (%s, %s, %s, %s, %s)",
        [
            ("DeviceA", day, "Modeller", 3, 120.0),
            ("DeviceA", day, "Updater", 1, 0.0),
            ("DeviceC", day, "Modeller", 1, 30.0),
            ("DeviceD", day, "Modeller", 9, 600.0),
        ],
    )
    monkeypatch.setattr(fleet, "get_db_connection", lambda: conn)
    response = Response()
    result = fleet.get_aggregate_application_usage(response, day)
    assert result["day"] == day
    assert result["locationBasis"] == "current_inventory"
    assert response.headers["Cache-Control"] == "private, no-store"
    assert "Device" not in repr(result["rows"])
    lab = [row for row in result["rows"] if row["room"] == "Lab 1"]
    assert lab == [
        dict(room="Lab 1", area="Studio", platform="macos", application="Modeller",
             active_seconds=120.0, launches=3, active_devices=1,
             eligible_devices=None, reporting_devices=None),
        dict(room="Lab 1", area="Studio", platform="macos", application="Updater",
             active_seconds=0.0, launches=1, active_devices=0,
             eligible_devices=None, reporting_devices=None),
        dict(room="Lab 1", area="Studio", platform="macos", application=None,
             active_seconds=None, launches=None, active_devices=None,
             eligible_devices=2, reporting_devices=1),
    ]
    assert [row["active_seconds"] for row in result["rows"] if row["platform"] == "windows"
            and row["application"]] == [30.0]
