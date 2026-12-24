"""Two API processes on one database: a report stored through one reaches a
viewer of the other, and streams survive neither a shutdown nor a lost
database connection silently.

Skipped unless TEST_DATABASE_URL points at a PostgreSQL server.
"""

import os
import signal
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest

DATABASE = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE, reason="TEST_DATABASE_URL is not set")

ROOT = Path(__file__).resolve().parent.parent
WEB = {"X-Internal-Secret": "test-internal-secret"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# The tables ingest writes to that the migrations do not create.
TABLES = [
    """CREATE TABLE devices (
           id TEXT PRIMARY KEY, device_id TEXT, serial_number TEXT UNIQUE, name TEXT,
           status TEXT, client_version TEXT, platform TEXT, os TEXT, os_name TEXT,
           os_version TEXT, archived BOOLEAN NOT NULL DEFAULT FALSE,
           last_seen TIMESTAMPTZ, created_at TIMESTAMPTZ, updated_at TIMESTAMPTZ)""",
    """CREATE TABLE events (
           id SERIAL PRIMARY KEY, device_id TEXT, event_type TEXT, module_id TEXT,
           message TEXT, details JSONB, timestamp TIMESTAMPTZ, created_at TIMESTAMPTZ)""",
]


def _connect(url: str):
    import pg8000.dbapi

    from dependencies import _parse_database_url

    conn = pg8000.dbapi.connect(**_parse_database_url(url))
    conn.autocommit = True
    return conn


@pytest.fixture
def database():
    """A database of its own, so no other test's tables are in the way."""
    name = f"event_stream_{uuid.uuid4().hex[:8]}"
    url = f"{DATABASE.split('?')[0].rsplit('/', 1)[0]}/{name}"
    server = _connect(DATABASE)
    server.cursor().execute(f"CREATE DATABASE {name}")
    try:
        conn = _connect(url)
        for statement in TABLES:
            conn.cursor().execute(statement)
        conn.close()
        yield url
    finally:
        server.cursor().execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        server.close()


class Api:
    def __init__(self, log: Path, database: str):
        port = _free_port()
        self.url = f"http://127.0.0.1:{port}/api/v1"
        self.log = log
        env = {
            **os.environ,
            "DATABASE_URL": database,
            "EVENT_STREAM_ENABLED": "true",
            "EVENT_STREAM_HEARTBEAT_SECONDS": "1",
            "EVENT_STREAM_MIN_INTERVAL_SECONDS": "1",
            "EVENT_STREAM_MAX_PER_VIEWER": "1",
            "INSIGHTS_BACKGROUND_REFRESH": "false",
        }
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "main:app", "--port", str(port)],
            cwd=ROOT, env=env, stdout=log.open("w"), stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                if "Listening for changes" in log.read_text():
                    httpx.get(f"{self.url}/health/live", timeout=2).raise_for_status()
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        self.stop()
        raise AssertionError(f"the API did not start:\n{log.read_text()}")

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()

    def stream(self, viewer="a"):
        client = httpx.Client(timeout=15)
        request = client.build_request(
            "GET", f"{self.url}/events/stream", headers={**WEB, "X-Stream-Viewer": viewer}
        )
        return client, client.send(request, stream=True)


def _until(lines, wanted: str, seconds: float = 20):
    deadline = time.monotonic() + seconds
    for line in lines:
        if line == wanted:
            return
        assert time.monotonic() < deadline, f"no {wanted!r}"
    raise AssertionError(f"the stream ended before {wanted!r}")


def _report(api: Api):
    serial = f"STREAM{uuid.uuid4().hex[:10].upper()}"
    response = httpx.post(
        f"{api.url}/events",
        headers={"X-Client-Passphrase": "test-passphrase"},
        json={
            "metadata": {
                "deviceId": str(uuid.uuid4()),
                "serialNumber": serial,
                "collectedAt": "2026-01-01T00:00:00Z",
                "clientVersion": "1",
                "platform": "macOS",
            },
            "events": [{"eventType": "info", "message": "hello", "details": {}}],
        },
        timeout=30,
    )
    assert response.status_code == 200, response.text
    return serial


@pytest.fixture
def pair(tmp_path, database):
    apis = []
    try:
        for name in ("one", "two"):
            apis.append(Api(tmp_path / f"{name}.log", database))
        yield apis
    finally:
        for api in apis:
            api.stop()


def test_two_processes(pair, database):
    one, two = pair

    client, response = two.stream()
    assert response.status_code == 200
    lines = response.iter_lines()
    _until(lines, "event: hello")
    _until(lines, "event: ping")

    serial = _report(one)
    received = []
    for line in lines:
        received.append(line)
        if line == "event: change":
            break
    assert received[-1] == "event: change"
    assert serial not in "".join(received)

    # One stream per viewer: refused while open, allowed once it has gone.
    other, refused = two.stream()
    assert refused.status_code == 429
    other.close()
    client.close()  # a dropped connection
    deadline = time.monotonic() + 15
    while True:
        client, response = two.stream()
        if response.status_code == 200:
            break
        client.close()
        assert time.monotonic() < deadline, "the slot of a dropped viewer was not freed"
        time.sleep(0.5)

    # A lost database connection is replaced, and viewers are told to re-read.
    lines = response.iter_lines()
    _until(lines, "event: hello")
    admin = _connect(DATABASE)
    cursor = admin.cursor()
    cursor.execute(
        "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity "
        "WHERE datname = %s AND query IN ('SELECT 1', 'LISTEN reportmate_changes')",
        (database.rsplit("/", 1)[1],),
    )
    assert cursor.fetchone()[0] == 2  # one listener for each process
    admin.close()
    _until(lines, "event: change", seconds=45)

    # Shutting down ends the stream instead of waiting for it.
    two.process.send_signal(signal.SIGTERM)
    for _ in lines:
        pass
    two.process.wait(timeout=20)
    client.close()
