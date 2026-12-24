"""Idempotency-Key replay tests for POST /events."""

from fastapi.testclient import TestClient

from main import app

PAYLOAD = {
    "metadata": {
        "deviceId": "11111111-2222-3333-4444-555555555555",
        "serialNumber": "TESTSERIAL0001",
        "platform": "Windows",
        "collectionType": "Full",
    }
}

AUTH = {"X-Client-Passphrase": "test-passphrase"}


class ReplayCursor:
    """Cursor whose first execute finds the key already stored."""

    def __init__(self):
        self.queries = []

    def execute(self, query, params=None):
        self.queries.append(query)

    def fetchone(self):
        return (1,)


class ReplayConnection:
    def __init__(self):
        self.cur = ReplayCursor()
        self.rolled_back = False
        self.closed = False

    def cursor(self):
        return self.cur

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


def test_replayed_key_is_acknowledged_without_reprocessing(monkeypatch):
    import routers.events as events_router

    conn = ReplayConnection()
    monkeypatch.setattr(events_router, "get_db_connection", lambda: conn)

    client = TestClient(app)
    resp = client.post(
        "/api/v1/events",
        json=PAYLOAD,
        headers={**AUTH, "Idempotency-Key": "retry-abc-123"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "duplicate"
    assert body["idempotent"] is True
    assert body["serialNumber"] == "TESTSERIAL0001"

    assert len(conn.cur.queries) == 1
    assert "idempotency_keys" in conn.cur.queries[0]
    assert conn.rolled_back and conn.closed


class Database:
    """Commit, rollback and savepoint behaviour, without SQL."""

    def __init__(self):
        self.stored = []
        self.fail_on = None

    def connect(self):
        return Connection(self)

    def keys(self):
        return [params[0] for query, params in self.stored if "INSERT INTO idempotency_keys" in query]

    def count(self, text):
        return sum(text in query for query, _ in self.stored)


class Connection:
    def __init__(self, db):
        self.db, self.pending, self.savepoint, self.row = db, [], 0, None
        self.rowcount = 0

    def cursor(self):
        return self

    def execute(self, query, params=None):
        if query.startswith("SAVEPOINT"):
            self.savepoint = len(self.pending)
            return
        if query.startswith("ROLLBACK TO"):
            del self.pending[self.savepoint:]
            return
        if self.db.fail_on and self.db.fail_on(query, params):
            raise RuntimeError("refused")
        self.row = (1,)
        known = self.db.keys() + [p[0] for q, p in self.pending if "INSERT INTO idempotency_keys" in q]
        if "FROM idempotency_keys" in query:
            self.row = (1,) if params[0] in known else None
            return
        if "INSERT INTO idempotency_keys" in query and params[0] in known:
            self.row = None
            return
        self.pending.append((query, params))

    def fetchone(self):
        return self.row

    def commit(self):
        self.db.stored += self.pending
        self.pending = []

    def rollback(self):
        self.pending = []

    def close(self):
        pass


def _submit(monkeypatch, db, payload):
    import routers.events as events_router

    async def quiet(*args, **kwargs):
        return None

    monkeypatch.setattr(events_router, "get_db_connection", db.connect)
    monkeypatch.setattr(events_router, "broadcast_event", quiet)
    monkeypatch.setattr(events_router, "record_ingest_failure", lambda **kwargs: None)
    monkeypatch.setattr(events_router, "_usage_client_too_old", lambda *args: False)
    return TestClient(app).post("/api/v1/events", json=payload, headers={**AUTH, "Idempotency-Key": "k1"})


def test_a_retry_after_a_late_failure_is_processed_and_usage_counted_once(monkeypatch):
    from datetime import date

    db = Database()
    payload = {
        **PAYLOAD,
        "applications": {"dailyUsageHistory": [{
            "date": date.today().isoformat(), "appName": "Editor", "launches": 1,
            "totalSeconds": 60, "activeSeconds": 60, "foregroundSeconds": 60,
        }]},
        "events": [{"eventType": "info", "message": "hello", "details": {}}],
    }

    db.fail_on = lambda query, params: "device_ingest_state" in query
    assert _submit(monkeypatch, db, payload).status_code == 500
    assert db.keys() == ["usage:k1"]
    assert db.count("INSERT INTO events") == 0
    usage_rows = db.count("active_seconds")
    assert usage_rows >= 1

    db.fail_on = None
    body = _submit(monkeypatch, db, payload).json()
    assert body.get("success") is True and body["events_stored"] == 1
    assert db.count("INSERT INTO events") == 1
    assert db.count("active_seconds") == usage_rows
    assert sorted(db.keys()) == ["k1", "usage:k1"]

    assert _submit(monkeypatch, db, payload).json()["status"] == "duplicate"
    assert db.count("INSERT INTO events") == 1


def test_a_refused_event_keeps_the_events_before_it(monkeypatch):
    db = Database()
    db.fail_on = lambda query, params: "INSERT INTO events" in query and "bad" in str(params)
    events = [{"eventType": "info", "message": m, "details": {}} for m in ("first", "bad", "last")]

    body = _submit(monkeypatch, db, {**PAYLOAD, "events": events}).json()

    assert body["events_stored"] == 2
    assert db.count("INSERT INTO events") == 2
