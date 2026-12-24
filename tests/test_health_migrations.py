"""/health reports a database upgrade that failed at startup."""

from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

import main
import migrations
from routers import health

URL = "/api/v1/health"


@pytest.fixture(autouse=True)
def with_database(monkeypatch):
    monkeypatch.setattr(health, "get_db_connection", MagicMock())
    monkeypatch.setattr(migrations, "state", "not_run")
    monkeypatch.setattr(main.insights, "start_warmup", lambda: None)


def test_a_failed_upgrade_is_degraded_but_does_not_stop_the_container(monkeypatch):
    def fail(*args):
        raise RuntimeError("column secret_column already exists")

    monkeypatch.setattr(migrations.command, "upgrade", fail)
    with TestClient(main.app) as client:
        resp = client.get(URL)

    assert resp.status_code == 200
    body = resp.json()
    assert (body["status"], body["migrations"]) == ("degraded", "failed")
    assert "secret_column" not in resp.text


def test_a_finished_upgrade_is_healthy(monkeypatch):
    monkeypatch.setattr(migrations.command, "upgrade", lambda *args: None)
    with TestClient(main.app) as client:
        body = client.get(URL).json()

    assert (body["status"], body["migrations"]) == ("healthy", "current")
