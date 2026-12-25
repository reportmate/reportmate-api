"""TLS settings of the migration connection (alembic/env.py)."""

import ast
import os
import ssl

import pytest

_ENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alembic", "env.py")


def _connect_args():
    # env.py runs migrations when imported, so load only the pieces under test.
    tree = ast.parse(open(_ENV).read())
    keep = [
        n
        for n in tree.body
        if (isinstance(n, ast.FunctionDef) and n.name == "_connect_args")
        or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "_OFF")
    ]
    scope = {"os": os, "ssl": ssl}
    exec(compile(ast.Module(body=keep, type_ignores=[]), _ENV, "exec"), scope)
    return scope["_connect_args"]()


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in ("DB_SSL", "DB_SSL_VERIFY", "DB_SSL_ROOT_CERT"):
        monkeypatch.delenv(name, raising=False)


def test_default_verifies_the_server_certificate():
    context = _connect_args()["ssl_context"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_tls_can_be_turned_off(monkeypatch):
    monkeypatch.setenv("DB_SSL", "false")
    assert _connect_args() == {}


def test_verify_off_keeps_tls_like_the_api_connections(monkeypatch):
    monkeypatch.setenv("DB_SSL_VERIFY", "false")
    assert _connect_args() == {"ssl_context": True}


def test_tls_off_wins_over_verify(monkeypatch):
    monkeypatch.setenv("DB_SSL", "false")
    monkeypatch.setenv("DB_SSL_VERIFY", "false")
    assert _connect_args() == {}


def test_root_certificate_file_is_used(monkeypatch, tmp_path):
    missing = tmp_path / "missing.pem"
    monkeypatch.setenv("DB_SSL_ROOT_CERT", str(missing))
    with pytest.raises(FileNotFoundError):
        _connect_args()
