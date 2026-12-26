"""TLS settings of the API's own database connections (dependencies.py)."""

import ssl

import pytest

import dependencies


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in ("DB_SSL", "DB_SSL_VERIFY", "DB_SSL_ROOT_CERT"):
        monkeypatch.delenv(name, raising=False)


def context():
    return dependencies._parse_database_url("postgresql://u:p@h/db")["ssl_context"]


def assert_verifies(value):
    assert value.verify_mode == ssl.CERT_REQUIRED
    assert value.check_hostname is True


def test_default_verifies_the_server_certificate():
    assert_verifies(context())


@pytest.mark.parametrize("value", ["", "ture", "flase", "off ", "yes", "true"])
def test_anything_but_an_opt_out_verifies(monkeypatch, value):
    monkeypatch.setenv("DB_SSL_VERIFY", value)
    assert_verifies(context())


@pytest.mark.parametrize("value", ["false", "FALSE", "0", "no", "disable"])
def test_an_explicit_opt_out_keeps_tls_without_checking(monkeypatch, value):
    monkeypatch.setenv("DB_SSL_VERIFY", value)
    assert context() is True


def test_tls_off_wins_over_everything(monkeypatch, tmp_path):
    monkeypatch.setenv("DB_SSL", "false")
    monkeypatch.setenv("DB_SSL_VERIFY", "true")
    monkeypatch.setenv("DB_SSL_ROOT_CERT", str(tmp_path / "missing.pem"))
    assert context() is None


def test_verify_on_uses_the_system_trust_store(monkeypatch):
    monkeypatch.setenv("DB_SSL_VERIFY", "true")
    assert_verifies(context())


def test_root_certificate_turns_checking_on(monkeypatch):
    # The system store stands in for a provider's bundle: a real PEM file.
    bundle = ssl.get_default_verify_paths().cafile
    if not bundle:
        pytest.skip("no CA bundle file on this system")
    monkeypatch.setenv("DB_SSL_ROOT_CERT", bundle)
    assert_verifies(context())


def test_missing_root_certificate_is_an_error(monkeypatch, tmp_path):
    monkeypatch.setenv("DB_SSL_ROOT_CERT", str(tmp_path / "missing.pem"))
    with pytest.raises(FileNotFoundError):
        context()


def test_verify_off_wins_over_a_root_certificate(monkeypatch, tmp_path):
    monkeypatch.setenv("DB_SSL_VERIFY", "false")
    monkeypatch.setenv("DB_SSL_ROOT_CERT", str(tmp_path / "missing.pem"))
    assert context() is True
