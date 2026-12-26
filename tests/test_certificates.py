"""Certificate checks."""
import datetime

import pytest

from hashed.crypto import certificates
from hashed.crypto.certificates import CertificateError, verify_certificate


@pytest.fixture
def paths(app):
    app.setup_group("alice")
    return {
        "cert_path": str(app.users / "alice.crt"),
        "username": "alice",
        "ca_cert_path": str(app.root / "crypto/certs/ca.crt"),
        "revoked_users_file": str(app.root / "crypto/revoked_users.json"),
    }


def test_valid_certificate(paths):
    assert verify_certificate(**paths).public_key()


@pytest.mark.parametrize("days", [-1, 366])
def test_outside_validity_period(paths, monkeypatch, days):
    now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    monkeypatch.setattr(certificates, "_now", lambda: now)
    with pytest.raises(CertificateError, match="expired"):
        verify_certificate(**paths)


def test_name_must_match(paths):
    with pytest.raises(CertificateError, match="someone else"):
        verify_certificate(**{**paths, "username": "Alice"})


def test_damaged_or_missing_certificate(paths, tmp_path):
    bad = tmp_path / "bad.crt"
    with pytest.raises(CertificateError, match="No certificate"):
        verify_certificate(**{**paths, "cert_path": str(bad)})
    bad.write_text("nonsense")
    with pytest.raises(CertificateError, match="damaged"):
        verify_certificate(**{**paths, "cert_path": str(bad)})


def test_certificate_from_replaced_ca_is_rejected(app, paths):
    app.run("cert", "init-ca", "--ca-name", "Test CA", "--no-password", input="y\n")
    with pytest.raises(CertificateError, match="not issued by"):
        verify_certificate(**paths)
