"""Google sign-in, without contacting Google."""
import datetime
import json
import stat

import pytest
from google.auth.exceptions import RefreshError
from google.oauth2.credentials import Credentials

from hashed.drive import drive_auth

SCOPES = ["https://www.googleapis.com/auth/drive.file"]


def credentials(token, hours):
    expiry = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return Credentials(token, refresh_token="fake-refresh", client_id="fake-id",
                       client_secret="fake-secret", token_uri="https://example.com/token",
                       scopes=SCOPES, expiry=expiry + datetime.timedelta(hours=hours))


@pytest.fixture
def sign_in(tmp_path, monkeypatch):
    """Calls get_credentials with a browser sign-in that always succeeds."""
    client_file, token_file = tmp_path / "credentials.json", tmp_path / "token.json"
    client_file.write_text("{}")

    class Flow:
        @classmethod
        def from_client_secrets_file(cls, path, scopes):
            return cls()

        def run_local_server(self, port):
            return credentials("from-browser", 1)

    monkeypatch.setattr(drive_auth, "InstalledAppFlow", Flow)

    def call(saved=None):
        if saved is not None:
            token_file.write_text(saved if isinstance(saved, str) else saved.to_json())
        return drive_auth.get_credentials(str(token_file), str(client_file), SCOPES).token
    call.token_file = token_file
    return call


def test_first_sign_in_is_saved_privately(sign_in):
    assert sign_in() == "from-browser"
    assert json.loads(sign_in.token_file.read_text())["token"] == "from-browser"
    assert stat.S_IMODE(sign_in.token_file.stat().st_mode) == 0o600


def test_valid_sign_in_is_reused(sign_in):
    assert sign_in(credentials("saved", 1)) == "saved"


def test_damaged_sign_in_is_replaced(sign_in):
    assert sign_in("nonsense") == "from-browser"


def test_expired_sign_in_is_refreshed(sign_in, monkeypatch):
    def refresh(self, request):
        self.token = "refreshed"
    monkeypatch.setattr(Credentials, "refresh", refresh)
    assert sign_in(credentials("old", -1)) == "refreshed"
    assert json.loads(sign_in.token_file.read_text())["token"] == "refreshed"


def test_failed_refresh_signs_in_again(sign_in, monkeypatch):
    def refresh(self, request):
        raise RefreshError("revoked")
    monkeypatch.setattr(Credentials, "refresh", refresh)
    assert sign_in(credentials("old", -1)) == "from-browser"
