import json
import re
import uuid
from urllib.parse import parse_qs, urlparse

import httplib2
import pytest
from click.testing import CliRunner
from googleapiclient.discovery import build

from hashed.cli import cli
from hashed.drive import drive_api


class App:
    """Runs the real CLI against a throwaway state folder."""

    def __init__(self, root):
        self.root = root
        self.users = root / "crypto/certs/users"
        self.keys = root / "crypto/keys"
        self.temp = root / "temp"
        self.config = root / "test-config.yaml"
        self.config.write_text("crypto: {key_size: 2048}\n")  # faster than 4096

    def run(self, *args, input=None, ok=True):
        result = CliRunner().invoke(cli, ["--config", str(self.config), *args], input=input)
        if ok:
            assert result.exit_code == 0, result.output
        else:
            assert result.exit_code != 0, result.output
        return result

    def group(self):
        return json.loads((self.root / "crypto/group_members.json").read_text())

    def holders(self):
        """Users holding a wrapped copy of the current group key."""
        folder = self.keys / f"{self.group()['current_key_id']}_keys"
        return sorted(p.stem for p in folder.glob("*.key"))

    def create_user(self, name, *options, **kwargs):
        return self.run("cert", "create-user", "--username", name, "--email",
                        f"{name}@example.com", *(options or ["--no-password"]), **kwargs)

    def setup_group(self, *names):
        self.run("cert", "init-ca", "--ca-name", "Test CA", "--no-password")
        self.run("group", "init")
        for name in names:
            self.create_user(name)
            self.run("group", "add-user", "--username", name)


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("HASHED_HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    return App(tmp_path)


class FakeDrive:
    """An in-memory Google Drive, reached through the real Google client library."""

    PAGE_SIZE = 2

    def __init__(self):
        self.files = {}  # ID -> (name, content)
        self.pending_name = None
        self.fail_on = None

    def request(self, uri, method="GET", body=None, headers=None, **_):
        url = urlparse(uri)
        query = parse_qs(url.query)
        if self.fail_on == method:
            return self.reply({"error": {"code": 403, "message": "quota exceeded"}}, status=403)

        if method == "POST":  # start of a resumable upload
            self.pending_name = json.loads(body)["name"]
            return self.reply({}, location="https://www.googleapis.com/upload/session")
        if method == "PUT":
            file_id = uuid.uuid4().hex
            self.files[file_id] = (self.pending_name, body if isinstance(body, bytes) else body.read())
            return self.reply({"id": file_id})

        match = re.search(r"/files/([^/]+)$", url.path)
        if not match:
            start = int(query.get("pageToken", ["0"])[0])
            items = [{"id": i, "name": name} for i, (name, _) in self.files.items()]
            page = {"files": items[start:start + self.PAGE_SIZE]}
            if start + self.PAGE_SIZE < len(items):
                page["nextPageToken"] = str(start + self.PAGE_SIZE)
            return self.reply(page)

        if match[1] not in self.files:
            return self.reply({"error": {"code": 404, "message": "File not found"}}, status=404)
        name, content = self.files[match[1]]
        if query.get("alt") == ["media"]:
            return httplib2.Response({"status": 200, "content-length": str(len(content))}), content
        return self.reply({"name": name})

    @staticmethod
    def reply(data, status=200, **headers):
        response = httplib2.Response({"status": status, "content-type": "application/json", **headers})
        return response, json.dumps(data).encode()


@pytest.fixture
def drive(monkeypatch):
    fake = FakeDrive()
    monkeypatch.setattr(drive_api, "get_credentials", lambda *args: None)
    monkeypatch.setattr(drive_api, "build",
                        lambda name, version, credentials: build(name, version, http=fake))
    return fake
