"""The command-line interface, with a fake Google Drive."""
import logging
import os
import stat
import subprocess
import sys

import pytest

from hashed import files


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def passwords(monkeypatch):
    """Answers password prompts in order."""
    answers = []
    monkeypatch.setattr("getpass.getpass", lambda prompt: answers.pop(0))
    return answers


def upload(app, content=b"secret", username="alice", **kwargs):
    source = app.root / "notes.txt"
    source.write_bytes(content)
    return app.run("file", "upload", "--file-path", str(source), "--username", username, **kwargs)


def download(app, file_id, username="bob", **kwargs):
    output = app.root / "out.txt"
    app.run("file", "download", "--file-id", file_id, "--output-path", str(output),
            "--username", username, **kwargs)
    return output


def test_upload_and_download(app, drive):
    app.setup_group("alice", "bob")
    result = upload(app)
    (file_id, (name, content)), = drive.files.items()
    assert file_id in result.output
    assert name == "notes.txt"
    assert content.startswith(b"HASHED") and b"secret" not in content
    assert download(app, file_id).read_bytes() == b"secret"
    assert list(app.temp.iterdir()) == []


def test_removed_user_is_locked_out_of_new_uploads(app, drive):
    app.setup_group("alice", "bob")
    upload(app)
    old_id = list(drive.files)[-1]
    app.run("group", "remove-user", "--username", "bob")
    upload(app)
    new_id = list(drive.files)[-1]
    assert not download(app, new_id, ok=False).exists()
    download(app, old_id)  # removal cannot take back older files


def test_list_shows_every_page(app, drive):
    assert "No files" in app.run("file", "list").output
    drive.files = {f"id{n}": (f"name{n}", b"") for n in range(5)}
    output = app.run("file", "list").output
    assert all(f"id{n}  name{n}" in output for n in range(5))


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_failed_upload_leaves_no_temporary_files(app, drive, method):
    app.setup_group("alice")
    drive.fail_on = method
    result = upload(app, ok=False)
    assert "Could not upload the file" in result.output and "quota exceeded" in result.output
    assert list(app.temp.iterdir()) == []


def test_failed_download_leaves_no_files(app, drive):
    app.setup_group("alice", "bob")
    drive.files["bad"] = ("bad", b"HASHED garbage")
    for file_id in ("bad", "missing"):
        assert not download(app, file_id, ok=False).exists()
        assert list(app.temp.iterdir()) == []


def test_missing_google_credentials(app):
    app.setup_group("alice")
    result = upload(app, ok=False)
    assert "OAuth client file not found" in result.output
    assert list(app.temp.iterdir()) == []


def test_passwords(app, drive, passwords):
    passwords += ["ca pw", "ca pw"]
    app.run("cert", "init-ca", "--ca-name", "Test CA")
    app.run("group", "init")

    passwords += ["wrong", "alice pw", "alice pw"]
    assert "Wrong password" in app.create_user("alice", "--password", ok=False).output
    passwords += ["ca pw", "one", "two"]
    assert "do not match" in app.create_user("alice", "--password", ok=False).output
    assert not (app.users / "alice.key").exists()
    passwords += ["ca pw", "alice pw", "alice pw"]
    app.create_user("alice", "--password")
    app.run("group", "add-user", "--username", "alice")

    passwords += ["wrong"]
    assert "Wrong password" in upload(app, ok=False).output
    passwords += ["alice pw"]
    upload(app)
    passwords += ["alice pw"]
    assert download(app, *drive.files, username="alice").read_bytes() == b"secret"
    assert passwords == []


def test_state_is_private(app):
    app.setup_group("alice")
    private = [app.root / "crypto/certs/ca.key", *app.users.glob("*.key"), *app.keys.glob("*/*.key")]
    assert len(private) == 3
    assert {mode(path) for path in private} == {0o600}


def test_replacing_a_readable_key_makes_it_private(app):
    app.setup_group("alice")
    key = app.users / "alice.key"
    key.chmod(0o644)
    app.create_user("alice", input="y\n")
    assert mode(key) == 0o600


def test_revoke_and_remove(app):
    app.setup_group("alice", "bob")
    app.run("cert", "revoke", "--username", "bob", input="y\n")
    assert app.group()["members"] == ["alice"]
    assert app.holders() == ["alice"]
    assert "revoked" in app.run("group", "add-user", "--username", "bob", ok=False).output


def test_revoke_only_warns_until_key_is_changed(app):
    app.setup_group("alice", "bob")
    assert "still holds" in app.run("cert", "revoke", "--username", "bob", input="n\n").output
    assert "bob did not get the new group key" in app.run("group", "rotate-key").output


def test_starting_the_group_again_needs_members_added_again(app):
    app.setup_group("alice")
    app.run("group", "init", input="n\n", ok=False)
    assert app.group()["members"] == ["alice"]
    app.run("group", "init", input="y\n")
    assert app.group()["members"] == []
    app.run("group", "add-user", "--username", "alice")
    assert app.holders() == ["alice"]


def test_failed_key_change_leaves_group_as_it_was(app, monkeypatch):
    app.setup_group("alice", "bob")
    before, folders = app.group(), sorted(app.keys.iterdir())

    def fail(source, target):
        raise OSError("disk full")
    monkeypatch.setattr(files.os, "replace", fail)
    assert "disk full" in app.run("group", "remove-user", "--username", "bob", ok=False).output
    assert app.group() == before
    assert sorted(app.keys.iterdir()) == folders
    assert not list(app.root.rglob(".hashed-*"))


@pytest.mark.parametrize("name", ["ca.crt", "revoked_users.json"])
def test_unreadable_trust_data_stops_key_changes(app, name):
    app.setup_group("alice", "bob")
    before = app.group()
    folder = app.root / ("crypto/certs" if name == "ca.crt" else "crypto")
    (folder / name).write_text("nonsense")
    app.run("group", "rotate-key", ok=False)
    assert app.group() == before


@pytest.mark.parametrize("args, message", [
    (["cert", "create-user", "--username", "a", "--email", "a@example.com"], "No CA exists yet"),
    (["cert", "create-user", "--username", "../a", "--email", "a@example.com"], "Invalid username"),
    (["cert", "revoke", "--username", "a"], "No certificate found"),
    (["group", "add-user", "--username", "a"], "No group exists yet"),
    (["group", "remove-user", "--username", "a"], "No group exists yet"),
    (["group", "rotate-key"], "No group exists yet"),
    (["file", "upload", "--file-path", "missing", "--username", "a"], "does not exist"),
    (["file", "download", "--file-id", "x", "--output-path", "y", "--username", "a"],
     "No private key found"),
])
def test_clear_errors_before_setup(app, args, message):
    output = app.run(*args, ok=False).output
    assert message in output
    assert "Traceback" not in output


def test_clear_errors_about_members(app):
    app.setup_group("alice")
    run = app.run
    assert "already a group member" in run("group", "add-user", "--username", "alice", ok=False).output
    assert "not a group member" in run("group", "remove-user", "--username", "bob", ok=False).output
    run("group", "remove-user", "--username", "alice")
    assert "no members" in run("group", "rotate-key", ok=False).output


def test_unknown_setting_is_reported(app):
    app.config.write_text("crypto: {keysize: 1}\n")
    assert "crypto.keysize" in app.run("group", "init", ok=False).output


@pytest.mark.parametrize("use_option", [True, False])
def test_state_goes_only_to_the_chosen_folder(tmp_path, use_option):
    """Runs a separate process from an unrelated folder."""
    cwd, home, user_home = (tmp_path / name for name in ("cwd", "state", "user"))
    cwd.mkdir()
    user_home.mkdir()
    env = {**os.environ, "HOME": str(user_home)}
    env.pop("HASHED_HOME", None)
    args = ["--home", str(home)] if use_option else []
    subprocess.run([sys.executable, "-m", "hashed", *args, "group", "init"],
                   cwd=cwd, env=env, check=True)
    state = home if use_option else user_home / ".hashed"
    assert (state / "crypto/group_members.json").exists()
    assert (state / "logs/hashed.log").exists()
    assert mode(state) == 0o700
    assert list(cwd.iterdir()) == []


@pytest.fixture(autouse=True)
def close_log_files():
    yield
    for handler in logging.getLogger("hashed").handlers[:]:
        logging.getLogger("hashed").removeHandler(handler)
        handler.close()
