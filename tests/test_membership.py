"""Who gets a copy of the group key after add, remove, rotate and revoke."""
import shutil

import pytest

from hashed.crypto.certificates import create_user_certificate, initialize_ca
from hashed.crypto.encryption import decrypt_file, encrypt_file


def encrypt(app, username, name="new"):
    source, output = app.root / f"{name}.txt", app.root / f"{name}.enc"
    source.write_text("secret")
    encrypt_file(str(source), str(output), username, str(app.root / "crypto/group_members.json"),
                 str(app.users), str(app.keys))
    return output


def decrypt(app, username, path):
    output = app.root / f"{path.stem}.{username}.out"
    decrypt_file(str(path), str(output), username, str(app.root / "crypto/group_members.json"),
                 str(app.users), str(app.keys))
    return output.read_text()


def forge_certificate(app, username, common_name=None, ca_name="Test CA"):
    """Replace a user's certificate with one from a rogue CA of the same name."""
    rogue = app.root / "rogue"
    rogue.mkdir()
    ca = str(rogue / "ca.crt"), str(rogue / "ca.key")
    initialize_ca(ca_name, *ca, key_size=2048)
    create_user_certificate(common_name or username, "x@example.com",
                            str(app.users / f"{username}.crt"),
                            str(app.users / f"{username}.key"), *ca, key_size=2048)


def test_removed_user_cannot_read_new_files(app):
    app.setup_group("alice", "bob")
    old_key = app.group()["current_key_id"]
    app.run("group", "remove-user", "--username", "bob")

    assert app.group()["members"] == ["alice"]
    assert app.group()["current_key_id"] != old_key
    assert app.holders() == ["alice"]
    encrypted = encrypt(app, "alice")
    assert decrypt(app, "alice", encrypted) == "secret"
    with pytest.raises((ValueError, FileNotFoundError)):
        decrypt(app, "bob", encrypted)


def test_removing_last_member_retires_the_key(app):
    app.setup_group("alice")
    old_key = app.group()["current_key_id"]
    app.run("group", "remove-user", "--username", "alice")

    assert app.group()["members"] == []
    assert app.group()["current_key_id"] is None
    assert old_key in app.group()["previous_key_ids"]

    app.create_user("bob")
    app.run("group", "add-user", "--username", "bob")
    assert app.holders() == ["bob"]
    with pytest.raises((ValueError, FileNotFoundError)):
        decrypt(app, "alice", encrypt(app, "bob"))


@pytest.mark.parametrize("ca_name", ["Test CA", "Other CA"])
def test_add_user_rejects_rogue_ca(app, ca_name):
    app.setup_group("alice")
    forge_certificate(app, "mallory", ca_name=ca_name)
    app.run("group", "add-user", "--username", "mallory", ok=False)
    assert app.group()["members"] == ["alice"]


def test_add_user_rejects_someone_elses_certificate(app):
    app.setup_group("alice")
    shutil.copy(app.users / "alice.crt", app.users / "mallory.crt")
    app.run("group", "add-user", "--username", "mallory", ok=False)
    assert app.group()["members"] == ["alice"]


@pytest.mark.parametrize("command", ["rotate-key", "add-user", "remove-user"])
def test_new_keys_skip_members_with_forged_certificates(app, command):
    app.setup_group("alice", "bob", "carol")
    app.create_user("dave")
    forge_certificate(app, "bob")
    user = {"add-user": "dave", "remove-user": "carol"}.get(command)
    app.run("group", command, *(["--username", user] if user else []))
    assert "alice" in app.holders()
    assert "bob" not in app.holders()


@pytest.mark.parametrize("command", ["rotate-key", "add-user", "remove-user"])
def test_new_keys_skip_revoked_members(app, command):
    app.setup_group("alice", "bob", "carol")
    app.create_user("dave")
    app.run("cert", "revoke", "--username", "bob", input="n\n")
    assert "bob" in app.group()["members"]  # revoked, but still listed

    user = {"add-user": "dave", "remove-user": "carol"}.get(command)
    app.run("group", command, *(["--username", user] if user else []))
    assert "alice" in app.holders()
    assert "bob" not in app.holders()
