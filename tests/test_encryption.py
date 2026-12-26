"""File encryption: round trips, tampering, wrong users and passwords."""
import struct

import pytest

from hashed.crypto.encryption import decrypt_file, encrypt_file
from hashed.crypto.key_management import get_group_key


class Box:
    """Encrypts and decrypts with the state folder's paths filled in."""

    def __init__(self, app):
        self.app = app
        self.paths = (str(app.root / "crypto/group_members.json"), str(app.users), str(app.keys))
        self.encrypted = app.root / "file.enc"
        self.output = app.root / "file.out"

    def encrypt(self, content, username="alice", **options):
        source = self.app.root / "file.txt"
        source.write_bytes(content)
        encrypt_file(str(source), str(self.encrypted), username, *self.paths, **options)
        return self.encrypted.read_bytes()

    def decrypt(self, username="alice", password=None):
        decrypt_file(str(self.encrypted), str(self.output), username, *self.paths, password)
        return self.output.read_bytes()


@pytest.fixture
def box(app):
    app.setup_group("alice", "bob")
    return Box(app)


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
@pytest.mark.parametrize("content", [b"", b"hello", b"x" * 16, bytes(range(256)) * 1000])
def test_round_trip_between_members(box, mode, content):
    encrypted = box.encrypt(content, "alice", mode=mode)
    assert box.decrypt("bob") == content
    if len(content) > 4:
        assert content not in encrypted


def test_same_file_encrypts_differently_each_time(box):
    assert box.encrypt(b"hello") != box.encrypt(b"hello")


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
def test_every_altered_byte_is_detected(box, mode):
    encrypted = box.encrypt(b"hello", mode=mode)
    for position in range(len(encrypted)):
        altered = bytearray(encrypted)
        altered[position] ^= 1
        box.encrypted.write_bytes(altered)
        with pytest.raises(ValueError):
            box.decrypt()
    assert not box.output.exists()


@pytest.mark.parametrize("mode", ["GCM", "CBC"])
def test_truncated_or_extended_files_are_rejected(box, mode):
    encrypted = box.encrypt(b"hello", mode=mode)
    for altered in [encrypted[:n] for n in range(len(encrypted))] + [encrypted + b"!"]:
        box.encrypted.write_bytes(altered)
        with pytest.raises(ValueError):
            box.decrypt()
    assert not box.output.exists()


def test_failed_decryption_keeps_existing_output(box):
    encrypted = box.encrypt(b"hello")
    box.output.write_bytes(b"keep me")
    box.encrypted.write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
    with pytest.raises(ValueError, match="tampered"):
        box.decrypt()
    assert box.output.read_bytes() == b"keep me"


def test_non_member_cannot_encrypt_or_decrypt(box):
    box.app.create_user("eve")
    with pytest.raises(ValueError, match="not a group member"):
        box.encrypt(b"hello", "eve")
    box.encrypt(b"hello")
    with pytest.raises(ValueError, match="no copy of the group key"):
        box.decrypt("eve")
    with pytest.raises(FileNotFoundError, match="No private key"):
        box.decrypt("nobody")


def test_someone_elses_private_key_does_not_work(box):
    box.app.create_user("eve")
    box.encrypt(b"hello")
    (box.app.users / "alice.key").write_bytes((box.app.users / "eve.key").read_bytes())
    with pytest.raises(ValueError, match="does not open"):
        box.decrypt("alice")


def test_members_keep_old_files_and_new_members_do_not_get_them(box):
    box.encrypt(b"old")
    box.app.run("group", "rotate-key")
    assert box.decrypt("bob") == b"old"
    box.app.create_user("carol")
    box.app.run("group", "add-user", "--username", "carol")
    with pytest.raises(ValueError, match="no copy of the group key"):
        box.decrypt("carol")
    box.encrypt(b"new")
    assert box.decrypt("carol") == b"new"


def test_version_1_files_open_with_the_current_key(box):
    encrypted = box.encrypt(b"hello")
    _, key_id = get_group_key("alice", str(box.app.users / "alice.key"), box.paths[0], box.paths[2])
    prefix = b"HASHED" + struct.pack(">HH", 2, len(key_id)) + key_id.encode()
    assert encrypted.startswith(prefix)
    box.encrypted.write_bytes(b"HASHED" + struct.pack(">H", 1) + encrypted[len(prefix):])
    assert box.decrypt() == b"hello"


def test_key_id_cannot_be_a_path(box):
    key_id = b"../../elsewhere"
    box.encrypted.write_bytes(b"HASHED" + struct.pack(">HH", 2, len(key_id)) + key_id)
    with pytest.raises(ValueError, match="damaged"):
        box.decrypt()


def test_password_protected_key(app, monkeypatch):
    app.setup_group("alice")
    monkeypatch.setattr("getpass.getpass", lambda prompt: "correct horse")
    app.create_user("bob", "--password")
    app.run("group", "add-user", "--username", "bob")
    box = Box(app)
    box.encrypt(b"hello", "alice")
    assert box.decrypt("bob", "correct horse") == b"hello"
    with pytest.raises(ValueError, match="Wrong password"):
        box.decrypt("bob", "wrong")
    with pytest.raises(ValueError, match="password-protected"):
        box.decrypt("bob")
