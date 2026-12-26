"""
File encryption with the group key.

Encrypted file layout (integers are big-endian):
    "HASHED" | version (2) | key ID length (2) | key ID | nonce length (2) | nonce |
    tag length (2) | tag | ciphertext length (8) | ciphertext

Version 1 files have no key ID and are opened with the current group key.
A 12-byte nonce means AES-GCM; a 16-byte one means AES-CBC with HMAC-SHA256.
"""
import logging
import os
import struct
import uuid

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hashed.crypto.certificates import check_username
from hashed.crypto.key_management import get_group_key, unwrap_group_key
from hashed.files import write_atomic

logger = logging.getLogger("hashed.crypto.encryption")

MAGIC = b"HASHED"
VERSION = 2


def private_key_path_for(username, cert_dir):
    """Return the path of a user's private key, checking that it exists."""
    check_username(username)
    path = os.path.join(cert_dir, f"{username}.key")
    if not os.path.exists(path):
        raise FileNotFoundError(f"No private key found for {username}")
    return path


def _hmac(key, data):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h


def _encrypt(key, plaintext, mode):
    """Return (nonce, tag, ciphertext)."""
    if mode == "GCM":
        nonce = os.urandom(12)
        encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return nonce, encryptor.tag, ciphertext
    if mode == "CBC":
        nonce = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        encryptor = Cipher(algorithms.AES(key), modes.CBC(nonce)).encryptor()
        ciphertext = (encryptor.update(padder.update(plaintext) + padder.finalize())
                      + encryptor.finalize())
        return nonce, _hmac(key, nonce + ciphertext).finalize(), ciphertext
    raise ValueError(f"Unsupported encryption mode: {mode} (use GCM or CBC)")


def _decrypt(key, nonce, tag, ciphertext):
    """Return the plaintext, or raise ValueError if the file was altered."""
    try:
        if len(nonce) == 12:
            decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
            return decryptor.update(ciphertext) + decryptor.finalize()
        if len(nonce) == 16:
            _hmac(key, nonce + ciphertext).verify(tag)
            decryptor = Cipher(algorithms.AES(key), modes.CBC(nonce)).decryptor()
            unpadder = padding.PKCS7(128).unpadder()
            return (unpadder.update(decryptor.update(ciphertext) + decryptor.finalize())
                    + unpadder.finalize())
        raise ValueError(f"Unsupported nonce size: {len(nonce)}")
    except (InvalidTag, InvalidSignature, ValueError) as e:
        raise ValueError("Decryption failed: the file is damaged or was tampered with") from e


def _read_exactly(f, size):
    data = f.read(size)
    if len(data) != size:
        raise ValueError("Encrypted file is damaged or incomplete")
    return data


def _read_field(f):
    return _read_exactly(f, struct.unpack(">H", _read_exactly(f, 2))[0])


def _read_encrypted(path):
    """Return (key ID or None, nonce, tag, ciphertext)."""
    with open(path, "rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError("Not a file encrypted by hashed")
        version = struct.unpack(">H", _read_exactly(f, 2))[0]
        if version not in (1, 2):
            raise ValueError(f"Unsupported file version: {version}")

        key_id = None
        if version == 2:
            try:
                # The ID becomes part of a path, so accept nothing but a UUID.
                key_id = str(uuid.UUID(_read_field(f).decode("ascii")))
            except ValueError as e:
                raise ValueError("Encrypted file is damaged or incomplete") from e

        nonce = _read_field(f)
        tag = _read_field(f)
        size = struct.unpack(">Q", _read_exactly(f, 8))[0]
        ciphertext = f.read()
        if len(ciphertext) != size:
            raise ValueError("Encrypted file is damaged or incomplete")
        return key_id, nonce, tag, ciphertext


def encrypt_file(file_path, output_path, username, group_members_file, cert_dir, key_storage_path,
                 mode="GCM", password=None):
    """
    Encrypt a file with the current group key

    Args:
        file_path (str): Path to the file to encrypt
        output_path (str): Path to save the encrypted file
        username (str): Group member performing the encryption
        group_members_file (str): Path to the group members file
        cert_dir (str): Directory containing user certificates and private keys
        key_storage_path (str): Directory holding wrapped group keys
        mode (str): "GCM" or "CBC"
        password (str, optional): Password of the user's private key
    """
    private_key_path = private_key_path_for(username, cert_dir)
    group_key, key_id = get_group_key(username, private_key_path, group_members_file,
                                      key_storage_path, password)

    with open(file_path, "rb") as f:
        plaintext = f.read()
    nonce, tag, ciphertext = _encrypt(group_key, plaintext, mode)

    header = MAGIC + struct.pack(">H", VERSION)
    for field in (key_id.encode("ascii"), nonce, tag):
        header += struct.pack(">H", len(field)) + field
    write_atomic(output_path, header + struct.pack(">Q", len(ciphertext)) + ciphertext)
    logger.info(f"Encrypted {file_path}")


def decrypt_file(file_path, output_path, username, group_members_file, cert_dir, key_storage_path,
                 password=None):
    """
    Decrypt a file with the group key it was encrypted with

    Nothing is written unless the whole file passes its integrity check.
    Arguments are the same as for encrypt_file.
    """
    private_key_path = private_key_path_for(username, cert_dir)
    key_id, nonce, tag, ciphertext = _read_encrypted(file_path)

    if key_id is None:
        group_key, _ = get_group_key(username, private_key_path, group_members_file,
                                     key_storage_path, password)
    else:
        group_key = unwrap_group_key(username, private_key_path, key_id, key_storage_path, password)

    write_atomic(output_path, _decrypt(group_key, nonce, tag, ciphertext))
    logger.info(f"Decrypted to {output_path}")
