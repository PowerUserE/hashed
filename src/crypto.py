"""
crypto.py
Implements symmetric encryption/decryption (AES-GCM),
certificate parsing, and key-related operations.
"""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import load_pem_x509_certificate
import os

def generate_symmetric_key(key_size=256) -> bytes:
    """Generate a random symmetric key (AES)."""
    return AESGCM.generate_key(bit_length=key_size)

def encrypt_data(plaintext: bytes, key: bytes) -> (bytes, bytes):
    """
    Encrypt plaintext using AES-GCM.
    Returns (nonce, ciphertext).
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext

def decrypt_data(nonce: bytes, ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt ciphertext using AES-GCM.
    Returns the plaintext.
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext

def load_certificate(cert_path: str):
    """
    Load an X.509 certificate (PEM) from file and return the certificate object.
    """
    with open(cert_path, "rb") as f:
        cert_data = f.read()
    cert = load_pem_x509_certificate(cert_data)
    return cert

def encrypt_with_public_key(data: bytes, public_key):
    """
    Encrypt arbitrary data (e.g., the group key) with a public key (RSA).
    Returns the encrypted bytes.
    """
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def decrypt_with_private_key(encrypted_data: bytes, private_key):
    """
    Decrypt data (e.g., the group key) using a private key (RSA).
    Returns the plaintext bytes.
    """
    return private_key.decrypt(
        encrypted_data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def load_private_key(key_path: str, passphrase: bytes = None):
    """
    Loads an RSA private key (PEM). Passphrase can be None if not encrypted.
    """
    with open(key_path, "rb") as f:
        key_data = f.read()
    private_key = serialization.load_pem_private_key(key_data, password=passphrase)
    return private_key
