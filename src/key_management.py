"""
key_management.py
Manages user certificates, group key generation, distribution, and revocation.
"""

import os
from typing import Dict
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from utils import logger, load_file_as_bytes, write_bytes_to_file
from config import Config
import crypto

# In-memory store of users: user_name -> { 'cert_path': ..., 'revoked': bool }
# In a real system, you'd use a database or a more persistent storage.
USERS: Dict[str, dict] = {}

# The current group key is stored in a file for demonstration (encrypted or in plaintext).
# For simplicity, we store the raw key in `GROUP_KEY_PATH`.
# In real usage, you'd store it encrypted with a master key or in an HSM.
def get_current_group_key() -> bytes:
    """
    Load or generate the group key if none exists yet.
    """
    if not os.path.isfile(Config.GROUP_KEY_PATH):
        logger.info("No existing group key found. Generating new group key...")
        new_key = crypto.generate_symmetric_key()
        write_bytes_to_file(Config.GROUP_KEY_PATH, new_key)
        return new_key
    else:
        return load_file_as_bytes(Config.GROUP_KEY_PATH)

def rotate_group_key():
    """
    Generate a new group key and distribute it to all non-revoked users.
    For demonstration, we simply overwrite the file with the new key.
    In a real design, you'd also encrypt the key with each user's public key, etc.
    """
    new_key = crypto.generate_symmetric_key()
    write_bytes_to_file(Config.GROUP_KEY_PATH, new_key)
    logger.info("Group key rotated.")

    # In a production scenario, you'd do:
    # 1. For each valid user, encrypt this new_key with their public key and store/send it.
    # 2. Possibly store encrypted copies in a secure server or user-specific location.
    # 3. Mark that the user must fetch/decrypt the new key.

def add_user(user_name: str, cert_path: str):
    """
    Add a new user to the system by loading their certificate and storing it.
    In a real system, you'd:
      - Verify the certificate chain
      - Encrypt the current group key with this user's public key
      - Let the user retrieve the encrypted group key
    """
    if user_name in USERS and not USERS[user_name].get('revoked', False):
        logger.warning(f"User '{user_name}' already exists and is active.")
        return

    if not os.path.isfile(cert_path):
        logger.error(f"Certificate file not found: {cert_path}")
        return

    # Basic cert validation (for demonstration)
    cert = crypto.load_certificate(cert_path)
    public_key = cert.public_key()
    # (You could verify signer, expiration date, revocation status, etc.)

    USERS[user_name] = {
        'cert_path': cert_path,
        'revoked': False
    }
    logger.info(f"User '{user_name}' added successfully.")

    # (Optionally) encrypt the group key for the new user
    group_key = get_current_group_key()
    encrypted_gk = crypto.encrypt_with_public_key(group_key, public_key)
    # You'd store or send 'encrypted_gk' to the user.

def revoke_user(user_name: str):
    """
    Mark a user as revoked. For strong security, you'd rotate the group key
    so the revoked user can't access newly encrypted content.
    """
    if user_name not in USERS:
        logger.error(f"User '{user_name}' does not exist.")
        return

    USERS[user_name]['revoked'] = True
    logger.info(f"User '{user_name}' has been revoked.")
    # Typically, you'd call rotate_group_key() here or prompt the admin to do so.
    # rotate_group_key()
