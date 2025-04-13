import os
import logging
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend

from hashed.crypto.key_management import get_group_key
logger = logging.getLogger("hashed.crypto.encryption")


def encrypt_file(file_path, output_path, username, group_members_file, cert_dir, key_storage_path,
                 algorithm="AES", mode="GCM", password=None):
    """
    Encrypt a file using the group key

    Args:
        file_path (str): Path to the file to encrypt
        output_path (str): Path to save the encrypted file
        username (str): Username performing the encryption
        group_members_file (str): Path to the group members file
        cert_dir (str): Directory containing user certificates
        key_storage_path (str): Path where encrypted group keys are stored
        algorithm (str): Encryption algorithm to use
        mode (str): Encryption mode to use
        password (str, optional): Password to decrypt the user's private key

    Returns:
        str: Path to the encrypted file
    """
    logger.info(f"Encrypting file: {file_path}")

    # Get the user's private key path
    private_key_path = os.path.join(cert_dir, f"{username}.key")
    if not os.path.exists(private_key_path):
        raise FileNotFoundError(f"Private key not found for user: {username}")

    # Get the group key
    try:
        group_key = get_group_key(username, private_key_path, group_members_file, key_storage_path, password)
    except ValueError as e:
        if "password" in str(e).lower():
            logger.error(f"Password error: {str(e)}")
            raise ValueError(f"Password error: {str(e)}")
        raise

    # Read the file to encrypt
    with open(file_path, 'rb') as f:
        plaintext = f.read()

    # Generate a random nonce/IV
    if mode == "GCM":
        # For GCM, 96 bits is recommended
        nonce = os.urandom(12)
    else:
        # For CBC, use block size (16 bytes for AES)
        nonce = os.urandom(16)

    # Create the cipher
    if algorithm == "AES" and mode == "GCM":
        cipher = Cipher(
            algorithms.AES(group_key),
            modes.GCM(nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()

        # Encrypt the file
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()

        # Get the tag for AEAD
        tag = encryptor.tag

        # Write the encrypted file with metadata
        with open(output_path, 'wb') as f:
            # Format: MAGIC_BYTES + VERSION + NONCE_SIZE + NONCE + TAG_SIZE + TAG + CIPHERTEXT
            f.write(b'HASHED')  # Magic bytes to identify our encrypted files
            f.write(struct.pack('>H', 1))  # Version
            f.write(struct.pack('>H', len(nonce)))  # Nonce size
            f.write(nonce)  # Nonce
            f.write(struct.pack('>H', len(tag)))  # Tag size
            f.write(tag)  # GCM tag
            f.write(struct.pack('>Q', len(ciphertext)))  # Ciphertext size
            f.write(ciphertext)  # Ciphertext

    elif algorithm == "AES" and mode == "CBC":
        # For CBC mode, we need to handle padding manually
        # This example uses PKCS7 padding
        cipher = Cipher(
            algorithms.AES(group_key),
            modes.CBC(nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()

        # Add PKCS7 padding
        block_size = 16  # AES block size
        padding_length = block_size - (len(plaintext) % block_size)
        padded_plaintext = plaintext + (bytes([padding_length]) * padding_length)

        # Encrypt the file
        ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

        # Calculate HMAC for authentication
        h = hmac.HMAC(group_key, hashes.SHA256(), backend=default_backend())
        h.update(nonce + ciphertext)
        tag = h.finalize()

        # Write the encrypted file with metadata
        with open(output_path, 'wb') as f:
            # Format: MAGIC_BYTES + VERSION + NONCE_SIZE + NONCE + TAG_SIZE + TAG + CIPHERTEXT
            f.write(b'HASHED')  # Magic bytes to identify our encrypted files
            f.write(struct.pack('>H', 1))  # Version
            f.write(struct.pack('>H', len(nonce)))  # Nonce size
            f.write(nonce)  # IV
            f.write(struct.pack('>H', len(tag)))  # Tag size
            f.write(tag)  # HMAC tag
            f.write(struct.pack('>Q', len(ciphertext)))  # Ciphertext size
            f.write(ciphertext)  # Ciphertext
    else:
        raise ValueError(f"Unsupported algorithm/mode combination: {algorithm}/{mode}")

    logger.info(f"File encrypted successfully: {output_path}")

    return output_path


def decrypt_file(file_path, output_path, username, group_members_file, cert_dir, key_storage_path,
                 password=None):
    """
    Decrypt a file using the group key

    Args:
        file_path (str): Path to the encrypted file
        output_path (str): Path to save the decrypted file
        username (str): Username performing the decryption
        group_members_file (str): Path to the group members file
        cert_dir (str): Directory containing user certificates
        key_storage_path (str): Path where encrypted group keys are stored
        password (str, optional): Password to decrypt the user's private key

    Returns:
        str: Path to the decrypted file
    """
    logger.info(f"Decrypting file: {file_path}")

    # Get the user's private key path
    private_key_path = os.path.join(cert_dir, f"{username}.key")
    if not os.path.exists(private_key_path):
        raise FileNotFoundError(f"Private key not found for user: {username}")

    # Get the group key
    try:
        group_key = get_group_key(username, private_key_path, group_members_file, key_storage_path, password)
    except ValueError as e:
        if "password" in str(e).lower():
            logger.error(f"Password error: {str(e)}")
            raise ValueError(f"Password error: {str(e)}")
        raise

    # Read the encrypted file
    with open(file_path, 'rb') as f:
        # Read and verify the magic bytes
        magic = f.read(6)
        if magic != b'HASHED':
            raise ValueError("Not a valid encrypted file")

        # Read the version
        version = struct.unpack('>H', f.read(2))[0]
        if version != 1:
            raise ValueError(f"Unsupported version: {version}")

        # Read the nonce/IV
        nonce_size = struct.unpack('>H', f.read(2))[0]
        nonce = f.read(nonce_size)

        # Read the tag
        tag_size = struct.unpack('>H', f.read(2))[0]
        tag = f.read(tag_size)

        # Read the ciphertext size and ciphertext
        ciphertext_size = struct.unpack('>Q', f.read(8))[0]
        ciphertext = f.read(ciphertext_size)

    # Determine the algorithm and mode
    # For simplicity, we're assuming AES-GCM for 12-byte nonces and AES-CBC for 16-byte nonces
    if len(nonce) == 12:
        # Likely AES-GCM
        cipher = Cipher(
            algorithms.AES(group_key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()

        try:
            # Decrypt the file
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        except Exception as e:
            logger.error(f"Decryption failed: {str(e)}")
            raise ValueError("Decryption failed. The file may be corrupted or tampered with.")

    elif len(nonce) == 16:
        # Likely AES-CBC
        # Verify the HMAC first
        h = hmac.HMAC(group_key, hashes.SHA256(), backend=default_backend())
        h.update(nonce + ciphertext)
        try:
            h.verify(tag)
        except Exception:
            logger.error("HMAC verification failed")
            raise ValueError("HMAC verification failed. The file may be corrupted or tampered with.")

        # Decrypt the file
        cipher = Cipher(
            algorithms.AES(group_key),
            modes.CBC(nonce),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()

        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        # Remove PKCS7 padding
        padding_length = padded_plaintext[-1]
        plaintext = padded_plaintext[:-padding_length]
    else:
        raise ValueError(f"Unsupported nonce size: {len(nonce)}")

    # Write the decrypted file
    with open(output_path, 'wb') as f:
        f.write(plaintext)

    logger.info(f"File decrypted successfully: {output_path}")

    return output_path