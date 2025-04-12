#!/usr/bin/env python3
"""
main.py
Entry point for the Secure Cloud CLI application.
"""

import argparse
import sys
from utils import logger
from config import config
import key_management
import crypto
import google_drive_api


def main():
    parser = argparse.ArgumentParser(description="Secure Cloud CLI")
    subparsers = parser.add_subparsers(dest="command")

    # ------------------
    # Upload Command
    # ------------------
    upload_parser = subparsers.add_parser("upload", help="Encrypt and upload a file to Google Drive")
    upload_parser.add_argument("file_path", help="Local path to the file to be uploaded")

    # ------------------
    # Download Command
    # ------------------
    download_parser = subparsers.add_parser("download", help="Download and decrypt a file from Google Drive")
    download_parser.add_argument("file_id", help="The Google Drive file ID of the encrypted file")
    download_parser.add_argument("output_path", help="Local path to save the decrypted file")

    # ------------------
    # Add User Command
    # ------------------
    add_user_parser = subparsers.add_parser("add-user", help="Add a new user to the secure group")
    add_user_parser.add_argument("user_name", help="Name of the new user (identifier)")
    add_user_parser.add_argument("--cert-path", help="Path to user's certificate (.pem)", required=True)

    # ------------------
    # Revoke User Command
    # ------------------
    revoke_user_parser = subparsers.add_parser("revoke-user", help="Revoke a user from the secure group")
    revoke_user_parser.add_argument("user_name", help="Name of the user to revoke")

    # ------------------
    # Rotate Key Command
    # ------------------
    rotate_parser = subparsers.add_parser("rotate-key", help="Rotate the group key (e.g. after a revocation)")

    args = parser.parse_args()

    if args.command == "upload":
        handle_upload(args.file_path)
    elif args.command == "download":
        handle_download(args.file_id, args.output_path)
    elif args.command == "add-user":
        handle_add_user(args.user_name, args.cert_path)
    elif args.command == "revoke-user":
        handle_revoke_user(args.user_name)
    elif args.command == "rotate-key":
        handle_rotate_key()
    else:
        parser.print_help()
        sys.exit(1)


def handle_upload(file_path: str):
    """
    Encrypts a file locally using the current group key
    and uploads it to Google Drive.
    """
    logger.info(f"Uploading file: {file_path}")

    # 1. Get the group key
    group_key = key_management.get_current_group_key()

    # 2. Encrypt the file (returns bytes)
    with open(file_path, "rb") as f:
        plaintext = f.read()
    nonce, ciphertext = crypto.encrypt_data(plaintext, group_key)

    # 3. Upload to Google Drive
    # We'll store nonce + ciphertext in a single bytes object for simplicity
    data_to_upload = nonce + ciphertext
    file_id = google_drive_api.upload_file(data_to_upload, file_path)

    logger.info(f"File uploaded successfully with File ID: {file_id}")


def handle_download(file_id: str, output_path: str):
    """
    Downloads an encrypted file from Google Drive
    and decrypts it locally using the current group key.
    """
    logger.info(f"Downloading file with ID: {file_id}")

    # 1. Download file bytes (nonce + ciphertext)
    file_bytes = google_drive_api.download_file(file_id)
    if len(file_bytes) < 12:
        logger.error("File content is invalid or corrupted (no nonce).")
        return

    # 2. Separate nonce and ciphertext
    nonce = file_bytes[:12]
    ciphertext = file_bytes[12:]

    group_key = key_management.get_current_group_key()

    # 3. Decrypt the file
    try:
        plaintext = crypto.decrypt_data(nonce, ciphertext, group_key)
    except Exception as e:
        logger.error(f"Decryption failed: {e}")
        return

    # 4. Write the plaintext to output_path
    with open(output_path, "wb") as f:
        f.write(plaintext)

    logger.info(f"File decrypted and saved to {output_path}")


def handle_add_user(user_name: str, cert_path: str):
    """
    Adds a new user to the secure group by importing their certificate,
    encrypting the group key with their public key, and storing it appropriately.
    """
    logger.info(f"Adding new user: {user_name}")
    key_management.add_user(user_name, cert_path)


def handle_revoke_user(user_name: str):
    """
    Revokes a user from the group. This typically involves marking
    the user as revoked and optionally rotating the group key.
    """
    logger.info(f"Revoking user: {user_name}")
    key_management.revoke_user(user_name)


def handle_rotate_key():
    """
    Rotates the group key and distributes it to remaining valid users.
    """
    logger.info("Rotating group key...")
    key_management.rotate_group_key()


if __name__ == "__main__":
    main()
