"""
config.py
Holds project-wide configuration values and constants.
"""

import os

class Config:
    # For demonstration, these might be hard-coded or read from environment
    # In production, never commit secrets to source control!
    GDRIVE_API_SCOPES = ["https://www.googleapis.com/auth/drive.file"]
    GDRIVE_CREDENTIALS_JSON = os.getenv("GDRIVE_CREDENTIALS_JSON", "credentials.json")

    # Where is our CA certificate? (If simulating a CA)
    CA_CERT_PATH = os.getenv("CA_CERT_PATH", "./certificates/rootCA.pem")

    # Directory where user certificates are stored
    USER_CERTS_DIR = os.getenv("USER_CERTS_DIR", "./certificates/")

    # Path where we store the "group key" (in an encrypted form or a file)
    GROUP_KEY_PATH = os.getenv("GROUP_KEY_PATH", "./group_key.bin")

    # (Optionally) store passphrases or other secrets here (not recommended for real apps)
    # GROUP_KEY_ENCRYPTION_PASSPHRASE = "someStrongPassphrase"
