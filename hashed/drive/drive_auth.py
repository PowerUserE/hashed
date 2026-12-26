import logging
import os

from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow

from hashed.files import write_atomic

logger = logging.getLogger("hashed.drive.auth")


def get_credentials(token_path, client_secret_file, scopes):
    """
    Load the saved Google sign-in, refreshing it or opening a browser if needed

    Args:
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the OAuth client file from Google
        scopes (list): List of Google API scopes to request

    Returns:
        Credentials: The obtained credentials
    """
    creds = None
    if os.path.exists(token_path):
        try:
            creds = Credentials.from_authorized_user_file(token_path, scopes)
        except ValueError as e:
            logger.warning(f"Ignoring unreadable Google sign-in file: {e}")

    if creds and creds.valid:
        return creds

    refreshed = False
    if creds and creds.refresh_token:
        try:
            creds.refresh(Request())
            refreshed = True
        except RefreshError as e:
            logger.warning(f"Saved Google sign-in no longer works, signing in again: {e}")

    if not refreshed:
        if not os.path.exists(client_secret_file):
            raise FileNotFoundError(
                f"Google OAuth client file not found: {client_secret_file} "
                "(see 'Google Drive setup' in the README)")
        flow = InstalledAppFlow.from_client_secrets_file(client_secret_file, scopes)
        creds = flow.run_local_server(port=0)

    write_atomic(token_path, creds.to_json().encode())
    return creds
