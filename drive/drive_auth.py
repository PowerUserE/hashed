import os
import json
import logging
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow

logger = logging.getLogger("hashed.drive.auth")


def get_credentials(token_path, client_secret_file, scopes):
    """
    Get or refresh Google Drive API credentials

    Args:
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the client secret file
        scopes (list): List of Google API scopes to request

    Returns:
        Credentials: The obtained credentials
    """
    creds = None

    # Check if token file exists
    if os.path.exists(token_path):
        try:
            creds = Credentials.from_authorized_user_info(
                json.load(open(token_path)), scopes)
        except Exception as e:
            logger.warning(f"Error loading credentials from token file: {str(e)}")

    # If credentials don't exist or are invalid, refresh them
    if not creds or not creds.valid:
        # If credentials exist but are expired and have a refresh token
        if creds and creds.expired and creds.refresh_token:
            try:
                logger.info("Refreshing expired credentials")
                creds.refresh(Request())
            except Exception as e:
                logger.warning(f"Error refreshing credentials: {str(e)}")
        else:
            # Otherwise, run the OAuth flow to get new credentials
            logger.info("Running OAuth flow to obtain new credentials")
            try:
                if not os.path.exists(client_secret_file):
                    raise FileNotFoundError(f"Client secret file not found: {client_secret_file}")

                flow = InstalledAppFlow.from_client_secrets_file(client_secret_file, scopes)
                creds = flow.run_local_server(port=0)
            except Exception as e:
                logger.error(f"Error in OAuth flow: {str(e)}")
                raise

        # Save the credentials for the next run
        try:
            os.makedirs(os.path.dirname(token_path), exist_ok=True)
            with open(token_path, 'w') as token:
                token.write(creds.to_json())
            logger.info(f"Credentials saved to {token_path}")
        except Exception as e:
            logger.warning(f"Error saving credentials: {str(e)}")

    return creds