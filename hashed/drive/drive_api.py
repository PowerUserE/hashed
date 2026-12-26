import logging

from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload, MediaIoBaseUpload

from hashed.drive.drive_auth import get_credentials

logger = logging.getLogger("hashed.drive.api")


def _drive(token_path, client_secret_file, scopes):
    return build("drive", "v3", credentials=get_credentials(token_path, client_secret_file, scopes))


def upload_file(file_path, file_name, token_path, client_secret_file, scopes):
    """
    Upload a file to Google Drive

    Args:
        file_path (str): Path to the file to upload
        file_name (str): Name to use for the file in Google Drive
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the OAuth client file from Google
        scopes (list): List of Google API scopes to request

    Returns:
        str: ID of the uploaded file in Google Drive
    """
    service = _drive(token_path, client_secret_file, scopes)
    with open(file_path, "rb") as f:
        media = MediaIoBaseUpload(f, mimetype="application/octet-stream", resumable=True)
        file = service.files().create(
            body={"name": file_name, "description": "Encrypted file uploaded by Hashed"},
            media_body=media,
            fields="id",
        ).execute()
    logger.info(f"Uploaded {file_name} with ID {file['id']}")
    return file["id"]


def download_file(file_id, output_path, token_path, client_secret_file, scopes):
    """
    Download a file from Google Drive

    Args:
        file_id (str): ID of the file in Google Drive
        output_path (str): Path to save the downloaded file
        (other arguments as in upload_file)

    Returns:
        str: Name of the downloaded file
    """
    service = _drive(token_path, client_secret_file, scopes)
    file_name = service.files().get(fileId=file_id, fields="name").execute()["name"]

    with open(output_path, "wb") as f:
        downloader = MediaIoBaseDownload(f, service.files().get_media(fileId=file_id))
        done = False
        while not done:
            _, done = downloader.next_chunk()
    logger.info(f"Downloaded {file_name}")
    return file_name


def list_files(token_path, client_secret_file, scopes):
    """
    List every file this app can see in Google Drive

    Arguments are the same as in upload_file.

    Returns:
        list: Dictionaries with the 'id' and 'name' of each file
    """
    service = _drive(token_path, client_secret_file, scopes)
    files = []
    page_token = None
    while True:
        page = service.files().list(
            fields="nextPageToken, files(id, name)", pageToken=page_token).execute()
        files.extend(page.get("files", []))
        page_token = page.get("nextPageToken")
        if not page_token:
            return files
