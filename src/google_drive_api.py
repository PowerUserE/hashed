"""
google_drive_api.py
Minimal wrapper around Google Drive API (using googleapiclient).
"""

import io
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseUpload, MediaIoBaseDownload
from google.oauth2.service_account import Credentials
from config import Config
from utils import logger

def get_drive_service():
    """
    Create a Google Drive service object using a service account or OAuth flow.
    Here we assume a service account credential for simplicity.
    """
    creds = Credentials.from_service_account_file(
        Config.GDRIVE_CREDENTIALS_JSON,
        scopes=Config.GDRIVE_API_SCOPES
    )
    service = build('drive', 'v3', credentials=creds)
    return service

def upload_file(file_bytes: bytes, original_file_path: str) -> str:
    """
    Uploads the given bytes as a file to Google Drive.
    Returns the file ID.
    """
    service = get_drive_service()

    file_name = original_file_path.split("/")[-1]  # just the basename
    media = MediaIoBaseUpload(io.BytesIO(file_bytes), mimetype="application/octet-stream")
    file_metadata = {
        'name': file_name
    }

    request = service.files().create(body=file_metadata, media_body=media, fields='id')
    response = request.execute()
    file_id = response.get('id')
    logger.info(f"Uploaded file '{file_name}' with File ID: {file_id}")
    return file_id

def download_file(file_id: str) -> bytes:
    """
    Downloads the file from Google Drive by its file ID.
    Returns the file bytes.
    """
    service = get_drive_service()

    request = service.files().get_media(fileId=file_id)
    file_buffer = io.BytesIO()
    downloader = MediaIoBaseDownload(file_buffer, request)

    done = False
    while not done:
        status, done = downloader.next_chunk()
        if status:
            logger.info(f"Download progress: {int(status.progress() * 100)}%")

    file_buffer.seek(0)
    return file_buffer.read()
