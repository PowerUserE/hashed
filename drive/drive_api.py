import os
import logging
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload, MediaIoBaseDownload
import io

from hashed.drive.drive_auth import get_credentials

logger = logging.getLogger("hashed.drive.api")


def upload_file(file_path, file_name, token_path, client_secret_file, scopes):
    """
    Upload a file to Google Drive

    Args:
        file_path (str): Path to the file to upload
        file_name (str): Name to use for the file in Google Drive
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the client secret file
        scopes (list): List of Google API scopes to request

    Returns:
        str: ID of the uploaded file in Google Drive
    """
    logger.info(f"Uploading file to Google Drive: {file_name}")

    try:
        # Get credentials
        creds = get_credentials(token_path, client_secret_file, scopes)

        # Build the Drive API service
        service = build('drive', 'v3', credentials=creds)

        # Define file metadata
        file_metadata = {
            'name': file_name,
            'description': 'Encrypted file uploaded by Hashed Secure Cloud Storage'
        }

        # Create a media upload object
        media = MediaFileUpload(file_path, resumable=True)

        # Upload the file
        file = service.files().create(
            body=file_metadata,
            media_body=media,
            fields='id'
        ).execute()

        file_id = file.get('id')
        logger.info(f"File uploaded successfully with ID: {file_id}")

        return file_id

    except Exception as e:
        logger.error(f"Error uploading file to Google Drive: {str(e)}")
        raise


def download_file(file_id, output_path, token_path, client_secret_file, scopes):
    """
    Download a file from Google Drive

    Args:
        file_id (str): ID of the file in Google Drive
        output_path (str): Path to save the downloaded file
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the client secret file
        scopes (list): List of Google API scopes to request

    Returns:
        str: Name of the downloaded file
    """
    logger.info(f"Downloading file from Google Drive: {file_id}")

    try:
        # Get credentials
        creds = get_credentials(token_path, client_secret_file, scopes)

        # Build the Drive API service
        service = build('drive', 'v3', credentials=creds)

        # Get file metadata to retrieve the file name
        file_metadata = service.files().get(fileId=file_id, fields='name').execute()
        file_name = file_metadata.get('name', 'downloaded_file')

        # Create request to download the file
        request = service.files().get_media(fileId=file_id)

        # Download the file
        with io.FileIO(output_path, 'wb') as fh:
            downloader = MediaIoBaseDownload(fh, request)
            done = False
            while not done:
                status, done = downloader.next_chunk()
                logger.debug(f"Download progress: {int(status.progress() * 100)}%")

        logger.info(f"File downloaded successfully: {file_name}")

        return file_name

    except Exception as e:
        logger.error(f"Error downloading file from Google Drive: {str(e)}")
        raise


def list_files(token_path, client_secret_file, scopes, max_results=10):
    """
    List files in Google Drive

    Args:
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the client secret file
        scopes (list): List of Google API scopes to request
        max_results (int): Maximum number of files to return

    Returns:
        list: List of files in Google Drive
    """
    logger.info("Listing files in Google Drive")

    try:
        # Get credentials
        creds = get_credentials(token_path, client_secret_file, scopes)

        # Build the Drive API service
        service = build('drive', 'v3', credentials=creds)

        # List files
        results = service.files().list(
            pageSize=max_results,
            fields="nextPageToken, files(id, name, mimeType, createdTime)"
        ).execute()

        files = results.get('files', [])

        if not files:
            logger.info("No files found in Google Drive")
            return []

        logger.info(f"Found {len(files)} files in Google Drive")

        return files

    except Exception as e:
        logger.error(f"Error listing files from Google Drive: {str(e)}")
        raise


def delete_file(file_id, token_path, client_secret_file, scopes):
    """
    Delete a file from Google Drive

    Args:
        file_id (str): ID of the file in Google Drive
        token_path (str): Path to save/load the token file
        client_secret_file (str): Path to the client secret file
        scopes (list): List of Google API scopes to request
    """
    logger.info(f"Deleting file from Google Drive: {file_id}")

    try:
        # Get credentials
        creds = get_credentials(token_path, client_secret_file, scopes)

        # Build the Drive API service
        service = build('drive', 'v3', credentials=creds)

        # Delete the file
        service.files().delete(fileId=file_id).execute()

        logger.info(f"File deleted successfully: {file_id}")

    except Exception as e:
        logger.error(f"Error deleting file from Google Drive: {str(e)}")
        raise