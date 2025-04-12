# Hashed - Secure Cloud Storage for Google Drive

Hashed is a secure cloud storage application that encrypts files locally before uploading them to Google Drive. It ensures that only authorized members of your secure group can decrypt and access the files, while they remain encrypted and unreadable to anyone else, including the cloud provider.

## Features

- **Client-side Encryption**: Files are encrypted on your device before upload and decrypted after download.
- **Group-based Access Control**: Only authorized group members can decrypt files.
- **Certificate-based Authentication**: Uses X.509 certificates to securely identify users.
- **Secure Key Management**: Group encryption keys are securely distributed using public-key cryptography.
- **User Revocation**: Ability to revoke access for specific users and rotate encryption keys.
- **Google Drive Integration**: Seamlessly works with Google Drive for cloud storage.

## Architecture

Hashed implements a secure cloud storage system with the following components:

1. **Certificate Authority (CA)**: For issuing and validating user certificates.
2. **Group Key Management**: Handles the creation, distribution, and rotation of the shared group encryption key.
3. **File Encryption/Decryption**: Uses AES-256 in GCM mode for authenticated encryption of files.
4. **Google Drive API**: For uploading and downloading encrypted files.

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/hashed.git
cd hashed

# Install the package and dependencies
pip install -e .
```

## Prerequisites

1. Python 3.9 or higher
2. Google API credentials (client secret file)
   - Create a project in the [Google Developer Console](https://console.developers.google.com/)
   - Enable the Google Drive API
   - Create OAuth 2.0 credentials and download the client secret JSON file
   - Place the client secret file in the config directory

## Initial Setup

1. Initialize the Certificate Authority:
```bash
hashed cert init-ca --ca-name "Your CA Name"
```

2. Create user certificates:
```bash
hashed cert create-user --username alice --email alice@example.com
hashed cert create-user --username bob --email bob@example.com
```

3. Initialize the secure group:
```bash
hashed group init
```

4. Add users to the group:
```bash
hashed group add-user --username alice
hashed group add-user --username bob
```

## Usage

### Uploading Files

To encrypt and upload a file to Google Drive:

```bash
hashed file upload --file-path /path/to/file.txt --username alice
```

### Downloading Files

To download and decrypt a file from Google Drive:

```bash
hashed file download --file-id FILE_ID_FROM_GOOGLE_DRIVE --output-path /path/to/save/file.txt --username bob
```

### Listing Files

To list files in Google Drive:

```bash
hashed file list
```

### User Management

To remove a user from the group (and revoke their access):

```bash
hashed group remove-user --username charlie
```

To rotate the group key:

```bash
hashed group rotate-key
```

## Security Considerations

- Private keys are stored locally and should be properly secured
- The group key is rotated when a user is removed from the group
- Files are encrypted using authenticated encryption (AES-GCM)
- All cryptographic operations happen locally; the cloud provider only sees encrypted data

## Developer Documentation

### Project Structure

```
hashed/
├── README.md
├── requirements.txt
├── setup.py
├── main.py
├── cli.py
├── config/
│   └── config.yaml
├── crypto/
│   ├── certificates.py
│   ├── key_management.py
│   └── encryption.py
├── drive/
│   ├── drive_auth.py
│   └── drive_api.py
├── logs/
│   └── secure_cloud.log
└── tests/
    ├── test_crypto.py
    ├── test_drive.py
    └── test_integration.py
```

### Key Components

1. **Certificate Management (`crypto/certificates.py`)**: Handles creation and validation of X.509 certificates for users.

2. **Key Management (`crypto/key_management.py`)**: Manages the group encryption key, including generation, encryption for each user, rotation, and secure retrieval.

3. **File Encryption (`crypto/encryption.py`)**: Implements the encryption and decryption of files using the group key.

4. **Google Drive API (`drive/drive_api.py` & `drive/drive_auth.py`)**: Interfaces with Google Drive for cloud storage operations.

5. **Command Line Interface (`cli.py`)**: Provides a user-friendly command-line interface for all operations.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the LICENSE file for details.
