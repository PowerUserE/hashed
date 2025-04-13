import os
import click
import logging
import getpass

from hashed.config.config_loader import load_config
from crypto.certificates import (
    initialize_ca,
    create_user_certificate,
    verify_certificate,
    revoke_certificate,
    is_key_encrypted
)
from crypto.key_management import (
    initialize_group_key,
    rotate_group_key,
    add_user_to_group,
    remove_user_from_group
)
from crypto.encryption import encrypt_file, decrypt_file
from drive.drive_api import upload_file, download_file, list_files

# Configure logging
logger = logging.getLogger("hashed")


@click.group()
@click.option('--debug/--no-debug', default=False, help='Enable debug logging')
@click.option('--config', default='config/config.yaml', help='Path to config file')
@click.pass_context
def cli(ctx, debug, config):
    """Hashed - Secure Cloud Storage for Google Drive"""
    # Set up logging
    log_level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        filename=os.path.join(os.path.dirname(__file__), 'logs', 'secure_cloud.log')
    )

    # Add console handler
    console = logging.StreamHandler()
    console.setLevel(log_level)
    formatter = logging.Formatter('%(levelname)s - %(message)s')
    console.setFormatter(formatter)
    logger.addHandler(console)

    # Load config
    config_path = os.path.join(os.path.dirname(__file__), config)
    try:
        ctx.obj = {'config': load_config(config_path)}
        logger.debug(f"Configuration loaded from {config_path}")
    except Exception as e:
        logger.error(f"Failed to load configuration: {str(e)}")
        raise click.ClickException(f"Could not load configuration: {str(e)}")


# Certificate Management Commands
@cli.group()
def cert():
    """Certificate management commands"""
    pass


@cert.command('init-ca')
@click.option('--ca-name', required=True, help='Name for the Certificate Authority')
@click.option('--password/--no-password', default=True, help='Encrypt CA private key with password')
@click.pass_context
def init_ca(ctx, ca_name, password):
    """Initialize a new Certificate Authority"""
    try:
        config = ctx.obj['config']
        ca_cert_path = config['crypto']['ca_cert_path']
        ca_key_path = config['crypto']['ca_key_path']
        key_size = config['crypto']['key_size']

        # Ensure directory exists
        os.makedirs(os.path.dirname(ca_cert_path), exist_ok=True)

        if os.path.exists(ca_cert_path) or os.path.exists(ca_key_path):
            if not click.confirm('CA certificate or key already exists. Overwrite?'):
                return

        # Get password if requested
        ca_password = None
        if password:
            ca_password = getpass.getpass("Enter password for CA private key: ")
            confirm_password = getpass.getpass("Confirm password: ")

            if ca_password != confirm_password:
                raise click.ClickException("Passwords do not match")

            if not ca_password:
                if not click.confirm("Password is empty. Continue without password protection?"):
                    return
                ca_password = None

        initialize_ca(ca_name, ca_cert_path, ca_key_path, key_size, ca_password)
        click.echo(f"CA initialized with name: {ca_name}")
        logger.info(f"CA initialized with name: {ca_name}")
    except Exception as e:
        logger.error(f"Failed to initialize CA: {str(e)}")
        raise click.ClickException(f"Failed to initialize CA: {str(e)}")


@cert.command('create-user')
@click.option('--username', required=True, help='Username for the certificate')
@click.option('--email', required=True, help='Email for the certificate')
@click.option('--password/--no-password', default=True, help='Encrypt user private key with password')
@click.pass_context
def create_user(ctx, username, email, password):
    """Create a new user certificate signed by the CA"""
    try:
        config = ctx.obj['config']
        ca_cert_path = config['crypto']['ca_cert_path']
        ca_key_path = config['crypto']['ca_key_path']
        user_cert_dir = config['users']['certificates_path']

        # Ensure directory exists
        os.makedirs(user_cert_dir, exist_ok=True)

        cert_path = os.path.join(user_cert_dir, f"{username}.crt")
        key_path = os.path.join(user_cert_dir, f"{username}.key")

        if os.path.exists(cert_path) or os.path.exists(key_path):
            if not click.confirm(f'Certificate or key for {username} already exists. Overwrite?'):
                return

        # Check if CA key is password-protected
        ca_password = None
        if os.path.exists(ca_key_path):
            try:
                with open(ca_key_path, 'rb') as f:
                    ca_key_data = f.read()

                # Check if the file starts with encrypted key header
                if b'ENCRYPTED' in ca_key_data:
                    ca_password = getpass.getpass("Enter password for CA private key: ")
            except Exception:
                logger.error("Failed to check CA key encryption")

        # Get user password if requested
        user_password = None
        if password:
            user_password = getpass.getpass("Enter password for user private key: ")
            confirm_password = getpass.getpass("Confirm password: ")

            if user_password != confirm_password:
                raise click.ClickException("Passwords do not match")

            if not user_password:
                if not click.confirm("Password is empty. Continue without password protection?"):
                    return
                user_password = None

        create_user_certificate(
            username,
            email,
            cert_path,
            key_path,
            ca_cert_path,
            ca_key_path,
            config['crypto']['key_size'],
            config['crypto']['cert_validity_days'],
            user_password,
            ca_password
        )
        click.echo(f"Certificate created for user: {username}")
        logger.info(f"Certificate created for user: {username}")
    except Exception as e:
        logger.error(f"Failed to create user certificate: {str(e)}")
        raise click.ClickException(f"Failed to create user certificate: {str(e)}")


@cert.command('revoke')
@click.option('--username', required=True, help='Username of the certificate to revoke')
@click.pass_context
def revoke(ctx, username):
    """Revoke a user's certificate"""
    try:
        config = ctx.obj['config']
        revoke_certificate(
            username,
            config['users']['revoked_users_file']
        )
        click.echo(f"Certificate revoked for user: {username}")
        logger.info(f"Certificate revoked for user: {username}")

        # Ask if user should also be removed from group
        if click.confirm('Also remove user from the group?'):
            remove_user_from_group(
                username,
                config['users']['group_members_file'],
                config['users']['certificates_path'],
                config['crypto']['key_storage_path']
            )
            click.echo(f"User {username} removed from group and group key rotated")
            logger.info(f"User {username} removed from group and group key rotated")
    except Exception as e:
        logger.error(f"Failed to revoke certificate: {str(e)}")
        raise click.ClickException(f"Failed to revoke certificate: {str(e)}")


# Group Management Commands
@cli.group()
def group():
    """Group management commands"""
    pass


@group.command('init')
@click.pass_context
def init_group(ctx):
    """Initialize the secure group and create the first group key"""
    try:
        config = ctx.obj['config']
        key_path = config['crypto']['key_storage_path']
        group_members_file = config['users']['group_members_file']

        # Ensure directories exist
        os.makedirs(key_path, exist_ok=True)
        os.makedirs(os.path.dirname(group_members_file), exist_ok=True)

        if os.path.exists(group_members_file):
            if not click.confirm('Group already initialized. Re-initialize and create new group key?'):
                return

        initialize_group_key(
            config['crypto']['group_key_size'],
            key_path,
            group_members_file
        )
        click.echo("Group initialized with new group key")
        logger.info("Group initialized with new group key")
    except Exception as e:
        logger.error(f"Failed to initialize group: {str(e)}")
        raise click.ClickException(f"Failed to initialize group: {str(e)}")


@group.command('add-user')
@click.option('--username', required=True, help='Username to add to the group')
@click.pass_context
def add_user(ctx, username):
    """Add a user to the secure group"""
    try:
        config = ctx.obj['config']
        cert_dir = config['users']['certificates_path']
        cert_path = os.path.join(cert_dir, f"{username}.crt")
        revoked_users_file = config['users']['revoked_users_file']

        # Verify user certificate
        if not os.path.exists(cert_path):
            raise click.ClickException(f"Certificate for user {username} not found")

        # Check if the user is revoked
        if os.path.exists(revoked_users_file):
            if verify_certificate(cert_path, revoked_users_file) == False:
                raise click.ClickException(f"Certificate for user {username} is revoked")

        add_user_to_group(
            username,
            cert_path,
            config['users']['group_members_file'],
            config['crypto']['key_storage_path']
        )
        click.echo(f"User {username} added to the group")
        logger.info(f"User {username} added to the group")
    except Exception as e:
        logger.error(f"Failed to add user to group: {str(e)}")
        raise click.ClickException(f"Failed to add user to group: {str(e)}")


@group.command('remove-user')
@click.option('--username', required=True, help='Username to remove from the group')
@click.pass_context
def remove_user(ctx, username):
    """Remove a user from the secure group and rotate the group key"""
    try:
        config = ctx.obj['config']
        remove_user_from_group(
            username,
            config['users']['group_members_file'],
            config['users']['certificates_path'],
            config['crypto']['key_storage_path']
        )
        click.echo(f"User {username} removed from group and group key rotated")
        logger.info(f"User {username} removed from group and group key rotated")
    except Exception as e:
        logger.error(f"Failed to remove user from group: {str(e)}")
        raise click.ClickException(f"Failed to remove user from group: {str(e)}")


@group.command('rotate-key')
@click.pass_context
def rotate_key(ctx):
    """Rotate the group encryption key"""
    try:
        config = ctx.obj['config']
        rotate_group_key(
            config['crypto']['group_key_size'],
            config['users']['group_members_file'],
            config['users']['certificates_path'],
            config['crypto']['key_storage_path']
        )
        click.echo("Group key rotated successfully")
        logger.info("Group key rotated successfully")
    except Exception as e:
        logger.error(f"Failed to rotate group key: {str(e)}")
        raise click.ClickException(f"Failed to rotate group key: {str(e)}")


# File Operation Commands
@cli.group()
def file():
    """File operations (encrypt, decrypt, upload, download)"""
    pass


@file.command('upload')
@click.option('--file-path', required=True, help='Path to the file to encrypt and upload')
@click.option('--username', required=True, help='Username performing the operation')
@click.pass_context
def upload(ctx, file_path, username):
    """Encrypt and upload a file to Google Drive"""
    try:
        config = ctx.obj['config']
        temp_dir = config['app']['temp_dir']

        # Ensure temp directory exists
        os.makedirs(temp_dir, exist_ok=True)

        # Verify the user is a group member
        group_members_file = config['users']['group_members_file']
        cert_dir = config['users']['certificates_path']
        key_storage_path = config['crypto']['key_storage_path']

        # Check if private key is password-protected
        private_key_path = os.path.join(cert_dir, f"{username}.key")
        user_password = None

        if os.path.exists(private_key_path) and is_key_encrypted(private_key_path):
            user_password = getpass.getpass(f"Enter password for {username}'s private key: ")

        # Extract filename from path
        filename = os.path.basename(file_path)

        # Encrypt the file
        encrypted_path = os.path.join(temp_dir, f"{filename}.encrypted")
        encrypt_file(
            file_path,
            encrypted_path,
            username,
            group_members_file,
            cert_dir,
            key_storage_path,
            config['crypto']['file_encryption_algorithm'],
            config['crypto']['file_encryption_mode'],
            user_password
        )
        click.echo(f"File encrypted: {filename}")

        # Upload the encrypted file
        file_id = upload_file(
            encrypted_path,
            filename,
            config['google_drive']['token_path'],
            config['google_drive']['client_secret_file'],
            config['google_drive']['scopes']
        )
        click.echo(f"File uploaded to Google Drive with ID: {file_id}")
        logger.info(f"File {filename} encrypted and uploaded by {username} with ID: {file_id}")

        # Clean up temp file
        os.remove(encrypted_path)
    except Exception as e:
        logger.error(f"Failed to encrypt and upload file: {str(e)}")
        raise click.ClickException(f"Failed to encrypt and upload file: {str(e)}")


@file.command('download')
@click.option('--file-id', required=True, help='Google Drive ID of the file to download')
@click.option('--output-path', required=True, help='Path to save the decrypted file')
@click.option('--username', required=True, help='Username performing the operation')
@click.pass_context
def download(ctx, file_id, output_path, username):
    """Download and decrypt a file from Google Drive"""
    try:
        config = ctx.obj['config']
        temp_dir = config['app']['temp_dir']

        # Ensure temp directory exists
        os.makedirs(temp_dir, exist_ok=True)

        # Download the encrypted file
        encrypted_path = os.path.join(temp_dir, f"{file_id}.encrypted")
        file_name = download_file(
            file_id,
            encrypted_path,
            config['google_drive']['token_path'],
            config['google_drive']['client_secret_file'],
            config['google_drive']['scopes']
        )
        click.echo(f"File downloaded from Google Drive: {file_name}")

        # Check if private key is password-protected
        cert_dir = config['users']['certificates_path']
        private_key_path = os.path.join(cert_dir, f"{username}.key")
        user_password = None

        if os.path.exists(private_key_path) and is_key_encrypted(private_key_path):
            user_password = getpass.getpass(f"Enter password for {username}'s private key: ")

        # Decrypt the file
        decrypt_file(
            encrypted_path,
            output_path,
            username,
            config['users']['group_members_file'],
            config['users']['certificates_path'],
            config['crypto']['key_storage_path'],
            user_password
        )
        click.echo(f"File decrypted and saved to: {output_path}")
        logger.info(f"File {file_name} downloaded and decrypted by {username} to {output_path}")

        # Clean up temp file
        os.remove(encrypted_path)
    except Exception as e:
        logger.error(f"Failed to download and decrypt file: {str(e)}")
        raise click.ClickException(f"Failed to download and decrypt file: {str(e)}")


@file.command('list')
@click.pass_context
def list_drive_files(ctx):
    """List files in Google Drive"""
    try:
        config = ctx.obj['config']
        files = list_files(
            config['google_drive']['token_path'],
            config['google_drive']['client_secret_file'],
            config['google_drive']['scopes']
        )

        click.echo("Files in Google Drive:")
        for file in files:
            click.echo(f"ID: {file['id']} | Name: {file['name']}")

        logger.info(f"Listed {len(files)} files from Google Drive")
    except Exception as e:
        logger.error(f"Failed to list files: {str(e)}")
        raise click.ClickException(f"Failed to list files: {str(e)}")


if __name__ == '__main__':
    cli()