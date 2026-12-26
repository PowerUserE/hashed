"""Command-line interface."""
import contextlib
import getpass
import logging
import os
import tempfile

import click

from hashed.config.config_loader import load_config
from hashed.crypto.certificates import (
    check_username,
    create_user_certificate,
    initialize_ca,
    is_key_encrypted,
    revoke_certificate,
)
from hashed.crypto.encryption import decrypt_file, encrypt_file, private_key_path_for
from hashed.crypto.key_management import (
    add_user_to_group,
    initialize_group,
    load_group,
    remove_user_from_group,
    rotate_group_key,
)
from hashed.drive.drive_api import download_file, list_files, upload_file

logger = logging.getLogger("hashed")


def setup_logging(log_file, debug):
    """Log to a file, and show warnings (or everything, with --debug) on screen."""
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()
    logger.setLevel(logging.DEBUG if debug else logging.INFO)

    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s"))
    logger.addHandler(file_handler)

    console = logging.StreamHandler()
    console.setLevel(logging.DEBUG if debug else logging.WARNING)
    console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(console)


@contextlib.contextmanager
def reported_as(action):
    """Turn any failure into a one-line error; the traceback is logged with --debug."""
    try:
        yield
    except (click.ClickException, click.Abort, click.exceptions.Exit):
        raise
    except Exception as e:
        logger.debug(f"Could not {action}", exc_info=True)
        raise click.ClickException(f"Could not {action}: {e}")


def ask_new_password(owner):
    """Ask twice for a new password. Returns None if the user confirms having none."""
    password = getpass.getpass(f"New password for {owner} private key: ")
    if password != getpass.getpass("Confirm password: "):
        raise click.ClickException("Passwords do not match")
    if not password:
        click.confirm("Password is empty. Continue without password protection?", abort=True)
        return None
    return password


def ask_password_if_needed(key_path, owner):
    if is_key_encrypted(key_path):
        return getpass.getpass(f"Password for {owner} private key: ")
    return None


def membership_paths(config):
    return {
        "group_members_file": config["users"]["group_members_file"],
        "cert_dir": config["users"]["certificates_path"],
        "key_storage_path": config["crypto"]["key_storage_path"],
        "ca_cert_path": config["crypto"]["ca_cert_path"],
        "revoked_users_file": config["users"]["revoked_users_file"],
    }


def file_paths(config):
    return {
        "group_members_file": config["users"]["group_members_file"],
        "cert_dir": config["users"]["certificates_path"],
        "key_storage_path": config["crypto"]["key_storage_path"],
    }


@click.group()
@click.option("--home", envvar="HASHED_HOME", default="~/.hashed", show_default=True,
              type=click.Path(file_okay=False),
              help="Folder for keys, group state and logs. Also set by HASHED_HOME.")
@click.option("--config", type=click.Path(exists=True, dir_okay=False),
              help="YAML file with settings to override.")
@click.option("--debug/--no-debug", default=False, help="Show detailed logs.")
@click.version_option(package_name="hashed")
@click.pass_context
def cli(ctx, home, config, debug):
    """Encrypt files for a group before storing them in Google Drive."""
    with reported_as("start"):
        home = os.path.expanduser(home)
        os.makedirs(home, mode=0o700, exist_ok=True)
        settings = load_config(home, config)
        for folder in (
            os.path.dirname(settings["crypto"]["ca_cert_path"]),
            os.path.dirname(settings["crypto"]["ca_key_path"]),
            settings["crypto"]["key_storage_path"],
            settings["users"]["certificates_path"],
            os.path.dirname(settings["users"]["group_members_file"]),
            os.path.dirname(settings["users"]["revoked_users_file"]),
            os.path.dirname(settings["google_drive"]["token_path"]),
            os.path.dirname(settings["app"]["log_file"]),
            settings["app"]["temp_dir"],
        ):
            os.makedirs(folder, exist_ok=True)
        setup_logging(settings["app"]["log_file"], debug)
    ctx.obj = settings


@cli.group()
def cert():
    """Create and revoke certificates."""


@cert.command("init-ca")
@click.option("--ca-name", required=True, help="Name for the Certificate Authority")
@click.option("--password/--no-password", default=True, help="Protect the CA private key with a password")
@click.pass_obj
def init_ca(config, ca_name, password):
    """Create the Certificate Authority (CA) that signs user certificates."""
    with reported_as("create the CA"):
        cert_path, key_path = config["crypto"]["ca_cert_path"], config["crypto"]["ca_key_path"]
        if os.path.exists(cert_path) or os.path.exists(key_path):
            click.confirm("A CA already exists. Replacing it makes every existing user certificate "
                          "invalid. Replace it?", abort=True)
        ca_password = ask_new_password("the CA's") if password else None
        initialize_ca(ca_name, cert_path, key_path, config["crypto"]["key_size"], ca_password)
        click.echo(f"CA created: {ca_name}")


@cert.command("create-user")
@click.option("--username", required=True, help="Username for the certificate")
@click.option("--email", required=True, help="Email for the certificate")
@click.option("--password/--no-password", default=True, help="Protect the user's private key with a password")
@click.pass_obj
def create_user(config, username, email, password):
    """Create a private key and CA-signed certificate for a user."""
    with reported_as("create the user certificate"):
        check_username(username)
        crypto = config["crypto"]
        cert_path = os.path.join(config["users"]["certificates_path"], f"{username}.crt")
        key_path = os.path.join(config["users"]["certificates_path"], f"{username}.key")

        if not (os.path.exists(crypto["ca_cert_path"]) and os.path.exists(crypto["ca_key_path"])):
            raise click.ClickException("No CA exists yet. Create one with: hashed cert init-ca")
        if os.path.exists(cert_path) or os.path.exists(key_path):
            click.confirm(f"{username} already has a certificate. Replacing it means they can no "
                          "longer open files encrypted so far. Replace it?", abort=True)

        ca_password = ask_password_if_needed(crypto["ca_key_path"], "the CA's")
        user_password = ask_new_password(f"{username}'s") if password else None
        create_user_certificate(username, email, cert_path, key_path, crypto["ca_cert_path"],
                                crypto["ca_key_path"], crypto["key_size"],
                                crypto["cert_validity_days"], user_password, ca_password)
        click.echo(f"Certificate created for {username}")


@cert.command("revoke")
@click.option("--username", required=True, help="Username of the certificate to revoke")
@click.pass_obj
def revoke(config, username):
    """Stop trusting a user's certificate. This cannot be undone."""
    with reported_as("revoke the certificate"):
        check_username(username)
        users = config["users"]
        is_member = (os.path.exists(users["group_members_file"])
                     and username in load_group(users["group_members_file"])["members"])
        cert_path = os.path.join(users["certificates_path"], f"{username}.crt")
        if not is_member and not os.path.exists(cert_path):
            raise click.ClickException(f"No certificate found for {username}")

        revoke_certificate(username, users["revoked_users_file"])
        click.echo(f"Certificate revoked for {username}")

        if is_member:
            if click.confirm("Also remove them from the group and change the group key?"):
                remove_user_from_group(username, **membership_paths(config))
                click.echo(f"{username} removed and group key changed")
            else:
                click.echo(f"{username} still holds the current group key and can open new files "
                           "until you run: hashed group rotate-key")


@cli.group()
def group():
    """Manage group members and the group key."""


@group.command("init")
@click.pass_obj
def init_group(config):
    """Create an empty group."""
    with reported_as("create the group"):
        group_members_file = config["users"]["group_members_file"]
        if os.path.exists(group_members_file):
            click.confirm("A group already exists. Starting again removes all its members. "
                          "Continue?", abort=True)
        initialize_group(group_members_file)
        click.echo("Group created. Add members with: hashed group add-user")


@group.command("add-user")
@click.option("--username", required=True, help="Username to add to the group")
@click.pass_obj
def add_user(config, username):
    """Add a user and change the group key."""
    with reported_as(f"add {username}"):
        check_username(username)
        add_user_to_group(username, **membership_paths(config))
        click.echo(f"{username} added to the group")


@group.command("remove-user")
@click.option("--username", required=True, help="Username to remove from the group")
@click.pass_obj
def remove_user(config, username):
    """Remove a user and change the group key."""
    with reported_as(f"remove {username}"):
        remove_user_from_group(username, **membership_paths(config))
        click.echo(f"{username} removed and group key changed")


@group.command("rotate-key")
@click.pass_obj
def rotate_key(config):
    """Change the group key."""
    with reported_as("change the group key"):
        rotate_group_key(**membership_paths(config))
        click.echo("Group key changed")


@cli.group()
def file():
    """Upload, download and list encrypted files."""


@file.command("upload")
@click.option("--file-path", required=True, type=click.Path(exists=True, dir_okay=False),
              help="File to encrypt and upload")
@click.option("--username", required=True, help="Group member to encrypt as")
@click.pass_obj
def upload(config, file_path, username):
    """Encrypt a file and upload it to Google Drive."""
    with reported_as("upload the file"):
        key_path = private_key_path_for(username, config["users"]["certificates_path"])
        password = ask_password_if_needed(key_path, f"{username}'s")
        file_name = os.path.basename(file_path)

        with tempfile.TemporaryDirectory(dir=config["app"]["temp_dir"]) as temp_dir:
            encrypted_path = os.path.join(temp_dir, "upload.encrypted")
            encrypt_file(file_path, encrypted_path, username, **file_paths(config),
                         mode=config["crypto"]["file_encryption_mode"], password=password)
            file_id = upload_file(encrypted_path, file_name, **config["google_drive"])
        click.echo(f"Encrypted and uploaded {file_name}. Google Drive ID: {file_id}")


@file.command("download")
@click.option("--file-id", required=True, help="Google Drive ID of the file")
@click.option("--output-path", required=True, type=click.Path(dir_okay=False),
              help="Where to save the decrypted file")
@click.option("--username", required=True, help="Group member to decrypt as")
@click.pass_obj
def download(config, file_id, output_path, username):
    """Download a file from Google Drive and decrypt it."""
    with reported_as("download the file"):
        key_path = private_key_path_for(username, config["users"]["certificates_path"])
        password = ask_password_if_needed(key_path, f"{username}'s")

        with tempfile.TemporaryDirectory(dir=config["app"]["temp_dir"]) as temp_dir:
            encrypted_path = os.path.join(temp_dir, "download.encrypted")
            file_name = download_file(file_id, encrypted_path, **config["google_drive"])
            decrypt_file(encrypted_path, output_path, username, **file_paths(config),
                         password=password)
        click.echo(f"Downloaded and decrypted {file_name} to {output_path}")


@file.command("list")
@click.pass_obj
def list_drive_files(config):
    """List the files this app has stored in Google Drive."""
    with reported_as("list files"):
        files = list_files(**config["google_drive"])
        if not files:
            click.echo("No files found")
        for item in files:
            click.echo(f"{item['id']}  {item['name']}")
