"""The shared group key: creating it, wrapping it for each member, and unwrapping it."""
import json
import logging
import os
import shutil
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from hashed.crypto.certificates import CertificateError, load_private_key, verify_certificate
from hashed.files import write_atomic

logger = logging.getLogger("hashed.crypto.key_management")

GROUP_KEY_BYTES = 32  # AES-256


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def load_group(group_members_file):
    """Return the group state: members, current_key_id and previous_key_ids."""
    try:
        with open(group_members_file) as f:
            return json.load(f)
    except FileNotFoundError as e:
        raise FileNotFoundError("No group exists yet. Create one with: hashed group init") from e


def _save_group(group, group_members_file):
    write_atomic(group_members_file, json.dumps(group).encode())


def _retire_current_key(group):
    current = group.get("current_key_id")
    previous = group.setdefault("previous_key_ids", [])
    if current and current not in previous:
        previous.append(current)
    group["current_key_id"] = None


def initialize_group(group_members_file):
    """
    Create an empty group, or empty an existing one

    The first group key is created when the first member is added.
    """
    group = {"members": [], "current_key_id": None, "previous_key_ids": []}
    if os.path.exists(group_members_file):
        group = load_group(group_members_file)
        group["members"] = []
        _retire_current_key(group)
    _save_group(group, group_members_file)
    logger.info("Group initialized")


def _issue_new_key(group, group_members_file, cert_dir, key_storage_path, ca_cert_path,
                   revoked_users_file):
    """
    Create a new group key, wrap it for every trusted member, and save the group

    `group` must already hold the new member list. Members whose certificate
    fails verification do not get the key. The group file is written last, in
    one step, so a failure leaves the previous state untouched.
    """
    group_key = os.urandom(GROUP_KEY_BYTES)
    key_id = str(uuid.uuid4())
    wrapped_dir = os.path.join(key_storage_path, f"{key_id}_keys")
    os.makedirs(wrapped_dir)

    try:
        for member in group["members"]:
            try:
                cert = verify_certificate(os.path.join(cert_dir, f"{member}.crt"), member,
                                          ca_cert_path, revoked_users_file)
            except CertificateError as e:
                logger.warning(f"{member} did not get the new group key: {e}")
                continue
            write_atomic(os.path.join(wrapped_dir, f"{member}.key"),
                         cert.public_key().encrypt(group_key, _oaep()))

        _retire_current_key(group)
        group["current_key_id"] = key_id
        _save_group(group, group_members_file)
    except BaseException:
        shutil.rmtree(wrapped_dir, ignore_errors=True)
        raise
    logger.info(f"New group key issued: {key_id}")


def add_user_to_group(username, group_members_file, cert_dir, key_storage_path, ca_cert_path,
                      revoked_users_file):
    """
    Add a user to the group and issue a new group key

    Args:
        username (str): Username to add
        group_members_file (str): Path to the group members file
        cert_dir (str): Directory containing user certificates
        key_storage_path (str): Directory holding wrapped group keys
        ca_cert_path (str): Path to the group's CA certificate
        revoked_users_file (str): Path to the list of revoked users
    """
    group = load_group(group_members_file)
    if username in group["members"]:
        raise ValueError(f"{username} is already a group member")
    verify_certificate(os.path.join(cert_dir, f"{username}.crt"), username, ca_cert_path,
                       revoked_users_file)

    group["members"].append(username)
    _issue_new_key(group, group_members_file, cert_dir, key_storage_path, ca_cert_path,
                   revoked_users_file)
    logger.info(f"{username} added to the group")


def remove_user_from_group(username, group_members_file, cert_dir, key_storage_path, ca_cert_path,
                           revoked_users_file):
    """
    Remove a user and issue a new group key to the remaining members

    Takes the same arguments as add_user_to_group.
    """
    group = load_group(group_members_file)
    if username not in group["members"]:
        raise ValueError(f"{username} is not a group member")

    group["members"].remove(username)
    if group["members"]:
        _issue_new_key(group, group_members_file, cert_dir, key_storage_path, ca_cert_path,
                       revoked_users_file)
    else:
        # Nobody is left to hold a new key; the next member added gets a fresh one.
        _retire_current_key(group)
        _save_group(group, group_members_file)
    logger.info(f"{username} removed from the group")


def rotate_group_key(group_members_file, cert_dir, key_storage_path, ca_cert_path,
                     revoked_users_file):
    """Issue a new group key to the current members (arguments as in add_user_to_group)."""
    group = load_group(group_members_file)
    if not group["members"]:
        raise ValueError("The group has no members")
    _issue_new_key(group, group_members_file, cert_dir, key_storage_path, ca_cert_path,
                   revoked_users_file)


def get_group_key(username, private_key_path, group_members_file, key_storage_path, password=None):
    """
    Unwrap the current group key for a member

    Returns:
        tuple: (group key, key ID)
    """
    group = load_group(group_members_file)
    if username not in group["members"]:
        raise ValueError(f"{username} is not a group member")

    key_id = group["current_key_id"]
    return unwrap_group_key(username, private_key_path, key_id, key_storage_path, password), key_id


def unwrap_group_key(username, private_key_path, key_id, key_storage_path, password=None):
    """
    Unwrap one version of the group key with a user's private key

    Args:
        username (str): Username requesting the key
        private_key_path (str): Path to the user's private key
        key_id (str): ID of the group key
        key_storage_path (str): Directory holding wrapped group keys
        password (str, optional): Password of the private key

    Returns:
        bytes: The group key
    """
    wrapped_path = os.path.join(key_storage_path, f"{key_id}_keys", f"{username}.key")
    if not os.path.exists(wrapped_path):
        raise ValueError(f"{username} has no copy of the group key needed for this file")

    private_key = load_private_key(private_key_path, password)
    with open(wrapped_path, "rb") as f:
        wrapped_key = f.read()
    try:
        return private_key.decrypt(wrapped_key, _oaep())
    except ValueError as e:
        raise ValueError(f"{username}'s private key does not open this group key. If their "
                         "certificate was replaced, older files stay locked to them; for new "
                         "files, run: hashed group rotate-key") from e
