import os
import json
import logging
import uuid
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

from hashed.crypto.certificates import get_certificate_public_key, verify_certificate

logger = logging.getLogger("hashed.crypto.key_management")


def generate_group_key(key_size=256):
    """
    Generate a random group key

    Args:
        key_size (int): Size of the key in bits

    Returns:
        bytes: Random group key
    """
    # Generating a random key (key_size bits)
    key_bytes = os.urandom(key_size // 8)
    return key_bytes


def initialize_group_key(key_size, key_storage_path, group_members_file):
    """
    Initialize a new group key

    Args:
        key_size (int): Size of the key in bits
        key_storage_path (str): Path to store encrypted group keys
        group_members_file (str): Path to the group members file

    Returns:
        bytes: The new group key
    """
    logger.info("Initializing new group key")

    # Generate a new group key
    group_key = generate_group_key(key_size)

    # Generate a unique key ID
    key_id = str(uuid.uuid4())

    # Create empty group members list if it doesn't exist
    if not os.path.exists(group_members_file):
        with open(group_members_file, 'w') as f:
            json.dump({"members": [], "current_key_id": key_id}, f)

    # Create key storage directory if it doesn't exist
    os.makedirs(key_storage_path, exist_ok=True)

    # Save key metadata (without the actual key content)
    key_metadata_path = os.path.join(key_storage_path, f"{key_id}.json")
    with open(key_metadata_path, 'w') as f:
        json.dump({
            "key_id": key_id,
            "key_size": key_size,
            "encrypted_for_users": []
        }, f)

    # Update the group members file with the new key ID
    with open(group_members_file, 'r') as f:
        group_data = json.load(f)

    group_data["current_key_id"] = key_id

    with open(group_members_file, 'w') as f:
        json.dump(group_data, f)

    logger.info(f"Group key initialized with ID: {key_id}")

    return group_key


def encrypt_group_key_for_user(group_key, user_cert_path):
    """
    Encrypt the group key for a specific user

    Args:
        group_key (bytes): The group key to encrypt
        user_cert_path (str): Path to the user's certificate

    Returns:
        bytes: The encrypted group key
    """
    # Get the user's public key from their certificate
    public_key = get_certificate_public_key(user_cert_path)

    # Encrypt the group key with the user's public key
    encrypted_key = public_key.encrypt(
        group_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return encrypted_key


def add_user_to_group(username, user_cert_path, group_members_file, key_storage_path):
    """
    Add a user to the secure group

    Args:
        username (str): Username to add
        user_cert_path (str): Path to the user's certificate
        group_members_file (str): Path to the group members file
        key_storage_path (str): Path to store encrypted group keys
    """
    logger.info(f"Adding user {username} to group")

    # Verify the user's certificate
    if not verify_certificate(user_cert_path):
        raise ValueError(f"Certificate for user {username} is not valid")

    # Load group data
    with open(group_members_file, 'r') as f:
        group_data = json.load(f)

    # Check if user is already a member
    if username in group_data.get("members", []):
        logger.info(f"User {username} is already a group member")
        return

    # Get the current group key ID
    current_key_id = group_data.get("current_key_id")
    if not current_key_id:
        # Initialize a new group key if none exists
        group_key = initialize_group_key(256, key_storage_path, group_members_file)
        with open(group_members_file, 'r') as f:
            group_data = json.load(f)
        current_key_id = group_data.get("current_key_id")

    # Load key metadata
    key_metadata_path = os.path.join(key_storage_path, f"{current_key_id}.json")
    with open(key_metadata_path, 'r') as f:
        key_metadata = json.load(f)

    # Get existing encrypted group keys
    encrypted_keys_path = os.path.join(key_storage_path, f"{current_key_id}_keys")
    os.makedirs(encrypted_keys_path, exist_ok=True)

    # If this is the first user, generate the group key
    if not group_data.get("members"):
        group_key = generate_group_key(key_metadata.get("key_size", 256))
    else:
        # For existing groups, get the group key from an existing member
        existing_member = group_data["members"][0]
        existing_encrypted_key_path = os.path.join(encrypted_keys_path, f"{existing_member}.key")

        if not os.path.exists(existing_encrypted_key_path):
            raise FileNotFoundError(f"Encrypted key not found for existing member: {existing_member}")

        # We need to decrypt this outside this function as we need the private key
        # This is handled by the get_group_key function that would be called by the
        # encrypt/decrypt operations
        # Here, we're just adding the user to the group data

    # Add the user to the group
    group_data.setdefault("members", []).append(username)

    # Save updated group data
    with open(group_members_file, 'w') as f:
        json.dump(group_data, f)

    # If this is the first user, encrypt and save the group key for them
    if len(group_data["members"]) == 1:
        # Encrypt the group key for the user
        encrypted_key = encrypt_group_key_for_user(group_key, user_cert_path)

        # Save the encrypted key
        encrypted_key_path = os.path.join(encrypted_keys_path, f"{username}.key")
        with open(encrypted_key_path, 'wb') as f:
            f.write(encrypted_key)

        # Update key metadata
        key_metadata.setdefault("encrypted_for_users", []).append(username)
        with open(key_metadata_path, 'w') as f:
            json.dump(key_metadata, f)

    logger.info(f"User {username} added to group")


def remove_user_from_group(username, group_members_file, cert_dir, key_storage_path):
    """
    Remove a user from the group and rotate the group key

    Args:
        username (str): Username to remove
        group_members_file (str): Path to the group members file
        cert_dir (str): Directory containing user certificates
        key_storage_path (str): Path to store encrypted group keys
    """
    logger.info(f"Removing user {username} from group")

    # Load group data
    with open(group_members_file, 'r') as f:
        group_data = json.load(f)

    # Check if user is a member
    if username not in group_data.get("members", []):
        logger.warning(f"User {username} is not a group member")
        return

    # Remove the user from the group
    group_data["members"].remove(username)

    # If there are remaining members, rotate the group key
    if group_data["members"]:
        # Generate a new group key
        new_key = rotate_group_key(256, group_members_file, cert_dir, key_storage_path)

    # Save updated group data
    with open(group_members_file, 'w') as f:
        json.dump(group_data, f)

    logger.info(f"User {username} removed from group")


def rotate_group_key(key_size, group_members_file, cert_dir, key_storage_path):
    """
    Rotate the group encryption key

    Args:
        key_size (int): Size of the key in bits
        group_members_file (str): Path to the group members file
        cert_dir (str): Directory containing user certificates
        key_storage_path (str): Path to store encrypted group keys

    Returns:
        bytes: The new group key
    """
    logger.info("Rotating group key")

    # Load group data
    with open(group_members_file, 'r') as f:
        group_data = json.load(f)

    # Generate a new group key
    new_group_key = generate_group_key(key_size)

    # Generate a unique key ID
    new_key_id = str(uuid.uuid4())

    # Save key metadata
    key_metadata_path = os.path.join(key_storage_path, f"{new_key_id}.json")
    with open(key_metadata_path, 'w') as f:
        json.dump({
            "key_id": new_key_id,
            "key_size": key_size,
            "encrypted_for_users": []
        }, f)

    # Create directory for encrypted keys
    encrypted_keys_path = os.path.join(key_storage_path, f"{new_key_id}_keys")
    os.makedirs(encrypted_keys_path, exist_ok=True)

    # Encrypt the new key for each group member
    for member in group_data.get("members", []):
        cert_path = os.path.join(cert_dir, f"{member}.crt")

        if not os.path.exists(cert_path):
            logger.warning(f"Certificate not found for user: {member}")
            continue

        # Encrypt the group key for this user
        encrypted_key = encrypt_group_key_for_user(new_group_key, cert_path)

        # Save the encrypted key
        encrypted_key_path = os.path.join(encrypted_keys_path, f"{member}.key")
        with open(encrypted_key_path, 'wb') as f:
            f.write(encrypted_key)

        # Update key metadata
        with open(key_metadata_path, 'r') as f:
            key_metadata = json.load(f)

        key_metadata.setdefault("encrypted_for_users", []).append(member)

        with open(key_metadata_path, 'w') as f:
            json.dump(key_metadata, f)

    # Update the group members file with the new key ID
    group_data["current_key_id"] = new_key_id

    with open(group_members_file, 'w') as f:
        json.dump(group_data, f)

    logger.info(f"Group key rotated to new ID: {new_key_id}")

    return new_group_key


def get_group_key(username, private_key_path, group_members_file, key_storage_path, password=None):
    """
    Get the current group key for a user

    Args:
        username (str): Username requesting the key
        private_key_path (str): Path to the user's private key
        group_members_file (str): Path to the group members file
        key_storage_path (str): Path where encrypted group keys are stored
        password (str, optional): Password to decrypt the private key

    Returns:
        bytes: The decrypted group key
    """
    # Load group data
    with open(group_members_file, 'r') as f:
        group_data = json.load(f)

    # Check if user is a member
    if username not in group_data.get("members", []):
        raise ValueError(f"User {username} is not a group member")

    # Get the current key ID
    current_key_id = group_data.get("current_key_id")
    if not current_key_id:
        raise ValueError("No current group key found")

    # Get path to the encrypted key for this user
    encrypted_key_path = os.path.join(key_storage_path, f"{current_key_id}_keys", f"{username}.key")
    if not os.path.exists(encrypted_key_path):
        raise FileNotFoundError(f"Encrypted key not found for user: {username}")

    # Load the user's private key
    with open(private_key_path, 'rb') as f:
        private_key_data = f.read()

    try:
        # Try to load with password if provided
        if password:
            private_key = serialization.load_pem_private_key(
                private_key_data,
                password=password.encode(),
                backend=default_backend()
            )
        else:
            # Try without password
            try:
                private_key = serialization.load_pem_private_key(
                    private_key_data,
                    password=None,
                    backend=default_backend()
                )
            except (ValueError, TypeError) as e:
                if "bad decrypt" in str(e).lower() or "password" in str(e).lower():
                    raise ValueError("Private key is encrypted. Password required.") from e
                raise
    except Exception as e:
        if "bad decrypt" in str(e).lower():
            logger.error("Failed to decrypt private key. Invalid password.")
            raise ValueError("Invalid password for private key") from e
        logger.error(f"Error loading private key: {str(e)}")
        raise

    # Load the encrypted group key
    with open(encrypted_key_path, 'rb') as f:
        encrypted_key = f.read()

    # Decrypt the group key
    try:
        group_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return group_key
    except Exception as e:
        logger.error(f"Error decrypting group key: {str(e)}")
        raise ValueError("Failed to decrypt group key") from e