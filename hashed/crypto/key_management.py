import os
import json
import logging
import uuid
import glob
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
            json.dump({"members": [], "current_key_id": key_id, "previous_key_ids": []}, f)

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

    # Store previous key ID if it exists
    if "current_key_id" in group_data and group_data["current_key_id"]:
        previous_keys = group_data.get("previous_key_ids", [])
        previous_keys.append(group_data["current_key_id"])
        group_data["previous_key_ids"] = previous_keys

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

    # Add the user to the group
    group_data.setdefault("members", []).append(username)

    # Save updated group data
    with open(group_members_file, 'w') as f:
        json.dump(group_data, f)

    # If this is the first user, initialize the group key
    if len(group_data["members"]) == 1:
        # Generate and encrypt the initial group key
        key_size = 256  # Default key size
        group_key = initialize_group_key(key_size, key_storage_path, group_members_file)

        # Re-read the group data to get the updated key ID
        with open(group_members_file, 'r') as f:
            group_data = json.load(f)

        current_key_id = group_data.get("current_key_id")
        encrypted_keys_path = os.path.join(key_storage_path, f"{current_key_id}_keys")
        os.makedirs(encrypted_keys_path, exist_ok=True)

        # Encrypt the group key for the user
        encrypted_key = encrypt_group_key_for_user(group_key, user_cert_path)

        # Save the encrypted key
        encrypted_key_path = os.path.join(encrypted_keys_path, f"{username}.key")
        with open(encrypted_key_path, 'wb') as f:
            f.write(encrypted_key)

        # Update key metadata
        key_metadata_path = os.path.join(key_storage_path, f"{current_key_id}.json")
        with open(key_metadata_path, 'r') as f:
            key_metadata = json.load(f)

        key_metadata.setdefault("encrypted_for_users", []).append(username)

        with open(key_metadata_path, 'w') as f:
            json.dump(key_metadata, f)
    else:
        # For subsequent users, we need to generate a new group key and encrypt it for all members
        # This is essentially a key rotation
        key_size = 256  # Default key size

        # Generate a new key and encrypt it for all members including the new one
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

        # Encrypt the new key for each group member (including the new one)
        for member in group_data["members"]:
            member_cert_path = os.path.join(os.path.dirname(user_cert_path), f"{member}.crt")

            if not os.path.exists(member_cert_path):
                logger.warning(f"Certificate not found for user: {member}")
                continue

            # Encrypt the group key for this user
            encrypted_key = encrypt_group_key_for_user(new_group_key, member_cert_path)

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

        # Update the current key ID in the group data
        # Store previous key ID if it exists
        previous_key_id = group_data.get("current_key_id")
        if previous_key_id:
            # Initialize previous_key_ids if it doesn't exist
            if "previous_key_ids" not in group_data:
                group_data["previous_key_ids"] = []
            # Add current key to previous keys list
            if previous_key_id not in group_data["previous_key_ids"]:
                group_data["previous_key_ids"].append(previous_key_id)

        group_data["current_key_id"] = new_key_id

        with open(group_members_file, 'w') as f:
            json.dump(group_data, f)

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

    # Store previous key ID if it exists
    previous_key_id = group_data.get("current_key_id")
    if previous_key_id:
        # Initialize previous_key_ids if it doesn't exist
        if "previous_key_ids" not in group_data:
            group_data["previous_key_ids"] = []
        # Add current key to previous keys list
        if previous_key_id not in group_data["previous_key_ids"]:
            group_data["previous_key_ids"].append(previous_key_id)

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


def get_group_key(username, private_key_path, group_members_file, key_storage_path, password=None, return_key_id=False):
    """
    Get the current group key for a user

    Args:
        username (str): Username requesting the key
        private_key_path (str): Path to the user's private key
        group_members_file (str): Path to the group members file
        key_storage_path (str): Path where encrypted group keys are stored
        password (str, optional): Password to decrypt the private key
        return_key_id (bool, optional): Whether to return the key ID along with the key

    Returns:
        bytes or tuple: The decrypted group key, or (group_key, key_id) if return_key_id is True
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

    # Get the group key using the current key ID
    group_key = decrypt_group_key_for_user(username, private_key_path, current_key_id, key_storage_path, password)

    if return_key_id:
        return group_key, current_key_id
    else:
        return group_key


def get_specific_group_key(username, private_key_path, key_id, key_storage_path, password=None):
    """
    Get a specific version of the group key for a user

    Args:
        username (str): Username requesting the key
        private_key_path (str): Path to the user's private key
        key_id (str): ID of the specific group key to retrieve
        key_storage_path (str): Path where encrypted group keys are stored
        password (str, optional): Password to decrypt the private key

    Returns:
        bytes: The decrypted group key
    """
    return decrypt_group_key_for_user(username, private_key_path, key_id, key_storage_path, password)


def decrypt_group_key_for_user(username, private_key_path, key_id, key_storage_path, password=None):
    """
    Decrypt a specific group key for a user

    Args:
        username (str): Username requesting the key
        private_key_path (str): Path to the user's private key
        key_id (str): ID of the group key to decrypt
        key_storage_path (str): Path where encrypted group keys are stored
        password (str, optional): Password to decrypt the private key

    Returns:
        bytes: The decrypted group key
    """
    # Get path to the encrypted key for this user
    encrypted_key_path = os.path.join(key_storage_path, f"{key_id}_keys", f"{username}.key")
    if not os.path.exists(encrypted_key_path):
        raise FileNotFoundError(f"Encrypted key not found for user: {username}, key ID: {key_id}")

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


def list_available_keys(key_storage_path):
    """
    List all available group keys in the key storage path

    Args:
        key_storage_path (str): Path where encrypted group keys are stored

    Returns:
        list: List of key IDs
    """
    key_ids = []
    for key_file in glob.glob(os.path.join(key_storage_path, "*.json")):
        try:
            with open(key_file, 'r') as f:
                key_data = json.load(f)
                if "key_id" in key_data:
                    key_ids.append(key_data["key_id"])
        except Exception as e:
            logger.warning(f"Error reading key file {key_file}: {str(e)}")

    return key_ids


def get_key_for_user_with_fallback(username, private_key_path, group_members_file,
                                   key_storage_path, password=None, file_key_id=None):
    """
    Get the appropriate group key for a user, trying different key versions if necessary

    Args:
        username (str): Username requesting the key
        private_key_path (str): Path to the user's private key
        group_members_file (str): Path to the group members file
        key_storage_path (str): Path where encrypted group keys are stored
        password (str, optional): Password to decrypt the private key
        file_key_id (str, optional): ID of the key used to encrypt the file

    Returns:
        bytes: The decrypted group key
    """
    # Load group data
    with open(group_members_file, 'r') as f:
        group_data = json.load(f)

    # Check if user is a member
    if username not in group_data.get("members", []):
        raise ValueError(f"User {username} is not a group member")

    # If file_key_id is specified, try that first
    if file_key_id:
        try:
            return decrypt_group_key_for_user(username, private_key_path, file_key_id, key_storage_path, password)
        except Exception as e:
            logger.warning(f"Failed to decrypt with specified key ID {file_key_id}: {str(e)}")
            # Continue to try other keys

    # Try the current key
    current_key_id = group_data.get("current_key_id")
    if current_key_id:
        try:
            return decrypt_group_key_for_user(username, private_key_path, current_key_id, key_storage_path, password)
        except Exception as e:
            logger.warning(f"Failed to decrypt with current key ID {current_key_id}: {str(e)}")
            # Continue to try previous keys

    # Try previous keys
    for key_id in group_data.get("previous_key_ids", []):
        try:
            return decrypt_group_key_for_user(username, private_key_path, key_id, key_storage_path, password)
        except Exception as e:
            logger.warning(f"Failed to decrypt with previous key ID {key_id}: {str(e)}")
            # Continue to next key

    # If we get here, we couldn't decrypt with any known key
    # As a last resort, try all available keys
    available_keys = list_available_keys(key_storage_path)
    for key_id in available_keys:
        # Skip keys we've already tried
        if key_id == current_key_id or key_id in group_data.get("previous_key_ids", []):
            continue

        try:
            return decrypt_group_key_for_user(username, private_key_path, key_id, key_storage_path, password)
        except Exception:
            # Continue to next key
            pass

    # If we get here, we couldn't decrypt with any key
    raise ValueError("Could not decrypt with any available key")