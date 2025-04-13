import os
import json
import logging
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger("hashed.crypto.certificates")


def initialize_ca(common_name, cert_path, key_path, key_size=4096, password=None):
    """
    Create a Certificate Authority (CA) certificate and private key

    Args:
        common_name (str): Name for the CA
        cert_path (str): Path to save the CA certificate
        key_path (str): Path to save the CA private key
        key_size (int): Size of the RSA key in bits
        password (str, optional): Password to encrypt the private key

    Returns:
        tuple: (CA certificate, CA private key)
    """
    logger.info(f"Initializing Certificate Authority: {common_name}")

    # Generate CA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )

    # Create CA certificate subject
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Cloud Storage CA"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Certificate Authority"),
    ])

    # Build CA certificate
    ca_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        # CA certificate valid for 10 years
        datetime.datetime.utcnow() + datetime.timedelta(days=3650)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False
        ), critical=True
    ).sign(private_key, hashes.SHA256(), default_backend())

    # Save CA certificate
    with open(cert_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    # Save CA private key with password protection if provided
    if password:
        encryption_algorithm = serialization.BestAvailableEncryption(password.encode())
        logger.info("Encrypting CA private key with password")
    else:
        encryption_algorithm = serialization.NoEncryption()
        logger.warning("Saving CA private key without password protection")

    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        ))

    logger.info(f"CA certificate saved to {cert_path}")
    logger.info(f"CA private key saved to {key_path}")

    return ca_cert, private_key


def create_user_certificate(username, email, cert_path, key_path, ca_cert_path, ca_key_path,
                            key_size=4096, validity_days=365, user_password=None, ca_password=None):
    """
    Create a user certificate signed by the CA

    Args:
        username (str): Username for the certificate
        email (str): Email for the certificate
        cert_path (str): Path to save the user certificate
        key_path (str): Path to save the user private key
        ca_cert_path (str): Path to the CA certificate
        ca_key_path (str): Path to the CA private key
        key_size (int): Size of the RSA key in bits
        validity_days (int): Number of days the certificate is valid
        user_password (str, optional): Password to encrypt the user private key
        ca_password (str, optional): Password to decrypt the CA private key

    Returns:
        tuple: (User certificate, User private key)
    """
    logger.info(f"Creating certificate for user: {username}")

    # Load CA certificate
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())

    # Load CA private key with password if provided
    with open(ca_key_path, "rb") as f:
        ca_key_data = f.read()

    try:
        if ca_password:
            ca_key = serialization.load_pem_private_key(
                ca_key_data,
                password=ca_password.encode(),
                backend=default_backend()
            )
        else:
            # Try without password first
            ca_key = serialization.load_pem_private_key(
                ca_key_data,
                password=None,
                backend=default_backend()
            )
    except (ValueError, TypeError) as e:
        if "bad decrypt" in str(e).lower() or "password" in str(e).lower():
            logger.error("Failed to decrypt CA private key. Invalid or missing password.")
            raise ValueError("Invalid or missing CA password") from e
        else:
            raise

    # Generate user private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )

    # Create user certificate subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Cloud Storage Group"),
    ])

    # Build user certificate
    user_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=validity_days)
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=True,
            key_encipherment=True,
            data_encipherment=True,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        ), critical=True
    ).add_extension(
        x509.ExtendedKeyUsage([
            x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION
        ]), critical=False
    ).add_extension(
        x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
        critical=False
    ).add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
        critical=False
    ).sign(ca_key, hashes.SHA256(), default_backend())

    # Save user certificate
    with open(cert_path, "wb") as f:
        f.write(user_cert.public_bytes(serialization.Encoding.PEM))

    # Save user private key with password protection if provided
    if user_password:
        encryption_algorithm = serialization.BestAvailableEncryption(user_password.encode())
        logger.info(f"Encrypting private key for user {username} with password")
    else:
        encryption_algorithm = serialization.NoEncryption()
        logger.warning(f"Saving private key for user {username} without password protection")

    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        ))

    logger.info(f"User certificate saved to {cert_path}")
    logger.info(f"User private key saved to {key_path}")

    return user_cert, private_key


def verify_certificate(cert_path, revoked_users_file=None):
    """
    Verify a certificate is valid and not revoked

    Args:
        cert_path (str): Path to the certificate to verify
        revoked_users_file (str): Path to the file containing revoked certificates

    Returns:
        bool: True if the certificate is valid, False otherwise
    """
    try:
        # Load the certificate
        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read(), default_backend())

        # Check if certificate is expired
        now = datetime.datetime.utcnow()
        if now < cert.not_valid_before or now > cert.not_valid_after:
            logger.warning(f"Certificate {cert_path} is not valid at current time")
            return False

        # Check if certificate is revoked
        if revoked_users_file and os.path.exists(revoked_users_file):
            with open(revoked_users_file, 'r') as f:
                revoked_list = json.load(f)

            common_name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

            if common_name in revoked_list.get("revoked", []):
                logger.warning(f"Certificate for {common_name} is revoked")
                return False

        # If we get here, the certificate is valid
        return True
    except Exception as e:
        logger.error(f"Error verifying certificate: {str(e)}")
        return False


def revoke_certificate(username, revoked_users_file):
    """
    Revoke a user's certificate

    Args:
        username (str): Username of the certificate to revoke
        revoked_users_file (str): Path to the file containing revoked certificates
    """
    logger.info(f"Revoking certificate for user: {username}")

    # Ensure revoked users file exists
    if not os.path.exists(revoked_users_file):
        with open(revoked_users_file, 'w') as f:
            json.dump({"revoked": []}, f)

    # Load the revoked users list
    with open(revoked_users_file, 'r') as f:
        revoked_list = json.load(f)

    # Add the user to the revoked list if not already there
    if username not in revoked_list.get("revoked", []):
        revoked_list.setdefault("revoked", []).append(username)

        # Save the updated list
        with open(revoked_users_file, 'w') as f:
            json.dump(revoked_list, f)

        logger.info(f"User {username} added to revoked certificates list")
    else:
        logger.info(f"User {username} already in revoked certificates list")


def get_certificate_cn(cert_path):
    """
    Get the Common Name from a certificate

    Args:
        cert_path (str): Path to the certificate

    Returns:
        str: Common Name from the certificate
    """
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read(), default_backend())

    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def get_certificate_public_key(cert_path):
    """
    Get the public key from a certificate

    Args:
        cert_path (str): Path to the certificate

    Returns:
        RSAPublicKey: Public key from the certificate
    """
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read(), default_backend())

    return cert.public_key()


def is_key_encrypted(key_path):
    """
    Check if a private key is encrypted with a password

    Args:
        key_path (str): Path to the private key

    Returns:
        bool: True if the key is encrypted, False otherwise
    """
    with open(key_path, "rb") as f:
        key_data = f.read()

    # Try to load the key without a password
    try:
        serialization.load_pem_private_key(
            key_data,
            password=None,
            backend=default_backend()
        )
        # If successful, the key is not encrypted
        return False
    except (ValueError, TypeError) as e:
        # If we get a password-related error, the key is encrypted
        if "bad decrypt" in str(e).lower() or "password" in str(e).lower():
            return True
        # Some other error occurred
        raise