"""Certificate authority, user certificates and revocation."""
import datetime
import json
import logging
import os

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from hashed.files import write_atomic

logger = logging.getLogger("hashed.crypto.certificates")

CA_VALIDITY_DAYS = 3650


class CertificateError(ValueError):
    """A certificate must not be trusted."""


def check_username(username):
    """Reject usernames that are unsafe to use as a file name."""
    if not username or username.startswith(".") or any(c in username for c in "/\\\0"):
        raise ValueError(f"Invalid username: {username!r}")


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _load_certificate(path):
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def _save_private_key(private_key, path, password):
    if password:
        encryption = serialization.BestAvailableEncryption(password.encode())
    else:
        encryption = serialization.NoEncryption()

    write_atomic(path, private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    ))


def load_private_key(key_path, password=None):
    """Load a PEM private key, raising ValueError if the password is missing or wrong."""
    with open(key_path, "rb") as f:
        key_data = f.read()

    try:
        return serialization.load_pem_private_key(
            key_data, password=password.encode() if password else None)
    except TypeError as e:
        if password:
            raise ValueError(f"Private key is not password-protected: {key_path}") from e
        raise ValueError(f"Private key is password-protected: {key_path}") from e
    except ValueError as e:
        if password:
            raise ValueError("Wrong password, or the private key file is damaged") from e
        raise ValueError(f"Private key file is damaged: {key_path}") from e


def is_key_encrypted(key_path):
    """Return True if a private key file is protected with a password."""
    with open(key_path, "rb") as f:
        key_data = f.read()
    try:
        serialization.load_pem_private_key(key_data, password=None)
    except TypeError:  # raised by cryptography when a password is needed
        return True
    return False


def initialize_ca(common_name, cert_path, key_path, key_size=4096, password=None):
    """
    Create a self-signed Certificate Authority (CA) certificate and private key

    Args:
        common_name (str): Name for the CA
        cert_path (str): Path to save the CA certificate
        key_path (str): Path to save the CA private key
        key_size (int): Size of the RSA key in bits
        password (str, optional): Password to encrypt the private key
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Cloud Storage CA"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Certificate Authority"),
    ])
    now = _now()

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    _save_private_key(private_key, key_path, password)
    write_atomic(cert_path, ca_cert.public_bytes(serialization.Encoding.PEM))
    logger.info(f"CA certificate saved to {cert_path}")


def create_user_certificate(username, email, cert_path, key_path, ca_cert_path, ca_key_path,
                            key_size=4096, validity_days=365, user_password=None, ca_password=None):
    """
    Create a user private key and a certificate signed by the CA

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
    """
    check_username(username)
    ca_cert = _load_certificate(ca_cert_path)
    ca_key = load_private_key(ca_key_path, ca_password)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Cloud Storage Group"),
    ])
    now = _now()

    user_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=True,
                data_encipherment=True,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.CLIENT_AUTH,
                ExtendedKeyUsageOID.EMAIL_PROTECTION,
            ]), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    _save_private_key(private_key, key_path, user_password)
    write_atomic(cert_path, user_cert.public_bytes(serialization.Encoding.PEM))
    logger.info(f"Certificate for {username} saved to {cert_path}")


def verify_certificate(cert_path, username, ca_cert_path, revoked_users_file):
    """
    Check that a certificate belongs to a user and may be trusted

    The certificate must be signed by the group's CA, name `username`, be within
    its validity period, and not be revoked.

    Args:
        cert_path (str): Path to the certificate to verify
        username (str): User the certificate must belong to
        ca_cert_path (str): Path to the group's CA certificate
        revoked_users_file (str): Path to the list of revoked users

    Returns:
        x509.Certificate: The verified certificate

    Raises:
        CertificateError: If the certificate must not be trusted
        OSError, ValueError: If the CA certificate or revocation list is unreadable
    """
    # Problems with these two files affect every user, so they are not
    # reported as a fault in this user's certificate.
    try:
        ca_cert = _load_certificate(ca_cert_path)
    except FileNotFoundError as e:
        raise FileNotFoundError(f"CA certificate not found: {ca_cert_path}") from e
    revoked = load_revoked_users(revoked_users_file)

    try:
        cert = _load_certificate(cert_path)
    except FileNotFoundError as e:
        raise CertificateError(f"No certificate found for {username}") from e
    except ValueError as e:
        raise CertificateError(f"Certificate for {username} is damaged") from e

    try:
        cert.verify_directly_issued_by(ca_cert)  # issuer name and signature
    except (ValueError, TypeError, InvalidSignature) as e:
        raise CertificateError(f"Certificate for {username} was not issued by this group's CA") from e

    names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if names != [username]:
        raise CertificateError(f"Certificate for {username} belongs to someone else: {names}")

    if not cert.not_valid_before_utc <= _now() <= cert.not_valid_after_utc:
        raise CertificateError(f"Certificate for {username} has expired or is not valid yet")

    if username in revoked:
        raise CertificateError(f"Certificate for {username} is revoked")

    return cert


def load_revoked_users(revoked_users_file):
    """Return the list of revoked usernames."""
    if not os.path.exists(revoked_users_file):
        return []
    with open(revoked_users_file) as f:
        return json.load(f)["revoked"]


def revoke_certificate(username, revoked_users_file):
    """
    Add a user to the revocation list

    Args:
        username (str): Username of the certificate to revoke
        revoked_users_file (str): Path to the list of revoked users
    """
    revoked = load_revoked_users(revoked_users_file)
    if username not in revoked:
        revoked.append(username)
        write_atomic(revoked_users_file, json.dumps({"revoked": revoked}).encode())
    logger.info(f"Certificate revoked for {username}")
