#!/usr/bin/env python3
"""
create_self_signed_cert.py
Generates a self-signed certificate and private key for a given user (testing/demo only).
"""

import argparse
import datetime
import os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def generate_self_signed_cert(username: str, out_dir: str, key_size=2048):
    """
    Generate a private key and a self-signed certificate for testing/demo.
    """
    # 1. Generate a new RSA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size
    )

    # 2. Build the subject and issuer (since self-signed, they're the same)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"IE"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"DemoSecureGroup"),
        x509.NameAttribute(NameOID.COMMON_NAME, username),
    ])

    # 3. Create the certificate
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
            critical=False
        )
        .sign(private_key, hashes.SHA256())
    )

    # 4. Write the private key and certificate to disk
    cert_path = os.path.join(out_dir, f"{username}_cert.pem")
    key_path = os.path.join(out_dir, f"{username}_key.pem")

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()  # or use a passphrase
        ))

    print(f"Generated certificate: {cert_path}")
    print(f"Generated private key: {key_path}")
    print("Done.")

def main():
    parser = argparse.ArgumentParser(description="Create a self-signed cert for testing.")
    parser.add_argument("--user", required=True, help="Username or identifier for the certificate CN.")
    parser.add_argument("--outdir", default=".", help="Output directory for cert and key.")
    parser.add_argument("--key-size", type=int, default=2048, help="Size of the RSA key (bits).")

    args = parser.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    generate_self_signed_cert(args.user, args.outdir, args.key_size)

if __name__ == "__main__":
    main()
