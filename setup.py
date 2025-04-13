from setuptools import setup, find_packages

setup(
    name="hashed",
    version="0.1.0",
    description="Secure Cloud Storage Application for Google Drive",
    author="Your Name",
    author_email="your.email@example.com",
    packages=find_packages(),  # This should find the 'hashed' package
    install_requires=[
        "cryptography>=39.0.0",
        "google-api-python-client>=2.80.0",
        "google-auth-httplib2>=0.1.0",
        "google-auth-oauthlib>=1.0.0",
        "PyYAML>=6.0",
        "click>=8.1.3",
        "pyOpenSSL>=23.0.0",
    ],
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "hashed=hashed.main:main",
        ],
    },
)