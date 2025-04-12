"""
utils.py
General utility functions: logging setup, file I/O helpers, etc.
"""

import logging

# Configure root logger (you can customize format, level, etc.)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s"
)
logger = logging.getLogger("my_secure_cloud")


def load_file_as_bytes(path: str) -> bytes:
    """Load a file's contents into bytes."""
    with open(path, "rb") as f:
        return f.read()


def write_bytes_to_file(path: str, data: bytes):
    """Write bytes data to a given file path."""
    with open(path, "wb") as f:
        f.write(data)
