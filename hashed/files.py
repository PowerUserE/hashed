import os
import tempfile


def write_atomic(path, data):
    """
    Write bytes to a file readable only by its owner.

    The data goes to a temporary file that then replaces `path`, so a failure
    never leaves a half-written file behind.
    """
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        raise FileNotFoundError(f"Folder does not exist: {folder}")
    fd, temp_path = tempfile.mkstemp(dir=folder, prefix=".hashed-")  # created as 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temp_path, path)
    except BaseException:
        os.unlink(temp_path)
        raise
