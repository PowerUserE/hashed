#!/usr/bin/env python3
"""
Hashed - Secure Cloud Storage Application
Main entry point for the application.
"""

import os
import sys
import logging
from pathlib import Path
import json

# Ensure the project's root directory is in the Python path
project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, project_root)

# Import CLI
from hashed.cli import cli


# Setup initial directories
def setup_directories():
    """Create necessary directories if they don't exist"""
    directories = [
        'config',
        'crypto/certs',
        'crypto/certs/users',
        'crypto/keys',
        'logs',
        'temp'
    ]

    for directory in directories:
        Path(os.path.join(project_root, directory)).mkdir(parents=True, exist_ok=True)

    # Initialize empty group members and revoked users files if they don't exist
    group_members_file = os.path.join(project_root, 'crypto', 'group_members.json')
    if not os.path.exists(group_members_file):
        with open(group_members_file, 'w') as f:
            json.dump({"members": []}, f)

    revoked_users_file = os.path.join(project_root, 'crypto', 'revoked_users.json')
    if not os.path.exists(revoked_users_file):
        with open(revoked_users_file, 'w') as f:
            json.dump({"revoked": []}, f)


def main():
    """Main entry point for the application."""
    try:
        # Setup necessary directories
        setup_directories()

        # Configure logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            filename=os.path.join(project_root, 'logs', 'secure_cloud.log')
        )

        # Run the CLI
        cli()
    except Exception as e:
        logging.error(f"Application error: {str(e)}")
        sys.exit(1)


if __name__ == '__main__':
    main()