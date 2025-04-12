#!/usr/bin/env python3
"""
rotate_group_key.py
Demonstrates group key rotation by calling rotate_group_key() from key_management.
"""

import argparse
from pathlib import Path
import sys

# Adjust these imports according to your project structure
sys.path.append(str(Path(__file__).resolve().parent.parent / "src"))
from src import key_management

def main():
    parser = argparse.ArgumentParser(description="Rotate the group key (demo script).")
    args = parser.parse_args()

    print("Rotating group key...")
    key_management.rotate_group_key()
    print("Group key rotated successfully.")

if __name__ == "__main__":
    main()
