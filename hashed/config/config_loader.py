import os
from importlib import resources

import yaml

# Settings that are paths, resolved against the state folder.
PATH_SETTINGS = {
    "google_drive": ("client_secret_file", "token_path"),
    "crypto": ("ca_cert_path", "ca_key_path", "key_storage_path"),
    "users": ("certificates_path", "group_members_file", "revoked_users_file"),
    "app": ("log_file", "temp_dir"),
}


def load_config(home, config_path=None):
    """
    Load the default settings, plus any overrides from the user's own file

    Args:
        home (str): State folder that relative paths belong to
        config_path (str, optional): YAML file with settings to override

    Returns:
        dict: Settings by section, with absolute paths
    """
    defaults = resources.files("hashed.config").joinpath("config.yaml").read_text(encoding="utf-8")
    config = yaml.safe_load(defaults)

    if config_path:
        with open(config_path, encoding="utf-8") as f:
            overrides = yaml.safe_load(f) or {}
        if not isinstance(overrides, dict):
            raise ValueError(f"{config_path} must contain sections such as 'crypto:'")
        for section, values in overrides.items():
            if section not in config or not isinstance(values, dict):
                raise ValueError(f"Unknown or invalid section in {config_path}: {section}")
            unknown = values.keys() - config[section].keys()
            if unknown:
                raise ValueError(f"Unknown setting in {config_path}: {section}.{min(unknown, key=str)}")
            config[section].update(values)

    for section, names in PATH_SETTINGS.items():
        for name in names:
            path = os.path.expanduser(config[section][name])
            config[section][name] = os.path.join(os.path.abspath(home), path)
    return config
