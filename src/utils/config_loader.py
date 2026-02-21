"""
utils/config_loader.py
Configuration file loader for YAML and environment variables
"""

import yaml
import os
from dotenv import load_dotenv
from typing import Any, Dict

# Load environment variables
load_dotenv()

_config_cache = None


def get_config() -> Dict[str, Any]:
    """
    Loads and caches configuration from config.yaml

    Returns:
        Configuration dictionary
    """
    global _config_cache

    if _config_cache is not None:
        return _config_cache

    config_path = "config/config.yaml"

    with open(config_path, "r") as f:
        _config_cache = yaml.safe_load(f)

    return _config_cache


def get_base_url() -> str:
    """
    Gets the base URL for the active target application

    Returns:
        Base URL string
    """
    config = get_config()
    active = config.get("active_target", "fake_bank")
    return config["target"][active]["base_url"]


def get_env(key: str, default: str = None) -> str:
    """
    Gets environment variable value

    Args:
        key: Environment variable name
        default: Default value if not found

    Returns:
        Environment variable value
    """
    return os.getenv(key, default)
