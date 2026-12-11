"""Process-level API settings loaded from `config/` YAML."""

from functools import lru_cache

from rdp_common.settings import AppConfig, load_config


@lru_cache(maxsize=1)
def get_settings() -> AppConfig:
    return load_config()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
