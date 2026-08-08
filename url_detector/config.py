"""Environment-based service configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

load_dotenv()


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    model_path: str = field(default_factory=lambda: os.getenv("MODEL_PATH", "models/url_classifier.skops"))
    blacklist_dir: str = field(default_factory=lambda: os.getenv("BLACKLIST_DIR", "data/blacklists"))
    malicious_threshold: float = field(
        default_factory=lambda: float(os.getenv("MALICIOUS_THRESHOLD", "0.50"))
    )
    max_url_length: int = field(default_factory=lambda: int(os.getenv("MAX_URL_LENGTH", "4096")))
    urlhaus_enabled: bool = field(default_factory=lambda: _bool("URLHAUS_ENABLED"))
    urlhaus_auth_key: str = field(default_factory=lambda: os.getenv("URLHAUS_AUTH_KEY", ""))
    urlhaus_endpoint: str = field(
        default_factory=lambda: os.getenv(
            "URLHAUS_ENDPOINT", "https://urlhaus-api.abuse.ch/v1/url/"
        )
    )
    urlhaus_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("URLHAUS_TIMEOUT_SECONDS", "3.0"))
    )
    urlhaus_cache_ttl_seconds: int = field(
        default_factory=lambda: int(os.getenv("URLHAUS_CACHE_TTL_SECONDS", "3600"))
    )
    log_level: str = field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))
