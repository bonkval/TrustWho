"""Local and optional URLhaus threat-intelligence checks."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import requests

from .url_utils import InvalidUrl, ParsedUrl, parse_url

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class BlacklistHit:
    matched: bool
    source: str | None = None
    match_type: str | None = None
    detail: str | None = None


class LocalBlacklist:
    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self._lock = threading.RLock()
        self._mtimes: dict[str, int | None] = {}
        self.urls: set[str] = set()
        self.urlhaus_urls: set[str] = set()
        self.domains: set[str] = set()
        self.patterns: tuple[str, ...] = ()
        self.reload()

    @staticmethod
    def _read_lines(path: Path, *, lowercase: bool = True) -> list[str]:
        if not path.exists():
            return []
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        return [line.lower() for line in lines] if lowercase else lines

    def reload(self) -> None:
        paths = {
            "urls": self.directory / "urls.txt",
            "urlhaus": self.directory / "urlhaus_urls.txt",
            "domains": self.directory / "domains.txt",
            "patterns": self.directory / "patterns.txt",
        }

        def parse_indicators(path: Path, source: str) -> set[str]:
            indicators: set[str] = set()
            for value in self._read_lines(path, lowercase=False):
                try:
                    indicators.add(parse_url(value).normalized)
                except InvalidUrl:
                    LOGGER.warning("Ignoring invalid %s URL indicator: %r", source, value)
            return indicators

        urls = parse_indicators(paths["urls"], "local")
        urlhaus_urls = parse_indicators(paths["urlhaus"], "URLhaus")
        domains = {line.rstrip(".") for line in self._read_lines(paths["domains"])}
        patterns = tuple(self._read_lines(paths["patterns"]))
        mtimes = {
            name: path.stat().st_mtime_ns if path.exists() else None for name, path in paths.items()
        }
        with self._lock:
            self.urls = urls
            self.urlhaus_urls = urlhaus_urls
            self.domains = domains
            self.patterns = patterns
            self._mtimes = mtimes
        LOGGER.info(
            "Loaded indicators: %d local URLs, %d URLhaus URLs, %d domains, %d patterns",
            len(urls), len(urlhaus_urls), len(domains), len(patterns),
        )

    def _reload_if_changed(self) -> None:
        filenames = {
            "urls": "urls.txt",
            "urlhaus": "urlhaus_urls.txt",
            "domains": "domains.txt",
            "patterns": "patterns.txt",
        }
        current = {
            name: (self.directory / filename).stat().st_mtime_ns
            if (self.directory / filename).exists()
            else None
            for name, filename in filenames.items()
        }
        with self._lock:
            changed = current != self._mtimes
        if changed:
            self.reload()

    @property
    def counts(self) -> dict[str, int]:
        self._reload_if_changed()
        with self._lock:
            return {
                "local_urls": len(self.urls),
                "urlhaus_urls": len(self.urlhaus_urls),
                "domains": len(self.domains),
                "patterns": len(self.patterns),
            }

    def check(self, parsed: ParsedUrl) -> BlacklistHit:
        self._reload_if_changed()
        with self._lock:
            urls = self.urls
            urlhaus_urls = self.urlhaus_urls
            domains = self.domains
            patterns = self.patterns
        normalized = parsed.normalized
        if normalized in urls:
            return BlacklistHit(True, "local", "exact_url", normalized)
        if normalized in urlhaus_urls:
            return BlacklistHit(True, "urlhaus_feed", "exact_url", normalized)
        labels = parsed.hostname.split(".")
        candidates = {".".join(labels[index:]) for index in range(len(labels))}
        matched_domains = candidates.intersection(domains)
        if matched_domains:
            domain = max(matched_domains, key=len)
            return BlacklistHit(True, "local", "domain", domain)
        for pattern in patterns:
            if pattern in normalized.lower():
                return BlacklistHit(True, "local", "substring", pattern)
        return BlacklistHit(False)


class UrlhausClient:
    """Opt-in URLhaus lookup with a small in-process TTL cache."""

    def __init__(
        self,
        auth_key: str,
        endpoint: str = "https://urlhaus-api.abuse.ch/v1/url/",
        timeout_seconds: float = 3.0,
        cache_ttl_seconds: int = 3600,
    ) -> None:
        self.auth_key = auth_key
        self.endpoint = endpoint
        self.timeout = timeout_seconds
        self.ttl = cache_ttl_seconds
        self.session = requests.Session()
        self.session.headers.update({"Auth-Key": auth_key, "User-Agent": "url-detector/1.0"})
        self._cache: dict[str, tuple[float, BlacklistHit]] = {}
        self._lock = threading.Lock()

    def check(self, parsed: ParsedUrl) -> BlacklistHit:
        key = parsed.normalized
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(key)
            if cached and now - cached[0] < self.ttl:
                return cached[1]
        try:
            response = self.session.post(
                self.endpoint, data={"url": key}, timeout=self.timeout, allow_redirects=False
            )
            response.raise_for_status()
            payload = response.json()
            status = str(payload.get("query_status", "")).lower()
            if status == "ok":
                threat = str(payload.get("threat", "malicious URL"))
                hit = BlacklistHit(True, "urlhaus", "exact_url", threat)
            else:
                hit = BlacklistHit(False)
        except (requests.RequestException, ValueError) as exc:
            LOGGER.warning("URLhaus lookup failed: %s", exc)
            return BlacklistHit(False, "urlhaus_unavailable", detail=type(exc).__name__)
        with self._lock:
            if len(self._cache) >= 10_000:
                self._cache.clear()
            self._cache[key] = (now, hit)
        return hit
