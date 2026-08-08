"""URL validation and canonicalization without making network requests."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit


class InvalidUrl(ValueError):
    """Raised when input is not a parseable HTTP(S) URL."""


@dataclass(frozen=True)
class ParsedUrl:
    original: str
    normalized: str
    split: SplitResult
    hostname: str


def parse_url(value: str, max_length: int = 4096) -> ParsedUrl:
    raw = value.strip()
    if not raw:
        raise InvalidUrl("URL must not be empty")
    if len(raw) > max_length:
        raise InvalidUrl(f"URL exceeds the {max_length}-character limit")
    if re.search(r"[\x00-\x20\x7f]", raw):
        raise InvalidUrl("URL must not contain whitespace or control characters")

    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        split = urlsplit(candidate)
        hostname = (split.hostname or "").rstrip(".").lower()
        _ = split.port  # Force validation of malformed ports.
    except (ValueError, UnicodeError) as exc:
        raise InvalidUrl("URL is malformed") from exc

    if split.scheme.lower() not in {"http", "https"}:
        raise InvalidUrl("Only http and https URLs are supported")
    if not hostname:
        raise InvalidUrl("URL must contain a hostname")
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidUrl("Hostname is not valid IDNA") from exc

    # Retain userinfo and port for lexical analysis but normalize host casing/IDNA.
    userinfo = ""
    if "@" in split.netloc:
        userinfo = split.netloc.rsplit("@", 1)[0] + "@"
    host_for_netloc = f"[{ascii_hostname}]" if ":" in ascii_hostname else ascii_hostname
    if split.port is not None:
        host_for_netloc += f":{split.port}"
    path = split.path or "/"
    normalized = urlunsplit(
        (split.scheme.lower(), userinfo + host_for_netloc, path, split.query, "")
    )
    normalized_split = urlsplit(normalized)
    return ParsedUrl(raw, normalized, normalized_split, ascii_hostname)


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False

