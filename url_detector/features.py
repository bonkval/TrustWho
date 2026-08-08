"""Deterministic lexical feature extraction for URL strings."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote

import pandas as pd
import tldextract

from .url_utils import ParsedUrl, is_ip_address, parse_url

EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SHORTENERS = {
    "bit.ly", "buff.ly", "cutt.ly", "goo.gl", "is.gd", "ow.ly", "rebrand.ly",
    "shorturl.at", "t.co", "tiny.cc", "tinyurl.com", "rb.gy", "urlz.fr",
}
SUSPICIOUS_KEYWORDS = {
    "account", "admin", "banking", "bonus", "confirm", "credential", "download",
    "free", "invoice", "login", "malware", "password", "payment", "paypal",
    "recover", "secure", "signin", "support", "suspended", "update", "verify",
    "wallet", "webscr", "win", "prize", "gift", "crypto",
}

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length", "domain_length",
    "tld_length", "digit_count", "digit_ratio", "hostname_digit_ratio", "letter_ratio",
    "dot_count", "hyphen_count", "underscore_count", "slash_count", "at_count",
    "question_count", "equals_count", "ampersand_count", "percent_count",
    "subdomain_count", "path_depth", "query_param_count", "encoded_char_count",
    "max_token_length", "hostname_entropy", "url_entropy", "is_ip", "uses_https",
    "has_explicit_port", "has_userinfo", "is_shortener", "has_punycode",
    "suspicious_keyword_count", "double_slash_in_path",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _ratio(count: int, length: int) -> float:
    return count / length if length else 0.0


def extract_features(url: str | ParsedUrl) -> dict[str, float]:
    parsed = url if isinstance(url, ParsedUrl) else parse_url(url)
    text = parsed.normalized.lower()
    split = parsed.split
    host = parsed.hostname
    extracted = EXTRACTOR(host)
    domain = extracted.domain
    suffix = extracted.suffix
    subdomain_parts = [part for part in extracted.subdomain.split(".") if part]
    decoded = unquote(text)
    tokens = [token for token in re.split(r"[^a-z0-9]+", decoded) if token]
    digit_count = sum(char.isdigit() for char in text)
    host_digits = sum(char.isdigit() for char in host)
    letter_count = sum(char.isalpha() for char in text)
    suspicious_count = sum(1 for token in tokens if token in SUSPICIOUS_KEYWORDS)

    values: dict[str, float] = {
        "url_length": len(text),
        "hostname_length": len(host),
        "path_length": len(split.path),
        "query_length": len(split.query),
        "domain_length": len(domain),
        "tld_length": len(suffix),
        "digit_count": digit_count,
        "digit_ratio": _ratio(digit_count, len(text)),
        "hostname_digit_ratio": _ratio(host_digits, len(host)),
        "letter_ratio": _ratio(letter_count, len(text)),
        "dot_count": text.count("."),
        "hyphen_count": text.count("-"),
        "underscore_count": text.count("_"),
        "slash_count": text.count("/"),
        "at_count": text.count("@"),
        "question_count": text.count("?"),
        "equals_count": text.count("="),
        "ampersand_count": text.count("&"),
        "percent_count": text.count("%"),
        "subdomain_count": len(subdomain_parts),
        "path_depth": len([part for part in split.path.split("/") if part]),
        "query_param_count": len(parse_qsl(split.query, keep_blank_values=True)),
        "encoded_char_count": len(re.findall(r"%[0-9a-f]{2}", text)),
        "max_token_length": max((len(token) for token in tokens), default=0),
        "hostname_entropy": shannon_entropy(host),
        "url_entropy": shannon_entropy(text),
        "is_ip": int(is_ip_address(host)),
        "uses_https": int(split.scheme == "https"),
        "has_explicit_port": int(split.port is not None),
        "has_userinfo": int("@" in split.netloc),
        "is_shortener": int(host in SHORTENERS or any(host.endswith("." + s) for s in SHORTENERS)),
        "has_punycode": int("xn--" in host),
        "suspicious_keyword_count": suspicious_count,
        "double_slash_in_path": int("//" in split.path),
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}


def extract_feature_frame(urls: list[str]) -> pd.DataFrame:
    return pd.DataFrame([extract_features(url) for url in urls], columns=FEATURE_NAMES)

