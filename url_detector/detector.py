"""Orchestration for local intelligence, URLhaus, and lexical ML."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from .blacklist import LocalBlacklist, UrlhausClient
from .features import extract_features
from .model import LexicalModel
from .url_utils import parse_url


@dataclass(frozen=True)
class ScanResult:
    scan_id: str
    scanned_at: str
    url: str
    normalized_url: str
    verdict: str
    risk_level: str
    summary: str
    confidence: float
    malicious_probability: float
    reasons: list[str]
    blacklist: dict[str, object]
    model: dict[str, str]
    url_details: dict[str, object]
    features: dict[str, float]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class UrlDetector:
    def __init__(
        self,
        local_blacklist: LocalBlacklist,
        model: LexicalModel,
        threshold: float = 0.50,
        urlhaus: UrlhausClient | None = None,
        max_url_length: int = 4096,
    ) -> None:
        if not 0.0 < threshold < 1.0:
            raise ValueError("threshold must be between zero and one")
        self.local_blacklist = local_blacklist
        self.urlhaus = urlhaus
        self.model = model
        self.threshold = threshold
        self.max_url_length = max_url_length

    def scan(self, url: str) -> ScanResult:
        parsed = parse_url(url, self.max_url_length)
        local_hit = self.local_blacklist.check(parsed)
        # A local hit is definitive and should not leak the URL or add remote latency.
        remote_hit = self.urlhaus.check(parsed) if self.urlhaus and not local_hit.matched else None
        hit = local_hit if local_hit.matched else remote_hit
        features = extract_features(parsed)
        prediction = self.model.predict(features)
        probability = 1.0 if hit and hit.matched else prediction.malicious_probability
        malicious = bool(hit and hit.matched) or probability >= self.threshold

        reasons: list[str] = []
        if hit and hit.matched:
            reasons.append(f"Matched {hit.source} {hit.match_type} blacklist")
        if features["is_ip"]:
            reasons.append("Hostname is an IP address")
        if features["is_shortener"]:
            reasons.append("Known URL-shortening service")
        if features["has_userinfo"]:
            reasons.append("URL contains deceptive user-information syntax")
        if features["has_punycode"]:
            reasons.append("Hostname uses Punycode")
        if features["suspicious_keyword_count"]:
            reasons.append("URL contains suspicious lexical terms")
        if not reasons and malicious:
            reasons.append("Lexical model risk score exceeded the decision threshold")
        elif not reasons:
            reasons.append("No strong blacklist or lexical indicators detected")

        verdict = "malicious" if malicious else "safe"
        if hit and hit.matched:
            risk_level = "critical"
        elif probability >= 0.80:
            risk_level = "high"
        elif malicious:
            risk_level = "elevated"
        elif probability >= 0.25:
            risk_level = "low"
        else:
            risk_level = "minimal"
        summary = (
            "Strong risk signals were found. Avoid opening this link and have a security "
            "professional review it."
            if malicious
            else "No strong risk signals were found. Automated scans cannot guarantee that "
            "a link is safe, so remain cautious with unexpected messages and login requests."
        )
        confidence = probability if malicious else 1.0 - probability
        blacklist_status: dict[str, object] = {
            "matched": bool(hit and hit.matched),
            "source": hit.source if hit and hit.matched else None,
            "match_type": hit.match_type if hit and hit.matched else None,
            "urlhaus_feed_count": self.local_blacklist.counts["urlhaus_urls"],
        }
        if remote_hit and remote_hit.source == "urlhaus_unavailable":
            blacklist_status["urlhaus_status"] = "unavailable"
        elif self.urlhaus:
            blacklist_status["urlhaus_status"] = "checked"
        else:
            blacklist_status["urlhaus_status"] = "disabled"

        return ScanResult(
            scan_id=uuid.uuid4().hex[:12].upper(),
            scanned_at=datetime.now(UTC).isoformat(),
            url=parsed.original,
            normalized_url=parsed.normalized,
            verdict=verdict,
            risk_level=risk_level,
            summary=summary,
            confidence=round(confidence, 4),
            malicious_probability=round(probability, 4),
            reasons=reasons,
            blacklist=blacklist_status,
            model={"mode": prediction.mode, "version": prediction.version},
            url_details={
                "scheme": parsed.split.scheme,
                "hostname": parsed.hostname,
                "port": parsed.split.port,
                "path": parsed.split.path,
                "query_parameters": int(features["query_param_count"]),
                "url_length": int(features["url_length"]),
            },
            features=features,
        )
