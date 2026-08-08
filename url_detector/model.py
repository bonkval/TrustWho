"""Safe model loading and inference, with an explicit degraded fallback."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd
import skops.io as sio

from .features import FEATURE_NAMES

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class ModelPrediction:
    malicious_probability: float
    mode: str
    version: str


class LexicalModel:
    def __init__(self, model_path: str | Path) -> None:
        self.path = Path(model_path)
        self.model: Any | None = None
        self.metadata: dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            LOGGER.warning("Model %s is absent; using degraded heuristic mode", self.path)
            return
        unknown = sio.get_untrusted_types(file=self.path)
        if unknown:
            raise RuntimeError(f"Refusing model with untrusted types: {unknown}")
        artifact = sio.load(self.path, trusted=[])
        if not isinstance(artifact, dict) or "model" not in artifact or "metadata" not in artifact:
            raise RuntimeError("Model artifact has an invalid structure")
        metadata = artifact["metadata"]
        if metadata.get("feature_names") != FEATURE_NAMES:
            raise RuntimeError("Model feature schema does not match this application")
        self.model = artifact["model"]
        self.metadata = metadata

    def predict(self, features: dict[str, float]) -> ModelPrediction:
        if self.model is None:
            return ModelPrediction(self._heuristic(features), "heuristic_degraded", "builtin-1")
        frame = pd.DataFrame([features], columns=FEATURE_NAMES)
        classes = list(self.model.classes_)
        malicious_index = classes.index(1)
        probability = float(self.model.predict_proba(frame)[0][malicious_index])
        return ModelPrediction(probability, "machine_learning", str(self.metadata["model_version"]))

    @staticmethod
    def _heuristic(f: dict[str, float]) -> float:
        # Conservative fallback only; train a model before production deployment.
        score = 0.08
        score += 0.34 * f["is_ip"]
        score += 0.18 * f["is_shortener"]
        score += 0.15 * f["has_userinfo"]
        score += 0.10 * f["has_punycode"]
        score += min(0.20, 0.06 * f["suspicious_keyword_count"])
        score += 0.08 if f["hostname_entropy"] > 4.0 else 0.0
        score += 0.08 if f["url_length"] > 120 else 0.0
        score += 0.06 if f["subdomain_count"] >= 3 else 0.0
        score += 0.05 if f["encoded_char_count"] >= 3 else 0.0
        return min(score, 0.95)

