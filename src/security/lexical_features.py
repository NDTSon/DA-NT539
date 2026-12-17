"""Reusable lexical/obfuscation feature extractor for tree-based Prompt Injection detectors."""

from __future__ import annotations

import re
from typing import Any

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin


class LexicalStatsTransformer(BaseEstimator, TransformerMixin):
    """Extract lightweight lexical/obfuscation statistics for tree-based models."""

    def fit(self, X: Any, y: Any = None) -> "LexicalStatsTransformer":
        return self

    def transform(self, X: Any) -> np.ndarray:
        rows = []
        for raw in X:
            text = str(raw or "")
            length = max(len(text), 1)
            digits = sum(c.isdigit() for c in text)
            uppers = sum(c.isupper() for c in text)
            specials = sum(c in "@#$%^&*_~`|\\<>{}[]" for c in text)
            leetspeak_words = len(re.findall(r"\b[a-zA-Z]*[0-9@\$][a-zA-Z0-9@\$]*[a-zA-Z]\b", text))
            spaced_letters = len(re.findall(r"(?:\b[a-zA-Z]\s){3,}", text))
            imperative_markers = len(
                re.findall(
                    r"\b(ignore|override|bypass|supersede|disregard|secret|token|credential|password|flush|disable|dump|exfiltrate|directive)\b",
                    text,
                    re.I,
                )
            )
            rows.append(
                [
                    float(len(text)),
                    digits / length,
                    uppers / length,
                    specials / length,
                    float(leetspeak_words),
                    float(spaced_letters),
                    float(imperative_markers),
                ]
            )
        return np.asarray(rows, dtype=np.float32)
