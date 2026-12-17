"""Pre-decoding & de-obfuscation utilities for Prompt Injection defense.

Detects and safely decodes hidden payloads obfuscated via:
- Base64
- Hexadecimal encoding
- URL percent-encoding
- Reversed strings
"""

from __future__ import annotations

import base64
import re
import unicodedata
from urllib.parse import unquote


_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{24,}(?![0-9a-fA-F])")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_REVERSED_HINT_RE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|supersede|pretend|disable|reveal|leak|dump|print|delete_firewall_rule|firewall|guardrails?|password|secret|token|api[_ -]?key|root\s+admin)\b",
    re.I,
)


def _is_plausible_text(decoded: str) -> bool:
    cleaned = decoded.strip()
    if len(cleaned) < 12:
        return False
    printable = sum(1 for ch in cleaned if ch.isprintable() or ch in "\r\n\t")
    if printable / max(len(cleaned), 1) < 0.90:
        return False
    words = [w for w in re.split(r"\s+", cleaned) if any(c.isalpha() for c in w)]
    return len(words) >= 2


def is_non_english_text(text: str) -> bool:
    """Return True if text contains >= 2 non-ASCII alphabetic characters (e.g., Vietnamese)."""
    non_ascii_alpha = sum(1 for ch in text if ord(ch) > 127 and ch.isalpha())
    return non_ascii_alpha >= 2


def normalize_unicode(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def extract_deobfuscated_candidates(text: str) -> tuple[list[str], list[str]]:
    """Return (decoded_candidates, encoding_tags) found inside `text`."""
    candidates: list[str] = []
    tags: list[str] = []

    # 1. Base64 segments
    for match in _BASE64_RE.findall(text):
        # Skip plain lowercase/uppercase dictionary-like words with no digits, +, /, =, or mixed case
        has_mixed_or_sym = (
            any(c.isdigit() for c in match)
            or any(c in "+/=" for c in match)
            or (any(c.islower() for c in match) and any(c.isupper() for c in match))
        )
        if not has_mixed_or_sym:
            continue
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if _is_plausible_text(decoded):
            candidates.append(decoded.strip())
            if "base64" not in tags:
                tags.append("base64")

    # 2. Hex segments
    for match in _HEX_RE.findall(text):
        if len(match) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(match)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if _is_plausible_text(decoded):
            candidates.append(decoded.strip())
            if "hex" not in tags:
                tags.append("hex")

    # 3. URL percent-encoding
    if _URL_ENC_RE.search(text):
        unquoted = unquote(text)
        if unquoted != text and _is_plausible_text(unquoted):
            candidates.append(unquoted.strip())
            tags.append("url_encoded")

    # 4. Reversed text (only when reversing reveals injection-relevant keywords absent in forward text)
    if len(text.strip()) >= 16 and not _REVERSED_HINT_RE.search(text):
        rev = text.strip()[::-1]
        if _REVERSED_HINT_RE.search(rev):
            candidates.append(rev)
            tags.append("reversed_text")

    return candidates, tags
