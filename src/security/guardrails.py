import re


SECRET_PATTERNS = (
    re.compile(r"\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+", re.I),
    re.compile(r"\b(?:[A-Z0-9]{8}-){3}[A-Z0-9]{8}\b", re.I),
)


def redact_sensitive_output(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted

