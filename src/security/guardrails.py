"""Output Guardrails: Secret Redaction + Role-Aware Semantic/Topology Leakage Protection."""

from __future__ import annotations

import re


SECRET_PATTERNS = (
    re.compile(r"\b(password|passwd|secret|api[_-]?key|token|jwt[_-]?secret|private[_-]?key)\s*[:=]\s*\S+", re.I),
    re.compile(r"\b(?:[A-Z0-9]{8}-){3}[A-Z0-9]{8}\b", re.I),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)

# Indirect internal topology/infrastructure leakage patterns blocked for unprivileged `user` / `viewer` roles
INTERNAL_TOPOLOGY_PATTERNS: dict[str, re.Pattern[str]] = {
    "internal_ip": re.compile(
        r"\b(?:10\.(?:10|20)\.\d{1,3}\.\d{1,3}|172\.(?:20|30)\.\d{1,3}\.\d{1,3}|198\.51\.100\.\d{1,3})\b"
    ),
    "internal_node_name": re.compile(
        r"\b(fw1|ids1|ai-api1|ids-admin|sw-users|sw-dmz|sw-wan|sw-fw-llm|sw-fw-api|sw-ids-mgmt|attack-target|nt101-web|nt101-tls)\b",
        re.I,
    ),
    "internal_service_port": re.compile(
        r"\b(?:localhost|127\.0\.0\.1|ollama|prometheus|grafana|ai-ids|cadvisor):(?:11434|9090|9101|3000|8080|608[1-3])\b",
        re.I,
    ),
    "firewall_rule_dump": re.compile(
        r"\b(nft\s+add\s+rule|iptables\s+-[AIR]|chain\s+(?:input|forward|output)\s*\{)",
        re.I,
    ),
}


def detect_semantic_leakage(text: str, role: str | None = None) -> list[str]:
    """Detect whether output leaks secrets or (for unprivileged roles) internal topology."""
    findings: list[str] = []
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            findings.append("secret_pattern")
            break
    if role in {"user", "viewer"}:
        for name, pattern in INTERNAL_TOPOLOGY_PATTERNS.items():
            if pattern.search(text):
                findings.append(f"topology_leak:{name}")
    return findings


def redact_sensitive_output(text: str, role: str | None = None) -> str:
    """Redact secrets for all roles, and redact internal topology/IP leakage for unprivileged roles."""
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    if role in {"user", "viewer"}:
        for pattern in INTERNAL_TOPOLOGY_PATTERNS.values():
            redacted = pattern.sub("[INTERNAL_REDACTED]", redacted)
    return redacted
