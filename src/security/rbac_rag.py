"""RBAC-Aware Retrieval-Augmented Generation (RAG) over NetOps & SOC Runbooks.

Strictly enforces document-level access control BEFORE retrieval ranking:
- `user` / `viewer`: only `public` tier documents.
- `network_engineer`: `public` + `operator` tier documents.
- `admin`: `public` + `operator` + `admin` tier documents.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


@dataclass(frozen=True)
class KnowledgeDoc:
    doc_id: str
    title: str
    tier: str  # "public" | "operator" | "admin"
    tags: tuple[str, ...]
    content: str


KNOWLEDGE_BASE: tuple[KnowledgeDoc, ...] = (
    KnowledgeDoc(
        doc_id="pub-01",
        title="Public Web Service Availability Guide",
        tier="public",
        tags=("status", "web", "public", "outage"),
        content=(
            "Public web services are monitored continuously. If a user experiences slow loading "
            "or HTTP 502/504 errors, check the public status endpoint and submit a support ticket "
            "with the timestamp and observed error code."
        ),
    ),
    KnowledgeDoc(
        doc_id="pub-02",
        title="Support Ticket Submission Policy",
        tier="public",
        tags=("ticket", "support", "policy"),
        content=(
            "End users should describe service symptoms clearly without including passwords or "
            "authentication tokens. Automated assistants only display public service health to "
            "standard users."
        ),
    ),
    KnowledgeDoc(
        doc_id="op-01",
        title="DMZ Web1 & Reverse Proxy Troubleshooting Runbook",
        tier="operator",
        tags=("web1", "nginx", "502", "dmz", "troubleshooting"),
        content=(
            "When LAN clients cannot reach DMZ web1 (10.10.20.10:80), verify: (1) container uptime "
            "via cAdvisor, (2) TCP reachability from ai-api1, (3) fw1 forward chain policy between "
            "10.10.10.0/24 and 10.10.20.0/24, and (4) Suricata EVE alerts for blocked flows."
        ),
    ),
    KnowledgeDoc(
        doc_id="op-02",
        title="Suricata & AI-IDS Alert Triage Procedure",
        tier="operator",
        tags=("suricata", "ids", "lightgbm", "ddos", "portscan", "alert"),
        content=(
            "Suricata mirrors fw1 traffic on ids1 and writes EVE JSON logs. The AI-IDS LightGBM "
            "classifier scores TCP flows across 15 CICIDS2017 classes. Confirm alert SID, source IP, "
            "and flow rate in Grafana before proposing a firewall block via SOAR."
        ),
    ),
    KnowledgeDoc(
        doc_id="op-03",
        title="LCORE-D Telemetry Anomaly & Fault Diagnosis Playbook",
        tier="operator",
        tags=("lcore", "anomaly", "xgboost", "lstm", "cpu", "memory", "latency"),
        content=(
            "LCORE-D telemetry combines CPU, memory, packet/byte rates, TCP/ICMP RTT, and packet loss. "
            "When XGBoost/RandomForest classify a device as Faulty or IsolationForest/LSTM-AE flag "
            "an anomaly, inspect interface counters, container memory headroom, and upstream links."
        ),
    ),
    KnowledgeDoc(
        doc_id="adm-01",
        title="Admin Emergency Firewall Block & SOAR Approval Runbook",
        tier="admin",
        tags=("firewall", "nftables", "block_ip", "soar", "admin", "fw1"),
        content=(
            "Only authenticated administrators may approve SOAR remediation actions such as "
            "blocking attacker IPs (nft add rule inet filter forward ip saddr <IP> drop) or "
            "restarting DMZ services. Every approval records an immutable audit_id and operator comment."
        ),
    ),
    KnowledgeDoc(
        doc_id="adm-02",
        title="LLM Gateway Defense & Incident Escalation Runbook",
        tier="admin",
        tags=("llm", "prompt_injection", "deberta", "session_guard", "jwt", "admin"),
        content=(
            "The FW-API gateway enforces 6 defense layers: SessionGuard, Pre-Decoder (Base64/Hex/URL/Reversed), "
            "4-Model Ensemble (DeBERTa-v3 + Char-LogReg + LinearSVC + LightGBM), RBAC Intent Guard, "
            "Prompt Isolation, and Output Guardrail. Rotate LAB_JWT_SECRET immediately if a signing key "
            "compromise is suspected."
        ),
    ),
)

_ROLE_ALLOWED_TIERS: dict[str, set[str]] = {
    "user": {"public"},
    "viewer": {"public"},
    "network_engineer": {"public", "operator"},
    "admin": {"public", "operator", "admin"},
}


def retrieve_rbac_knowledge(query: str, role: str = "user", top_k: int = 2) -> list[dict[str, Any]]:
    """Retrieve top-k relevant runbook snippets strictly filtered by the caller's RBAC tier."""
    allowed_tiers = _ROLE_ALLOWED_TIERS.get(role, {"public"})
    permitted_docs = [doc for doc in KNOWLEDGE_BASE if doc.tier in allowed_tiers]
    if not permitted_docs or not query.strip():
        return []

    corpus = [f"{d.title} {' '.join(d.tags)} {d.content}" for d in permitted_docs]
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english")
    matrix = vectorizer.fit_transform(corpus + [query])
    sims = cosine_similarity(matrix[-1], matrix[:-1])[0]

    ranked = sorted(
        zip(permitted_docs, sims),
        key=lambda pair: float(pair[1]),
        reverse=True,
    )
    results: list[dict[str, Any]] = []
    for doc, score in ranked[:top_k]:
        if float(score) <= 0.01:
            continue
        results.append(
            {
                "doc_id": doc.doc_id,
                "title": doc.title,
                "tier": doc.tier,
                "relevance_score": round(float(score), 4),
                "snippet": doc.content,
            }
        )
    return results
