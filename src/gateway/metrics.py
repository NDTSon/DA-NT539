from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)


REGISTRY = CollectorRegistry()
DEVICE_INFO = Gauge(
    "network_lab_device_info",
    "Static lab device inventory; configuration is not applied by this agent.",
    ["device", "role", "ip", "deployment"],
    registry=REGISTRY,
)
DEVICE_STATE = Gauge(
    "network_lab_device_state",
    "One-hot device state derived from cAdvisor or a configured TCP service probe.",
    ["device", "state"],
    registry=REGISTRY,
)
DEVICE_RESOURCE = Gauge(
    "network_lab_device_resource",
    "Latest container resource metric for a lab device.",
    ["device", "resource"],
    registry=REGISTRY,
)
SERVICE_PROBE_UP = Gauge(
    "network_lab_service_probe_up",
    "TCP reachability of a configured service endpoint from ai-api1.",
    ["device", "target", "port"],
    registry=REGISTRY,
)
MONITOR_REFRESH_SUCCESS = Gauge(
    "network_agent_monitor_refresh_success",
    "Whether the latest network telemetry refresh completed successfully.",
    registry=REGISTRY,
)
TICKET_REQUESTS = Counter(
    "network_agent_ticket_requests_total",
    "Ticket response requests by outcome.",
    ["outcome"],
    registry=REGISTRY,
)
TICKET_RESPONSE_DURATION = Histogram(
    "network_agent_ticket_response_duration_seconds",
    "End-to-end ticket response duration including network evidence and Ollama.",
    registry=REGISTRY,
)
LAST_DIAGNOSIS = Gauge(
    "network_agent_last_diagnosis_timestamp_seconds",
    "Timestamp of the latest evidence-based diagnosis by device and category.",
    ["device", "category", "severity"],
    registry=REGISTRY,
)
ACTIVE_FAULT_ALERTS = Gauge(
    "network_agent_active_fault_alerts",
    "Active automatic fault alerts per device (live probe + LCORE-D ML).",
    ["device", "severity", "source"],
    registry=REGISTRY,
)
LLM_SECURITY_EVENTS_TOTAL = Counter(
    "network_agent_llm_security_events_total",
    "LLM Gateway security defense decisions by outcome, defense layer, and role.",
    ["outcome", "layer", "role"],
    registry=REGISTRY,
)


def update_device_snapshot(snapshot: dict[str, object]) -> None:
    DEVICE_INFO.clear()
    DEVICE_STATE.clear()
    DEVICE_RESOURCE.clear()
    SERVICE_PROBE_UP.clear()

    nodes = snapshot.get("lab_nodes", {})
    statuses = snapshot.get("device_status", {})
    resources = snapshot.get("container_resources", {})
    probes = snapshot.get("service_probes", {})
    if not isinstance(nodes, dict):
        return
    for device, metadata in nodes.items():
        if not isinstance(metadata, dict):
            continue
        DEVICE_INFO.labels(
            device=str(device),
            role=str(metadata.get("role", "unknown")),
            ip=str(metadata.get("ip", "none")),
            deployment=str(metadata.get("deployment", "unknown")),
        ).set(1)
        status = statuses.get(device, {}) if isinstance(statuses, dict) else {}
        state = status.get("status", "unknown") if isinstance(status, dict) else "unknown"
        if state not in {"up", "down", "unknown"}:
            state = "unknown"
        for candidate in ("up", "down", "unknown"):
            DEVICE_STATE.labels(device=str(device), state=candidate).set(
                1 if candidate == state else 0
            )

    if isinstance(resources, dict):
        for device, values in resources.items():
            if not isinstance(values, dict):
                continue
            for resource, value in values.items():
                if isinstance(value, (int, float)):
                    DEVICE_RESOURCE.labels(
                        device=str(device), resource=str(resource)
                    ).set(float(value))

    if isinstance(probes, dict):
        for device, probe in probes.items():
            if not isinstance(probe, dict):
                continue
            SERVICE_PROBE_UP.labels(
                device=str(device),
                target=str(probe.get("target", "unknown")),
                port=str(probe.get("port", "unknown")),
            ).set(1 if probe.get("tcp_reachable") else 0)


def render_metrics() -> bytes:
    return generate_latest(REGISTRY)


def record_last_diagnosis(
    device: str,
    category: str,
    severity: str,
    timestamp: float,
) -> None:
    LAST_DIAGNOSIS.clear()
    LAST_DIAGNOSIS.labels(
        device=device,
        category=category,
        severity=severity,
    ).set(timestamp)


def update_active_alerts(alerts: list[dict[str, object]]) -> None:
    ACTIVE_FAULT_ALERTS.clear()
    for alert in alerts:
        ACTIVE_FAULT_ALERTS.labels(
            device=str(alert.get("device", "unknown")),
            severity=str(alert.get("severity", "warning")),
            source=str(alert.get("source", "live_monitor")),
        ).set(1)


def record_security_event(outcome: str, layer: str, role: str) -> None:
    LLM_SECURITY_EVENTS_TOTAL.labels(
        outcome=outcome,
        layer=layer,
        role=role,
    ).inc()


__all__ = [
    "ACTIVE_FAULT_ALERTS",
    "CONTENT_TYPE_LATEST",
    "LLM_SECURITY_EVENTS_TOTAL",
    "MONITOR_REFRESH_SUCCESS",
    "REGISTRY",
    "TICKET_REQUESTS",
    "TICKET_RESPONSE_DURATION",
    "record_last_diagnosis",
    "record_security_event",
    "render_metrics",
    "update_active_alerts",
    "update_device_snapshot",
]
