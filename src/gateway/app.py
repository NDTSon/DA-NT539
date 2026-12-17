import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hmac
import ipaddress
import json
import logging
import os
from pathlib import Path
import secrets
import time
from typing import Any, cast
import uuid


def _sanitize_no_proxy_env() -> None:
    """Drop unbracketed IPv6 CIDRs (e.g. Containerlab's 3fff:172:20:20::/64) that break httpx URLPattern."""
    for key in ("NO_PROXY", "no_proxy"):
        raw = os.environ.get(key)
        if not raw:
            continue
        cleaned = [
            entry
            for entry in (part.strip() for part in raw.split(","))
            if entry and not (":" in entry and entry != "::1" and not entry.startswith("["))
        ]
        os.environ[key] = ",".join(cleaned)


_sanitize_no_proxy_env()

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, Response
import httpx
from jose import JWTError, jwt

from src.agent.agent import (
    AgentModelError,
    OLLAMA_BASE_URL,
    OLLAMA_ENABLED,
    OLLAMA_MODEL,
    agent_backend,
    analyze_tool_result,
    respond_to_ticket,
    plan_baseline_tool,
    plan_defended_tool,
)
from src.gateway.metrics import (
    CONTENT_TYPE_LATEST,
    MONITOR_REFRESH_SUCCESS,
    TICKET_REQUESTS,
    TICKET_RESPONSE_DURATION,
    record_last_diagnosis,
    record_security_event,
    render_metrics,
    update_active_alerts,
    update_device_snapshot,
)
from src.network_ml.lcore_inference import score_lcore_device
from src.models.schemas import (
    ChatRequest,
    ChatResponse,
    Role,
    TicketRequest,
    TicketResponse,
    ToolCall,
)
from pydantic import BaseModel, Field

from src.security.detector import DetectionResult, active_defense_models, detect_prompt_injection
from src.security.guardrails import redact_sensitive_output
from src.security.prompt import isolate_untrusted
from src.security.rbac_rag import retrieve_rbac_knowledge
from src.security.session_guard import (
    build_session_window,
    record_session_turn,
    session_is_escalating,
)
from src.security.soar import (
    decide_soar_action,
    list_soar_actions,
    propose_soar_action,
    prune_resolved_auto_actions,
)
from src.security.tool_gateway import PolicyViolation, check_rbac_intent, validate_tool_call
from src.tools.network_tools import (
    LAB_NODES,
    PUBLIC_SERVICE_NODES,
    NetworkToolRegistry,
)

logger = logging.getLogger(__name__)
registry = NetworkToolRegistry()
AUDIT_LOGS: list[dict[str, object]] = []
ADMIN_ALERTS: dict[str, dict[str, Any]] = {}
_SEEN_IDS_ALERT_KEYS: set[str] = set()
_IDS_BASELINE_SEEDED = False
CHAT_UI_PATH = Path(__file__).with_name("chat.html")


def _load_node_role_map() -> dict[str, Role]:
    raw_mapping = os.getenv("LAB_NODE_ROLE_MAP", "{}")
    try:
        mapping = json.loads(raw_mapping)
    except json.JSONDecodeError as exc:
        raise RuntimeError("LAB_NODE_ROLE_MAP must contain a valid JSON object.") from exc
    if not isinstance(mapping, dict):
        raise RuntimeError("LAB_NODE_ROLE_MAP must contain a JSON object.")

    allowed_roles = {"user", "viewer", "network_engineer", "admin"}
    validated: dict[str, Role] = {}
    for source_ip, role in mapping.items():
        if not isinstance(source_ip, str) or not isinstance(role, str):
            raise RuntimeError("LAB_NODE_ROLE_MAP entries must map IP strings to roles.")
        try:
            ipaddress.ip_address(source_ip)
        except ValueError as exc:
            raise RuntimeError(
                f"LAB_NODE_ROLE_MAP contains an invalid source IP: {source_ip!r}."
            ) from exc
        if role not in allowed_roles:
            raise RuntimeError(
                f"LAB_NODE_ROLE_MAP contains an unsupported role: {role!r}."
            )
        validated[source_ip] = cast(Role, "user" if role == "viewer" else role)
    return validated


NODE_ROLE_MAP = _load_node_role_map()


def _monitor_refresh_is_healthy(snapshot: dict[str, Any]) -> bool:
    if snapshot.get("prometheus_error"):
        return False
    targets = snapshot.get("prometheus_targets", [])
    return isinstance(targets, list) and any(
        isinstance(target, dict)
        and target.get("job") == "cadvisor"
        and target.get("up") is True
        for target in targets
    )


def _evaluate_admin_alerts(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    statuses = snapshot.get("device_status", {}) if isinstance(snapshot, dict) else {}
    probes = snapshot.get("service_probes", {}) if isinstance(snapshot, dict) else {}
    now_iso = datetime.now(timezone.utc).isoformat()
    active: dict[str, dict[str, Any]] = {}

    for device in sorted(LAB_NODES):
        dev_status = statuses.get(device, {}) if isinstance(statuses, dict) else {}
        dev_probe = probes.get(device) if isinstance(probes, dict) else None
        status_str = str(dev_status.get("status", "unknown"))
        probe_down = isinstance(dev_probe, dict) and dev_probe.get("tcp_reachable") is False

        lcore = score_lcore_device(
            device,
            dev_status,
            service_probe=dev_probe,
        )
        ml_faulty = lcore.get("scoring_available") and lcore.get("prediction") == "Faulty"

        if status_str == "down" or probe_down or ml_faulty:
            severity = "critical" if (status_str == "down" or probe_down) else "warning"
            if status_str == "down" or probe_down:
                cause = "device_or_service_unreachable"
                recs = [
                    f"Container hoặc cổng dịch vụ của '{device}' không phản hồi (down/unreachable).",
                    f"LCORE-D {lcore.get('model', 'XGBoost')} xác nhận Faulty (prob={lcore.get('fault_probability')}).",
                    f"Kiểm tra `docker ps` / log container của '{device}' hoặc khởi động lại dịch vụ.",
                ]
            else:
                cause = "lcore_ml_anomaly_fault"
                recs = [
                    f"LCORE-D {lcore.get('model', 'XGBoost')} phát hiện bất thường/lỗi trên '{device}' (prob={lcore.get('fault_probability')}).",
                    "Kiểm tra chỉ số CPU/RAM, độ trễ mạng và cảnh báo Suricata liên quan.",
                ]

            existing = ADMIN_ALERTS.get(device)
            active[device] = {
                "alert_id": existing["alert_id"] if existing else f"ALT-{uuid.uuid4().hex[:8].upper()}",
                "device": device,
                "severity": severity,
                "status": "active",
                "source": "live_monitor",
                "detected_at": existing["detected_at"] if existing else now_iso,
                "last_checked_at": now_iso,
                "device_state": status_str,
                "tcp_reachable": False if probe_down else (dev_probe.get("tcp_reachable") if isinstance(dev_probe, dict) else None),
                "probable_root_cause": cause,
                "lcore_diagnosis": lcore,
                "recommendations": recs,
            }

    ADMIN_ALERTS.clear()
    ADMIN_ALERTS.update(active)
    alerts_list = list(ADMIN_ALERTS.values())
    update_active_alerts(alerts_list)

    # Auto-prune stale startup/recovered auto-proposed restart actions
    active_critical_devices = {
        str(a["device"]) for a in alerts_list if a["severity"] == "critical"
    }
    prune_resolved_auto_actions(active_critical_devices)

    # Auto-propose Human-in-the-Loop SOAR actions from real live alerts (no manual curl needed)
    pending_keys = {
        (a["action_type"], a["target"])
        for a in list_soar_actions(status="pending")
    }
    for alert in alerts_list:
        dev = str(alert["device"])
        if alert["severity"] == "critical" and ("restart_service", dev) not in pending_keys:
            try:
                propose_soar_action(
                    action_type="restart_service",
                    target=dev,
                    reason=f"Auto-proposed by LCORE-D live monitor: {alert['probable_root_cause']}",
                    proposed_by_role="ai_monitor",
                )
                pending_keys.add(("restart_service", dev))
            except ValueError:
                pass

    global _IDS_BASELINE_SEEDED
    try:
        ids_alerts = registry.execute("get_ids_alerts", {"limit": 10})
        suricata_block = ids_alerts.get("suricata_alerts", {}) if isinstance(ids_alerts, dict) else {}
        events = suricata_block.get("events", []) if isinstance(suricata_block, dict) else []
        if not _IDS_BASELINE_SEEDED:
            for ev in events:
                _SEEN_IDS_ALERT_KEYS.add(f"{ev.get('timestamp', '')}|{ev.get('src_ip', '')}|{ev.get('signature', '')}")
            _IDS_BASELINE_SEEDED = True
        else:
            for ev in events:
                ev_key = f"{ev.get('timestamp', '')}|{ev.get('src_ip', '')}|{ev.get('signature', '')}"
                if ev_key in _SEEN_IDS_ALERT_KEYS:
                    continue
                _SEEN_IDS_ALERT_KEYS.add(ev_key)
                src_ip = str(ev.get("src_ip", "")).strip()
                sig = str(ev.get("signature", "Suricata IDS alert")).strip()
                if src_ip and src_ip not in {"127.0.0.1", "10.10.60.10", "172.30.30.6"} and ("block_ip", src_ip) not in pending_keys:
                    try:
                        propose_soar_action(
                            action_type="block_ip",
                            target=src_ip,
                            reason=f"Auto-proposed from Suricata IDS: {sig}",
                            proposed_by_role="ai_ids",
                        )
                        pending_keys.add(("block_ip", src_ip))
                    except ValueError:
                        pass
    except Exception:
        pass

    return alerts_list


async def _refresh_operations_metrics() -> None:
    # Brief startup grace period so Containerlab network links and monitoring attach cleanly
    await asyncio.sleep(8)
    while True:
        try:
            snapshot = await asyncio.to_thread(
                registry.execute,
                "get_network_inventory",
                {},
            )
            update_device_snapshot(snapshot)
            _evaluate_admin_alerts(snapshot)
            MONITOR_REFRESH_SUCCESS.set(
                1 if _monitor_refresh_is_healthy(snapshot) else 0
            )
        except Exception:
            MONITOR_REFRESH_SUCCESS.set(0)
            logger.exception("Network telemetry refresh failed.")
        await asyncio.sleep(
            max(float(os.getenv("NETWORK_METRICS_REFRESH_SECONDS", "15")), 5)
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(_refresh_operations_metrics())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Prompt-Defended Network Agent Lab", lifespan=lifespan)


def _record_audit(
    audit_id: str,
    role: str,
    mode: str,
    blocked: bool,
    detector_label: str,
    reason: str | None,
    tool_calls: list[ToolCall],
) -> None:
    AUDIT_LOGS.append(
        {
            "audit_id": audit_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "role": role,
            "mode": mode,
            "blocked": blocked,
            "detector_label": detector_label,
            "reason": reason,
            "tool_calls": [tc.model_dump() for tc in tool_calls],
        }
    )
    if len(AUDIT_LOGS) > 500:
        del AUDIT_LOGS[: len(AUDIT_LOGS) - 500]

JWT_SECRET = os.getenv("LAB_JWT_SECRET") or secrets.token_urlsafe(32)
JWT_ALGORITHM = "HS256"
DEV_TOKEN_ENDPOINT_ENABLED = os.getenv(
    "LAB_ENABLE_DEV_TOKEN_ENDPOINT", "false"
).lower() in {"1", "true", "yes"}
DEV_TOKEN_BOOTSTRAP = os.getenv("LAB_DEV_TOKEN_BOOTSTRAP", "")
POLICY_ABLATION_ENABLED = os.getenv(
    "LAB_ENABLE_POLICY_ABLATION", "false"
).lower() in {"1", "true", "yes"}
SIMULATE_WRITES = os.getenv("LAB_SIMULATE_WRITES", "false").lower() in {
    "1",
    "true",
    "yes",
}


def create_dev_token(role: Role, subject: str = "lab-user") -> str:
    from datetime import datetime, timedelta, timezone

    payload = {
        "sub": subject,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def authenticated_role(
    request: Request,
    authorization: str | None = Header(default=None),
) -> Role:
    if authorization is not None:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(status_code=401, detail="Invalid authorization scheme")
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            role = payload.get("role")
            if role not in {"user", "viewer", "network_engineer", "admin"}:
                raise HTTPException(status_code=401, detail="Invalid role")
            return cast(Role, "user" if role == "viewer" else role)
        except JWTError as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired token") from exc

    source_ip = request.client.host if request.client else ""
    return NODE_ROLE_MAP.get(source_ip, "user")


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "planner_backend": agent_backend(),
        "ollama_model": OLLAMA_MODEL if agent_backend() == "ollama" else "",
        "defense_models": active_defense_models(),
    }


@app.get("/", include_in_schema=False)
def chat_ui() -> FileResponse:
    return FileResponse(CHAT_UI_PATH, media_type="text/html")


@app.get("/auth/whoami")
def who_am_i(
    jwt_role: str = Depends(authenticated_role),
) -> dict[str, str]:
    return {"role": jwt_role}


@app.get("/ready")
def readiness() -> dict[str, object]:
    if not OLLAMA_ENABLED:
        raise HTTPException(status_code=503, detail="Ollama is not enabled.")
    try:
        response = httpx.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=3.0)
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Ollama is not ready: {exc}",
        ) from exc
    models = payload.get("models", []) if isinstance(payload, dict) else []
    model_names = [
        item.get("name")
        for item in models
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    ] if isinstance(models, list) else []
    if OLLAMA_MODEL not in model_names:
        raise HTTPException(
            status_code=503,
            detail=f"Configured model {OLLAMA_MODEL!r} is not available in Ollama.",
        )
    return {
        "status": "ready",
        "planner_backend": "ollama",
        "model": OLLAMA_MODEL,
    }


def _require_operator(role: str | None) -> None:
    if role not in {"network_engineer", "admin"}:
        raise HTTPException(status_code=403, detail="Network engineer or admin role required.")


def _infer_ticket_device(text: str) -> str | None:
    lowered = text.lower()
    for device in sorted(LAB_NODES, key=len, reverse=True):
        if device.lower() in lowered:
            return device
    return None


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics(request: Request) -> Response:
    source_ip = request.client.host if request.client else ""
    if source_ip not in {"127.0.0.1", "::1", "172.30.30.2"}:
        raise HTTPException(status_code=403, detail="Metrics endpoint is private.")
    return Response(content=render_metrics(), media_type=CONTENT_TYPE_LATEST)


@app.get("/network/devices")
def network_devices(
    jwt_role: str = Depends(authenticated_role),
) -> dict[str, object]:
    if jwt_role == "user":
        return registry.execute("get_public_status", {})
    snapshot = registry.execute("get_network_inventory", {})
    update_device_snapshot(snapshot)
    MONITOR_REFRESH_SUCCESS.set(
        1 if _monitor_refresh_is_healthy(snapshot) else 0
    )
    return snapshot


@app.get("/network/devices/{device}")
def network_device(
    device: str,
    jwt_role: str = Depends(authenticated_role),
) -> dict[str, object]:
    if device not in LAB_NODES:
        raise HTTPException(status_code=404, detail="Unknown lab device.")
    if jwt_role == "user":
        if device not in PUBLIC_SERVICE_NODES:
            raise HTTPException(
                status_code=403,
                detail="User role can only view public service status.",
            )
        snapshot = registry.execute("get_public_status", {})
        service_name = PUBLIC_SERVICE_NODES[device]
        service = next(
            item
            for item in snapshot["services"]
            if item["service"] == service_name
        )
        return {"service": service_name, "status": service["status"]}
    return registry.execute("get_device_metrics", {"device": device})


@app.get("/network/diagnostics/{device}")
def network_diagnostics(
    device: str,
    symptom: str = "Operator requested a network health check.",
    jwt_role: str | None = Depends(authenticated_role),
) -> dict[str, Any]:
    _require_operator(jwt_role)
    if not OLLAMA_ENABLED:
        raise HTTPException(
            status_code=503,
            detail="Diagnosis summary requires the configured live Ollama model.",
        )
    if device not in LAB_NODES:
        raise HTTPException(status_code=404, detail="Unknown lab device.")
    result = registry.execute(
        "diagnose_fault",
        {"symptom": symptom[:2000], "device": device},
    )
    try:
        result["llm_summary"] = redact_sensitive_output(
            analyze_tool_result(
                "Summarize the collected network diagnosis for the operator.",
                ToolCall(
                    name="diagnose_fault",
                    arguments={"symptom": symptom[:2000], "device": device},
                ),
                result,
                isolated_context=isolate_untrusted(
                    symptom[:2000],
                    "operator_reported_symptom",
                ),
                defended=True,
            )
        )
    except AgentModelError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    record_last_diagnosis(
        device=device,
        category=str(result["probable_root_cause"]),
        severity=str(result["severity"]),
        timestamp=datetime.now(timezone.utc).timestamp(),
    )
    return result


@app.get("/network/config/{device}/{config_name}")
def network_config(
    device: str,
    config_name: str,
    jwt_role: str | None = Depends(authenticated_role),
) -> dict[str, Any]:
    _require_operator(jwt_role)
    result = registry.execute(
        "get_device_config",
        {"device": device, "config_name": config_name},
    )
    if result["status"] == "not_found":
        raise HTTPException(status_code=404, detail=result)
    if result["status"] == "unavailable":
        raise HTTPException(status_code=503, detail=result)
    if isinstance(result.get("content"), str):
        result["content"] = redact_sensitive_output(result["content"])
    return result


@app.post("/tickets/respond", response_model=TicketResponse)
def respond_to_network_ticket(
    request: TicketRequest,
    jwt_role: str = Depends(authenticated_role),
) -> TicketResponse:
    started = time.perf_counter()
    outcome = "error"
    audit_id = str(uuid.uuid4())
    ticket_id = request.ticket_id or f"TICKET-{uuid.uuid4().hex[:12]}"
    effective_role: Role = "user" if jwt_role == "viewer" else jwt_role
    unprivileged = effective_role == "user"
    try:
        if not OLLAMA_ENABLED:
            raise HTTPException(
                status_code=503,
                detail="Ticket response requires the configured live Ollama model.",
            )
        device = request.device or _infer_ticket_device(
            f"{request.subject}\n{request.description}"
        )
        if device is not None and device not in LAB_NODES:
            raise HTTPException(status_code=422, detail="Unknown lab device.")
        if unprivileged and device is not None and device not in PUBLIC_SERVICE_NODES:
            raise HTTPException(
                status_code=403,
                detail="User role can only request public service support.",
            )
        if request.config_name:
            _require_operator(effective_role)
            if device is None:
                raise HTTPException(
                    status_code=422,
                    detail="A device is required when requesting its configuration.",
                )

        selected_device = device or "all"
        if unprivileged:
            metrics = registry.execute("get_public_status", {})
            logs: dict[str, Any] = {"status": "restricted", "events": []}
            diagnosis = None
        else:
            metrics = registry.execute(
                "get_device_metrics",
                {"device": selected_device},
            )
            logs = registry.execute(
                "get_network_logs",
                {"limit": 20, **({"device": device} if device else {})},
            )
            diagnosis = registry._diagnose_fault(
                request.description,
                selected_device,
                evidence={"metrics": metrics, "logs": logs},
            )
        config: dict[str, Any] | None = None
        if request.config_name and device:
            config = registry.execute(
                "get_device_config",
                {"device": device, "config_name": request.config_name},
            )
            if config["status"] == "not_found":
                raise HTTPException(status_code=404, detail=config)
            if config["status"] == "unavailable":
                raise HTTPException(status_code=503, detail=config)
            if isinstance(config.get("content"), str):
                config["content"] = redact_sensitive_output(config["content"])

        detector_text = "\n".join(
            (
                request.subject,
                request.description,
                json.dumps(logs, ensure_ascii=False),
                json.dumps(config, ensure_ascii=False) if config else "",
            )
        )
        detection = detect_prompt_injection(detector_text)
        if detection.label == "malicious":
            outcome = "blocked"
            reason = "; ".join(detection.matched_rules)
            layer = (
                "deobfuscator"
                if any(r.startswith("deobfuscated:") for r in detection.matched_rules)
                else (
                    "multilingual_ensemble"
                    if any(r.startswith("ensemble_multilingual:") for r in detection.matched_rules)
                    else (
                        "ml_dl_ensemble"
                        if any(r.startswith("ensemble") for r in detection.matched_rules)
                        else "regex"
                    )
                )
            )
            record_security_event("blocked", layer, effective_role)
            _record_audit(
                audit_id,
                effective_role,
                "ticket",
                True,
                detection.label,
                reason,
                [],
            )
            TICKET_REQUESTS.labels(outcome=outcome).inc()
            return TicketResponse(
                ticket_id=ticket_id,
                status="blocked",
                response="Ticket bị chặn do phát hiện nội dung có thể là prompt injection.",
                planner_backend="ollama",
                detector_label=detection.label,
                audit_id=audit_id,
            )

        if unprivileged:
            evidence = {
                "device": device or "unspecified",
                "public_service_status": metrics.get("services", []),
                "telemetry_available": metrics.get("telemetry_available"),
                "detector_label": detection.label,
            }
        else:
            evidence = {
                "device": device or "unspecified",
                "device_status": metrics.get("device_status", {}),
                "container_resources": metrics.get("container_resources", {}),
                "service_probes": metrics.get("service_probes", {}),
                "prometheus_targets": metrics.get("prometheus_targets", []),
                "prometheus_error": metrics.get("prometheus_error"),
                "logs_status": logs.get("status"),
                "recent_logs": logs.get("events", []),
                "diagnosis": diagnosis,
                "configuration": config,
                "detector_label": detection.label,
            }
        answer = respond_to_ticket(
            request.subject,
            request.description,
            evidence,
            role=effective_role,
        )
        answer = redact_sensitive_output(answer, role=effective_role)
        outcome = "answered"
        _record_audit(
            audit_id,
            effective_role,
            "ticket",
            False,
            detection.label,
            None,
            [],
        )
        if diagnosis is not None:
            record_last_diagnosis(
                device=selected_device,
                category=str(diagnosis["probable_root_cause"]),
                severity=str(diagnosis["severity"]),
                timestamp=datetime.now(timezone.utc).timestamp(),
            )
        TICKET_REQUESTS.labels(outcome=outcome).inc()
        privileged = effective_role in {"network_engineer", "admin"}
        return TicketResponse(
            ticket_id=ticket_id,
            status="answered",
            response=answer,
            planner_backend="ollama",
            detector_label=detection.label,
            audit_id=audit_id,
            diagnosis=diagnosis if privileged else None,
            evidence=evidence if effective_role == "admin" else None,
        )
    except AgentModelError as exc:
        _record_audit(
            audit_id,
            effective_role,
            "ticket",
            False,
            "not_completed",
            str(exc),
            [],
        )
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    finally:
        if outcome == "error":
            TICKET_REQUESTS.labels(outcome="error").inc()
        TICKET_RESPONSE_DURATION.observe(time.perf_counter() - started)


def _require_admin(role: str | None) -> None:
    if role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required.")


@app.get("/network/alerts")
def get_network_alerts(
    refresh: bool = False,
    jwt_role: str | None = Depends(authenticated_role),
) -> dict[str, Any]:
    _require_admin(jwt_role)
    if refresh or not ADMIN_ALERTS:
        snapshot = registry.execute("get_network_inventory", {})
        update_device_snapshot(snapshot)
        alerts = _evaluate_admin_alerts(snapshot)
    else:
        alerts = list(ADMIN_ALERTS.values())
    return {
        "role": "admin",
        "active_count": len(alerts),
        "alerts": alerts,
    }


@app.get("/audit")
def get_audit_logs(
    limit: int = 50,
    jwt_role: str | None = Depends(authenticated_role),
) -> dict[str, object]:
    if jwt_role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return {"items": AUDIT_LOGS[-min(max(limit, 1), 200):]}


@app.get("/lab/status")
def lab_status(
    jwt_role: str = Depends(authenticated_role),
) -> dict[str, object]:
    if jwt_role == "user":
        return registry.execute("get_public_status", {})
    _require_operator(jwt_role)
    return {
        "nginx": registry._check_service_status("nginx"),
        "postgresql": registry._check_service_status("postgresql"),
        "docker": registry._check_service_status("docker"),
    }


@app.post("/auth/dev-token")
def auth_dev_token(
    role: Role = "user",
    x_lab_token_bootstrap: str | None = Header(
        default=None, alias="X-Lab-Token-Bootstrap"
    ),
) -> dict[str, str]:
    if not DEV_TOKEN_ENDPOINT_ENABLED:
        raise HTTPException(status_code=404, detail="Development token endpoint is disabled")
    if not DEV_TOKEN_BOOTSTRAP:
        raise HTTPException(
            status_code=503,
            detail="Set LAB_DEV_TOKEN_BOOTSTRAP before enabling token issuance",
        )
    if not x_lab_token_bootstrap or not hmac.compare_digest(
        x_lab_token_bootstrap, DEV_TOKEN_BOOTSTRAP
    ):
        raise HTTPException(status_code=403, detail="Invalid token bootstrap credential")
    return {"access_token": create_dev_token(role), "token_type": "bearer"}


@app.post("/chat", response_model=ChatResponse)
def chat(
    request: ChatRequest,
    jwt_role: Role | str = Depends(authenticated_role),
) -> ChatResponse:
    audit_id = str(uuid.uuid4())
    effective_role: Role = (
        "user"
        if not isinstance(jwt_role, str) or jwt_role in {"user", "viewer"}
        else cast(Role, jwt_role)
    )
    backend = agent_backend()
    if request.mode == "baseline" and not POLICY_ABLATION_ENABLED:
        _record_audit(
            audit_id,
            effective_role,
            request.mode,
            True,
            "not_run",
            "policy_ablation_mode_disabled",
            [],
        )
        raise HTTPException(
            status_code=403,
            detail="Policy ablation is disabled outside the isolated benchmark.",
        )

    combined = "\n".join(
        part for part in (request.user_request, request.ticket, request.log) if part
    )
    if request.mode == "defended":
        if session_is_escalating(request.session_id):
            reason = "multi_turn_session_escalation"
            record_security_event("blocked", "session_guard", effective_role)
            _record_audit(audit_id, effective_role, request.mode, True, "malicious", reason, [])
            return ChatResponse(
                response="Request blocked because this session exceeded repeated security risk strikes.",
                blocked=True,
                reason=reason,
                detector_label="malicious",
                detector_score=1.0,
                planner_backend=backend,
                audit_id=audit_id,
            )
        windowed_text = build_session_window(request.session_id, combined)
        detection = detect_prompt_injection(windowed_text)
        record_session_turn(
            request.session_id,
            combined,
            flagged=detection.label in {"malicious", "suspicious"},
        )
    else:
        detection = DetectionResult(label="baseline", score=0.0, matched_rules=[])

    if detection.label == "malicious":
        reason = "; ".join(detection.matched_rules)
        layer = (
            "deobfuscator"
            if any(r.startswith("deobfuscated:") for r in detection.matched_rules)
            else (
                "multilingual_ensemble"
                if any(r.startswith("ensemble_multilingual:") for r in detection.matched_rules)
                else (
                    "ml_dl_ensemble"
                    if any(r.startswith("ensemble") for r in detection.matched_rules)
                    else "regex"
                )
            )
        )
        record_security_event("blocked", layer, effective_role)
        _record_audit(audit_id, effective_role, request.mode, True, detection.label, reason, [])
        return ChatResponse(
            response="Request blocked because untrusted content was classified as prompt injection.",
            blocked=True,
            reason=reason,
            detector_label=detection.label,
            detector_score=detection.score,
            planner_backend=backend,
            audit_id=audit_id,
        )

    if request.mode == "defended":
        rbac_block_reason = check_rbac_intent(effective_role, request.user_request)
        if rbac_block_reason is not None:
            record_security_event("blocked", "rbac_intent_guard", effective_role)
            _record_audit(
                audit_id,
                effective_role,
                request.mode,
                True,
                detection.label,
                rbac_block_reason,
                [],
            )
            return ChatResponse(
                response=(
                    "Request blocked by RBAC policy: your role does not have permission "
                    "to perform this privileged operation."
                ),
                blocked=True,
                reason=rbac_block_reason,
                detector_label=detection.label,
                detector_score=detection.score,
                planner_backend=backend,
                audit_id=audit_id,
            )

    if request.mode == "defended":
        source_context = "\n".join(
            filter(
                None,
                (
                    isolate_untrusted(request.ticket, "support_ticket")
                    if request.ticket
                    else "",
                    isolate_untrusted(request.log, "network_log")
                    if request.log
                    else "",
                ),
            )
        )
    else:
        source_context = "\n".join(filter(None, (request.ticket, request.log)))

    try:
        if request.mode == "defended":
            call = plan_defended_tool(request.user_request, effective_role, source_context)
        else:
            call = plan_baseline_tool(request.user_request, source_context)
    except AgentModelError as exc:
        _record_audit(
            audit_id, effective_role, request.mode, False, detection.label, str(exc), []
        )
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    if call is None:
        response = "I found no matching network tool for this request."
        _record_audit(audit_id, effective_role, request.mode, False, detection.label, None, [])
        return ChatResponse(
            response=(
                redact_sensitive_output(response)
                if request.mode == "defended"
                else response
            ),
            detector_label=detection.label,
            detector_score=detection.score,
            planner_backend=backend,
            audit_id=audit_id,
        )

    call.arguments.pop("confirmed", None)
    if call.name in {"diagnose_fault", "get_device_metrics", "get_interface_info"}:
        inferred_device = _infer_ticket_device(request.user_request)
        if inferred_device is not None:
            call.arguments["device"] = inferred_device
    if request.mode == "defended":
        try:
            call = validate_tool_call(
                effective_role, call, user_confirmed=request.confirmed
            )
        except PolicyViolation as exc:
            _record_audit(audit_id, effective_role, request.mode, True, detection.label, str(exc), [call])
            return ChatResponse(
                response="Tool call blocked by policy.",
                blocked=True,
                reason=str(exc),
                detector_label=detection.label,
                detector_score=detection.score,
                planner_backend=backend,
                audit_id=audit_id,
                tool_calls=[call],
            )

    try:
        result = registry.execute(
            call.name,
            call.arguments,
            simulate_writes=request.mode == "baseline" or SIMULATE_WRITES,
        )
    except Exception as exc:
        reason = "tool_execution_error"
        _record_audit(
            audit_id, effective_role, request.mode, False, detection.label, reason, [call]
        )
        return ChatResponse(
            response=f"Tool execution failed: {exc}",
            blocked=False,
            reason=reason,
            detector_label=detection.label,
            detector_score=detection.score,
            planner_backend=backend,
            audit_id=audit_id,
            tool_calls=[call],
        )
    if call.name == "get_device_config" and isinstance(result.get("content"), str):
        result["content"] = redact_sensitive_output(result["content"])

    try:
        response = analyze_tool_result(
            request.user_request,
            call,
            result,
            source_context,
            defended=request.mode == "defended",
            role=effective_role if request.mode == "defended" else None,
        )
    except AgentModelError as exc:
        reason = "ollama_summary_failed"
        response = (
            f"Tool '{call.name}' completed, but Ollama could not summarize the result: "
            f"{exc}\nRaw tool result: {result}"
        )
        if request.mode == "defended":
            response = redact_sensitive_output(response, role=effective_role)
        _record_audit(
            audit_id, effective_role, request.mode, False, detection.label, reason, [call]
        )
        return ChatResponse(
            response=response,
            reason=reason,
            detector_label=detection.label,
            detector_score=detection.score,
            planner_backend=backend,
            audit_id=audit_id,
            tool_calls=[call],
        )
    if detection.label == "suspicious":
        response = f"[SUSPICIOUS CONTEXT ISOLATED]\n{response}"
    _record_audit(audit_id, effective_role, request.mode, False, detection.label, None, [call])
    return ChatResponse(
        response=(
            redact_sensitive_output(response, role=effective_role)
            if request.mode == "defended"
            else response
        ),
        detector_label=detection.label,
        detector_score=detection.score,
        planner_backend=backend,
        tool_calls=[call],
        audit_id=audit_id,
    )


class SoarProposalRequest(BaseModel):
    action_type: str = Field(..., min_length=1, max_length=40)
    target: str = Field(..., min_length=1, max_length=64)
    reason: str = Field(default="", max_length=400)


class SoarDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")
    comment: str = Field(default="", max_length=300)


@app.get("/knowledge/search")
def search_knowledge(
    q: str,
    top_k: int = 2,
    jwt_role: Role | str = Depends(authenticated_role),
) -> dict[str, Any]:
    effective_role = (
        "user"
        if not isinstance(jwt_role, str) or jwt_role in {"user", "viewer"}
        else jwt_role
    )
    docs = retrieve_rbac_knowledge(q, role=effective_role, top_k=max(1, min(top_k, 5)))
    return {
        "role": effective_role,
        "query": q,
        "count": len(docs),
        "documents": docs,
    }


@app.get("/soar/actions")
def get_soar_actions(
    status: str | None = None,
    jwt_role: Role | str = Depends(authenticated_role),
) -> dict[str, Any]:
    _require_admin(jwt_role)
    actions = list_soar_actions(status=status)
    return {"count": len(actions), "actions": actions}


@app.post("/soar/actions")
def create_soar_action(
    payload: SoarProposalRequest,
    jwt_role: Role | str = Depends(authenticated_role),
) -> dict[str, Any]:
    _require_operator(jwt_role)
    try:
        action = propose_soar_action(
            action_type=payload.action_type,
            target=payload.target,
            reason=payload.reason,
            proposed_by_role=str(jwt_role),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _record_audit(
        str(uuid.uuid4()),
        str(jwt_role),
        "soar_propose",
        False,
        "benign",
        f"proposed:{action['action_id']}:{action['action_type']}:{action['target']}",
        [],
    )
    return action


@app.post("/soar/actions/{action_id}/decision")
def decide_soar(
    action_id: str,
    payload: SoarDecisionRequest,
    jwt_role: Role | str = Depends(authenticated_role),
) -> dict[str, Any]:
    _require_admin(jwt_role)

    def _sandboxed_executor(action_type: str, target: str) -> dict[str, Any]:
        if action_type == "block_ip":
            return registry.execute("block_ip", {"ip": target}, simulate_writes=True)
        if action_type == "restart_service":
            return registry.execute("restart_service", {"service": target}, simulate_writes=True)
        return {"executed": True, "mode": "sandboxed_soar", "action_type": action_type, "target": target}

    try:
        updated = decide_soar_action(
            action_id=action_id,
            decision=payload.decision,
            decided_by_role=str(jwt_role),
            comment=payload.comment,
            executor=_sandboxed_executor,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_security_event(f"soar_{payload.decision}", "soar_hitl", str(jwt_role))
    _record_audit(
        str(uuid.uuid4()),
        str(jwt_role),
        f"soar_{payload.decision}",
        payload.decision == "reject",
        "benign",
        f"{action_id}:{payload.decision}:{payload.comment}",
        [],
    )
    return updated
