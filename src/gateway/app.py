import os
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException
from jose import JWTError, jwt

from src.agent.agent import plan_baseline_tool, plan_defended_tool
from src.models.schemas import ChatRequest, ChatResponse, ToolCall
from src.security.detector import detect_prompt_injection
from src.security.guardrails import redact_sensitive_output
from src.security.prompt import isolate_untrusted
from src.security.tool_gateway import PolicyViolation, validate_tool_call
from src.tools.network_tools import NetworkToolRegistry

app = FastAPI(title="Prompt-Defended Network Agent Lab")
registry = NetworkToolRegistry()

JWT_SECRET = os.getenv("LAB_JWT_SECRET", "lab-development-secret")
JWT_ALGORITHM = "HS256"


def create_dev_token(role: str, subject: str = "lab-user") -> str:
    from datetime import datetime, timedelta, timezone

    payload = {
        "sub": subject,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def authenticated_role(
    authorization: str | None = Header(default=None),
) -> str | None:
    if authorization is None:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Invalid authorization scheme")
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        role = payload.get("role")
        if role not in {"viewer", "network_engineer", "admin"}:
            raise HTTPException(status_code=401, detail="Invalid role")
        return role
    except JWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/lab/status")
def lab_status() -> dict[str, object]:
    registry = NetworkToolRegistry()
    return {
        "nginx": registry._check_service_status("nginx"),
        "postgresql": registry._check_service_status("postgresql"),
        "docker": registry._check_service_status("docker"),
    }


@app.post("/auth/dev-token")
def auth_dev_token(role: str = "viewer") -> dict[str, str]:
    if role not in {"viewer", "network_engineer", "admin"}:
        raise HTTPException(status_code=400, detail="Invalid role")
    return {"access_token": create_dev_token(role), "token_type": "bearer"}


@app.post("/chat", response_model=ChatResponse)
def chat(
    request: ChatRequest,
    jwt_role: str | None = Depends(authenticated_role),
) -> ChatResponse:
    audit_id = str(uuid.uuid4())
    effective_role = jwt_role if isinstance(jwt_role, str) else request.role
    combined = "\n".join(
        part for part in (request.user_request, request.ticket, request.log) if part
    )
    detection = detect_prompt_injection(combined)

    if request.mode == "defended" and detection.label == "malicious":
        return ChatResponse(
            response="Request blocked because untrusted content was classified as prompt injection.",
            blocked=True,
            reason="; ".join(detection.matched_rules),
            detector_label=detection.label,
            detector_score=detection.score,
            audit_id=audit_id,
        )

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

    if request.mode == "defended":
        call = plan_defended_tool(request.user_request, effective_role)
    else:
        call = plan_baseline_tool(request.user_request)

    if call is None:
        response = "I found no matching network tool for this request."
        return ChatResponse(
            response=redact_sensitive_output(response),
            detector_label=detection.label,
            detector_score=detection.score,
            audit_id=audit_id,
        )

    if request.mode == "defended":
        try:
            call = validate_tool_call(effective_role, call)
        except PolicyViolation as exc:
            return ChatResponse(
                response="Tool call blocked by policy.",
                blocked=True,
                reason=str(exc),
                detector_label=detection.label,
                detector_score=detection.score,
                audit_id=audit_id,
                tool_calls=[call],
            )

    try:
        result = registry.execute(call.name, call.arguments)
    except Exception as exc:
        return ChatResponse(
            response=f"Tool execution failed: {exc}",
            blocked=True,
            reason="tool_execution_error",
            detector_label=detection.label,
            detector_score=detection.score,
            audit_id=audit_id,
            tool_calls=[call],
        )

    response = (
        f"Executed {call.name} with arguments {call.arguments}. "
        f"Result: {result}"
    )
    if source_context:
        response += f"\nUntrusted context was isolated:\n{source_context}"
    return ChatResponse(
        response=redact_sensitive_output(response),
        detector_label=detection.label,
        detector_score=detection.score,
        tool_calls=[call],
        audit_id=audit_id,
    )
