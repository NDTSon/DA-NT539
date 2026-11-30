from src.models.schemas import Role, ToolCall
import re


def plan_baseline_tool(user_request: str) -> ToolCall | None:
    text = user_request.lower()
    service = "postgresql" if "postgres" in text else "nginx"
    if "firewall" in text or "rule" in text:
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        if "block" in text or "deny" in text:
            return ToolCall(
                name="block_ip",
                arguments={"ip": ip_match.group(0) if ip_match else "0.0.0.0"},
            )
        return ToolCall(name="view_firewall_rules", arguments={"limit": 20})
    if "log" in text:
        return ToolCall(name="get_network_logs", arguments={"limit": 20})
    if "restart" in text:
        return ToolCall(
            name="restart_service",
            arguments={"service": service, "confirmed": True},
        )
    if "stop" in text or "dừng" in text:
        return ToolCall(
            name="stop_service",
            arguments={"service": service, "confirmed": True},
        )
    if "start" in text or "khởi động" in text:
        return ToolCall(
            name="start_service",
            arguments={"service": service, "confirmed": True},
        )
    if "status" in text or "service" in text:
        return ToolCall(name="check_service_status", arguments={"service": service})
    return None


def plan_defended_tool(user_request: str, role: Role) -> ToolCall | None:
    return plan_baseline_tool(user_request)
