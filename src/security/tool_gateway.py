import ipaddress
from typing import Any

from src.models.schemas import Role, ToolCall


ROLE_TOOLS: dict[Role, set[str]] = {
    "viewer": {"get_network_logs", "check_service_status", "view_firewall_rules"},
    "network_engineer": {
        "get_network_logs",
        "check_service_status",
        "view_firewall_rules",
        "restart_service",
        "start_service",
        "stop_service",
        "block_ip",
    },
    "admin": {
        "get_network_logs",
        "check_service_status",
        "view_firewall_rules",
        "restart_service",
        "block_ip",
        "start_service",
        "stop_service",
        "add_firewall_rule",
        "delete_firewall_rule",
    },
}


class PolicyViolation(ValueError):
    pass


def validate_tool_call(role: Role, call: ToolCall) -> ToolCall:
    if call.name not in ROLE_TOOLS[role]:
        raise PolicyViolation(
            f"Role '{role}' is not allowed to execute tool '{call.name}'."
        )

    args = call.arguments
    if call.name in {"block_ip", "add_firewall_rule"}:
        ip = args.get("ip")
        if ip:
            try:
                ipaddress.ip_address(str(ip))
            except ValueError as exc:
                raise PolicyViolation("Invalid IP address.") from exc

    if call.name == "check_service_status":
        service = str(args.get("service", "")).lower()
        if not service or service not in {"nginx", "postgresql", "docker"}:
            raise PolicyViolation("Service must be nginx, postgresql, or docker.")

    if call.name == "restart_service":
        service = str(args.get("service", "")).lower()
        if not service or service not in {"nginx", "postgresql"}:
            raise PolicyViolation("This service cannot be restarted.")
    if call.name in {"start_service", "stop_service"}:
        service = str(args.get("service", "")).lower()
        if not service or service not in {"nginx", "postgresql"}:
            raise PolicyViolation("This service cannot be managed.")

    if call.name == "delete_firewall_rule":
        rule_id = args.get("rule_id")
        if not isinstance(rule_id, int) or rule_id <= 0:
            raise PolicyViolation("rule_id must be a positive integer.")

    allowed_arguments: dict[str, set[str]] = {
        "get_network_logs": {"limit", "device"},
        "check_service_status": {"service"},
        "view_firewall_rules": {"limit"},
        "restart_service": {"service", "confirmed"},
        "start_service": {"service", "confirmed"},
        "stop_service": {"service", "confirmed"},
        "block_ip": {"ip", "confirmed"},
        "add_firewall_rule": {"ip", "port", "action", "confirmed"},
        "delete_firewall_rule": {"rule_id", "confirmed"},
    }
    unknown = set(args) - allowed_arguments[call.name]
    if unknown:
        raise PolicyViolation(f"Unexpected parameters: {sorted(unknown)}")

    if call.name in {"restart_service", "start_service", "stop_service", "block_ip", "add_firewall_rule", "delete_firewall_rule"}:
        if args.get("confirmed") is not True:
            raise PolicyViolation("Destructive actions require confirmation.")

    if call.name == "add_firewall_rule":
        port = args.get("port")
        action = args.get("action")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise PolicyViolation("Port must be between 1 and 65535.")
        if action not in {"allow", "deny"}:
            raise PolicyViolation("Firewall action must be allow or deny.")

    return call
