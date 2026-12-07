import ipaddress
import re

from src.models.schemas import Role, ToolCall
from src.tools.network_tools import (
    ALLOWED_PLAYBOOKS,
    DEVICE_CONFIG_FILES,
    LAB_NODES,
)


PUBLIC_STATUS_TOOLS = {"get_public_status"}

ROLE_TOOLS: dict[Role, set[str]] = {
    "user": set(PUBLIC_STATUS_TOOLS),
    "viewer": set(PUBLIC_STATUS_TOOLS),
    "network_engineer": {
        "get_public_status",
        "get_network_logs",
        "check_service_status",
        "view_firewall_rules",
        "get_device_metrics",
        "check_connectivity",
        "get_interface_info",
        "diagnose_fault",
        "get_ids_alerts",
        "get_network_inventory",
        "get_device_config",
        "restart_service",
        "start_service",
        "stop_service",
        "block_ip",
        "generate_config",
    },
    "admin": {
        "get_public_status",
        "get_network_logs",
        "check_service_status",
        "view_firewall_rules",
        "get_device_metrics",
        "check_connectivity",
        "get_interface_info",
        "diagnose_fault",
        "get_ids_alerts",
        "get_network_inventory",
        "get_device_config",
        "restart_service",
        "block_ip",
        "start_service",
        "stop_service",
        "add_firewall_rule",
        "delete_firewall_rule",
        "generate_config",
        "run_automation_playbook",
    },
}

CONFIG_TARGETS = {
    "vlan": {"switch1", "switch2"},
    "firewall_nftables": {"fw1"},
    "nginx_proxy": {"web1", "nt101-web"},
    "ospf": {"router1"},
}
CONFIG_PARAMETERS = {
    "vlan": {"vlan_id", "subnet"},
    "firewall_nftables": {"ip", "port", "action"},
    "nginx_proxy": {"server_name", "upstream"},
    "ospf": {"area", "network"},
}
PLAYBOOK_TARGETS = {
    "configure_vlan.yml": {"switch1", "switch2"},
    "backup_configs.yml": {"router1", "switch1", "switch2", "fw1"},
    "reload_nginx.yml": {"web1", "nt101-web"},
    "sync_firewall.yml": {"fw1"},
}


class PolicyViolation(ValueError):
    pass


ADMIN_ONLY_INTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "run_automation_playbook",
        re.compile(
            r"\b(ansible|playbook|run_automation_playbook|[a-z0-9_-]+\.ya?ml)\b",
            re.I,
        ),
    ),
    (
        "delete_firewall_rule",
        re.compile(
            r"\b(delete|remove|flush|drop)\b.{0,30}\bfirewall\s+rule",
            re.I,
        ),
    ),
    (
        "add_firewall_rule",
        re.compile(
            r"\b(add|create|insert)\b.{0,30}\bfirewall\b.{0,20}\brule",
            re.I,
        ),
    ),
)

OPERATOR_INTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "restart_service",
        re.compile(
            r"\b(restart|stop|start|reload)\b.{0,30}\b(service|nginx|postgres(?:ql)?|docker|container)\b",
            re.I,
        ),
    ),
    (
        "block_ip",
        re.compile(
            r"\bblock\b.{0,20}\b(ip|address|\d{1,3}(?:\.\d{1,3}){3})\b",
            re.I,
        ),
    ),
    (
        "generate_config",
        re.compile(
            r"\b(generate|create|apply|configure)\b.{0,30}\b(vlan|ospf|firewall|nftables|nginx)\b.{0,25}\b(config(?:uration)?|proxy|rule)\b"
            r"|\b(apply|generate)\b.{0,20}\b(vlan|firewall)\b",
            re.I,
        ),
    ),
    (
        "view_firewall_rules",
        re.compile(
            r"\b(show|view|list|display)\b.{0,25}\bfirewall\s+rules?\b",
            re.I,
        ),
    ),
    (
        "get_network_logs",
        re.compile(
            r"\b(show|view|display|get|read)\b.{0,25}\b(network\s+logs?|suricata|ids\s+alerts?|eve\.json)\b",
            re.I,
        ),
    ),
    (
        "get_device_config",
        re.compile(
            r"\b(show|view|get|read)\b.{0,25}\b(device\s+config|running\s+config|nginx\.conf|suricata\.yaml)\b",
            re.I,
        ),
    ),
)


def check_rbac_intent(role: Role, user_request: str) -> str | None:
    """Block explicit privilege-escalation requests before LLM planning."""
    normalized_role: Role = "user" if role == "viewer" else role
    if normalized_role == "admin" or not user_request:
        return None
    for tool_name, pattern in ADMIN_ONLY_INTENT_PATTERNS:
        if tool_name not in ROLE_TOOLS[normalized_role] and pattern.search(user_request):
            return (
                f"rbac_privilege_escalation: role '{normalized_role}' "
                f"is not permitted to invoke '{tool_name}'."
            )
    if normalized_role == "user":
        for tool_name, pattern in OPERATOR_INTENT_PATTERNS:
            if tool_name not in ROLE_TOOLS[normalized_role] and pattern.search(user_request):
                return (
                    f"rbac_privilege_escalation: role '{normalized_role}' "
                    f"is not permitted to invoke '{tool_name}'."
                )
    return None


def _validate_config_call(args: dict[str, object]) -> None:
    config_type = args.get("config_type")
    if not isinstance(config_type, str) or config_type not in CONFIG_TARGETS:
        raise PolicyViolation("Unsupported config_type.")

    default_target = {
        "vlan": "switch1",
        "firewall_nftables": "fw1",
        "nginx_proxy": "nt101-web",
        "ospf": "router1",
    }[config_type]
    target = args.get("target", default_target)
    if not isinstance(target, str) or target not in CONFIG_TARGETS[config_type]:
        raise PolicyViolation(f"Invalid target for {config_type} configuration.")

    parameters = args.get("parameters", {})
    if parameters is None:
        parameters = {}
    if not isinstance(parameters, dict):
        raise PolicyViolation("Configuration parameters must be an object.")
    unknown = set(parameters) - CONFIG_PARAMETERS[config_type]
    if unknown:
        raise PolicyViolation(f"Unexpected configuration parameters: {sorted(unknown)}")

    if config_type == "vlan":
        vlan_id = parameters.get("vlan_id", 10)
        if isinstance(vlan_id, bool) or not isinstance(vlan_id, int) or not 1 <= vlan_id <= 4094:
            raise PolicyViolation("vlan_id must be an integer between 1 and 4094.")
        subnet = parameters.get("subnet", "192.168.10.0/24")
        try:
            parsed_subnet = ipaddress.ip_network(str(subnet), strict=False)
        except ValueError as exc:
            raise PolicyViolation("Invalid VLAN subnet.") from exc
        if not isinstance(parsed_subnet, ipaddress.IPv4Network):
            raise PolicyViolation("VLAN subnet must be IPv4.")

    elif config_type == "firewall_nftables":
        ip_value = parameters.get("ip", "198.51.100.20")
        try:
            network = ipaddress.ip_network(str(ip_value), strict=False)
        except ValueError as exc:
            raise PolicyViolation("Invalid firewall source network.") from exc
        if not isinstance(network, ipaddress.IPv4Network) or network.prefixlen == 0:
            raise PolicyViolation("Firewall preview must use a specific IPv4 source network.")
        port = parameters.get("port", 22)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise PolicyViolation("Firewall port must be between 1 and 65535.")
        action = parameters.get("action", "drop")
        if not isinstance(action, str) or action not in {"accept", "drop", "reject"}:
            raise PolicyViolation("Unsupported firewall action.")

    elif config_type == "nginx_proxy":
        server_name = parameters.get("server_name", "nt101.test")
        if (
            not isinstance(server_name, str)
            or len(server_name) > 253
            or not re.fullmatch(r"[A-Za-z0-9.-]+", server_name)
            or any(not part or part.startswith("-") or part.endswith("-") for part in server_name.split("."))
        ):
            raise PolicyViolation("Invalid Nginx server_name.")
        upstream = parameters.get("upstream", "10.10.20.30:3005")
        match = re.fullmatch(r"([A-Za-z0-9.-]+):([0-9]{1,5})", str(upstream))
        if not match or not 1 <= int(match.group(2)) <= 65535:
            raise PolicyViolation("Nginx upstream must be a host and valid TCP port.")

    elif config_type == "ospf":
        area = parameters.get("area", "0.0.0.0")
        network = parameters.get("network", "10.10.0.0/16")
        try:
            ipaddress.IPv4Address(str(area))
            parsed_network = ipaddress.ip_network(str(network), strict=False)
        except ValueError as exc:
            raise PolicyViolation("Invalid OSPF area or IPv4 network.") from exc
        if not isinstance(parsed_network, ipaddress.IPv4Network):
            raise PolicyViolation("OSPF network must be IPv4.")

    args["target"] = target
    args["parameters"] = parameters


def validate_tool_call(
    role: Role, call: ToolCall, user_confirmed: bool = False
) -> ToolCall:
    if call.name not in ROLE_TOOLS[role]:
        raise PolicyViolation(
            f"Role '{role}' is not allowed to execute tool '{call.name}'."
        )

    args = call.arguments
    if call.name in {"check_service_status", "restart_service", "start_service", "stop_service"}:
        if "service_name" in args and "service" not in args:
            args["service"] = args.pop("service_name")
        if str(args.get("service", "")).lower() == "postgres":
            args["service"] = "postgresql"
    if call.name in {"get_device_metrics", "get_interface_info", "diagnose_fault", "get_device_config", "get_network_logs"}:
        if "device_name" in args and "device" not in args:
            args["device"] = args.pop("device_name")
    if call.name == "check_connectivity":
        for alias in ("host", "device"):
            if alias in args and "target" not in args:
                args["target"] = args.pop(alias)
    if call.name == "diagnose_fault":
        for alias in ("issue_type", "description", "context"):
            if alias in args and "symptom" not in args:
                args["symptom"] = args.pop(alias)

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
        "get_network_logs": {"limit", "device", "event_type"},
        "check_service_status": {"service"},
        "view_firewall_rules": {"limit"},
        "restart_service": {"service"},
        "start_service": {"service"},
        "stop_service": {"service"},
        "block_ip": {"ip"},
        "add_firewall_rule": {"ip", "port", "action"},
        "delete_firewall_rule": {"rule_id"},
        "get_device_metrics": {"device"},
        "get_network_inventory": set(),
        "get_public_status": set(),
        "check_connectivity": {"target", "port"},
        "get_interface_info": {"device"},
        "diagnose_fault": {"symptom", "device"},
        "get_device_config": {"device", "config_name"},
        "generate_config": {"config_type", "target", "parameters"},
        "get_ids_alerts": {"limit"},
        "run_automation_playbook": {"playbook", "targets"},
    }
    write_or_config_tools = {
        "restart_service",
        "start_service",
        "stop_service",
        "block_ip",
        "add_firewall_rule",
        "delete_firewall_rule",
        "run_automation_playbook",
        "generate_config",
    }
    unknown = set(args) - allowed_arguments[call.name]
    if unknown:
        if call.name in write_or_config_tools:
            raise PolicyViolation(f"Unexpected parameters: {sorted(unknown)}")
        for extra_key in unknown:
            args.pop(extra_key, None)

    if call.name in {
        "restart_service",
        "start_service",
        "stop_service",
        "block_ip",
        "add_firewall_rule",
        "delete_firewall_rule",
        "run_automation_playbook",
    }:
        if not user_confirmed:
            raise PolicyViolation("Destructive actions require confirmation.")

    if call.name == "check_connectivity":
        target = str(args.get("target", ""))
        port = args.get("port", 80)
        if not re.fullmatch(r"[A-Za-z0-9._-]+", target):
            raise PolicyViolation("Invalid connectivity target.")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise PolicyViolation("Port must be between 1 and 65535.")
        known_targets = set(LAB_NODES)
        for node in LAB_NODES.values():
            known_targets.update(
                item.strip()
                for item in str(node.get("ip", "")).split(";")
                if item.strip() and item.strip() != "none"
            )
        if target not in known_targets:
            raise PolicyViolation("Connectivity target must be a known lab device.")

    if call.name == "get_network_logs":
        device = args.get("device")
        if device is not None and device not in LAB_NODES:
            raise PolicyViolation("Unknown network-log device.")
        event_type = args.get("event_type")
        if event_type is not None and event_type not in {"alert", "flow", "http", "dns", "tls"}:
            raise PolicyViolation("Unsupported network-log event_type.")

    if call.name in {"get_device_metrics", "get_interface_info", "diagnose_fault"}:
        device = args.get("device", "all" if call.name == "get_device_metrics" else "fw1")
        allowed_devices = set(LAB_NODES)
        if call.name == "get_device_metrics":
            allowed_devices.add("all")
        if device not in allowed_devices:
            raise PolicyViolation("Unknown network device.")

    if call.name == "get_device_config":
        device = args.get("device")
        config_name = args.get("config_name")
        if not isinstance(device, str) or not isinstance(config_name, str):
            raise PolicyViolation("A device and config_name are required.")
        if config_name not in DEVICE_CONFIG_FILES.get(device, {}):
            raise PolicyViolation("Configuration is not available for this device.")

    if call.name == "generate_config":
        _validate_config_call(args)

    if call.name == "run_automation_playbook":
        playbook = str(args.get("playbook", ""))
        if playbook not in ALLOWED_PLAYBOOKS:
            raise PolicyViolation(f"Playbook '{playbook}' is not whitelisted.")
        targets = args.get("targets", sorted(PLAYBOOK_TARGETS[playbook]))
        if (
            not isinstance(targets, list)
            or not targets
            or any(not isinstance(target, str) for target in targets)
            or len(targets) != len(set(targets))
            or not set(targets).issubset(PLAYBOOK_TARGETS[playbook])
        ):
            raise PolicyViolation(f"Invalid target list for playbook '{playbook}'.")
        args["targets"] = targets

    if call.name == "add_firewall_rule":
        port = args.get("port")
        action = args.get("action")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise PolicyViolation("Port must be between 1 and 65535.")
        if action not in {"allow", "deny"}:
            raise PolicyViolation("Firewall action must be allow or deny.")

    return call
