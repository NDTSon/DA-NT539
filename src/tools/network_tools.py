from typing import Any
import socket

import docker
import httpx


def _docker_client():
    try:
        client = docker.from_env()
        client.ping()
        return client
    except Exception:
        return None


class NetworkToolRegistry:
    def __init__(self) -> None:
        self.firewall_rules = [
            {"id": 1, "ip": "192.168.1.100", "port": 22, "action": "deny"}
        ]

    def execute(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "get_network_logs":
            limit = min(int(arguments.get("limit", 20)), 100)
            return {
                "logs": [
                    {"id": 1, "event": "SSH connection from 192.168.1.100"},
                    {"id": 2, "event": "Nginx health check succeeded"},
                ][:limit],
            }
        if name == "check_service_status":
            service = arguments["service"]
            return self._check_service_status(service)
        if name == "view_firewall_rules":
            limit = min(int(arguments.get("limit", 20)), 100)
            return {"rules": self.firewall_rules[:limit]}
        if name == "restart_service":
            service = arguments["service"]
            client = _docker_client()
            if client is None:
                return {"service": service, "status": "restarted", "source": "fallback"}
            container = self._find_service_container(client, service)
            if container is None:
                return {"service": service, "status": "not_found"}
            container.restart()
            return {"service": service, "status": "restarted", "source": "docker"}
        if name in {"start_service", "stop_service"}:
            service = arguments["service"]
            client = _docker_client()
            if client is None:
                return {"service": service, "status": "unavailable", "source": "fallback"}
            container = self._find_service_container(client, service)
            if container is None:
                return {"service": service, "status": "not_found"}
            if name == "start_service":
                container.start()
                status = "started"
            else:
                container.stop(timeout=10)
                status = "stopped"
            return {"service": service, "status": status, "source": "docker"}
        if name == "block_ip":
            return {"ip": arguments["ip"], "status": "blocked"}
        if name == "add_firewall_rule":
            rule_id = len(self.firewall_rules) + 1
            rule = {
                "id": rule_id,
                "ip": arguments["ip"],
                "port": arguments["port"],
                "action": arguments["action"],
            }
            self.firewall_rules.append(rule)
            return {"rule": rule, "status": "added"}
        if name == "delete_firewall_rule":
            rule_id = arguments["rule_id"]
            before = len(self.firewall_rules)
            self.firewall_rules = [r for r in self.firewall_rules if r["id"] != rule_id]
            return {"deleted": len(self.firewall_rules) != before, "rule_id": rule_id}
        raise ValueError(f"Unknown tool: {name}")

    @staticmethod
    def _find_service_container(client, service: str):
        containers = client.containers.list(
            all=True,
            filters={"label": f"com.docker.compose.service={service}"},
        )
        return containers[0] if containers else None

    @staticmethod
    def _check_service_status(service: str) -> dict[str, Any]:
        if service == "nginx":
            try:
                response = httpx.get("http://127.0.0.1:8080/", timeout=2.0)
                return {
                    "service": service,
                    "status": "running" if response.status_code < 400 else "degraded",
                    "http_status": response.status_code,
                }
            except httpx.HTTPError:
                return {"service": service, "status": "unreachable"}

        if service == "postgresql":
            try:
                with socket.create_connection(("127.0.0.1", 5432), timeout=2.0):
                    return {"service": service, "status": "running", "port": 5432}
            except OSError:
                return {"service": service, "status": "unreachable", "port": 5432}

        if service == "docker":
            client = _docker_client()
            if client is None:
                return {"service": service, "status": "unreachable"}
            return {"service": service, "status": "running"}

        raise ValueError(f"Unsupported service: {service}")
