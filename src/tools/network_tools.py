import csv
import json
import logging
import os
from pathlib import Path
import socket
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import docker
import httpx


EVE_LOG_PATH = Path(os.getenv("EVE_LOG_PATH", "containerlab/logs/eve.json"))
PROMETHEUS_URL = os.getenv("PROMETHEUS_URL", "http://127.0.0.1:9090")
AI_IDS_URL = os.getenv("AI_IDS_URL", "http://127.0.0.1:9101")
from src.network_ml.lcore_inference import score_lcore_device

logger = logging.getLogger(__name__)
ROOT_DIR = Path(__file__).resolve().parents[2]
LAB_CONFIG_DIR = Path(
    os.getenv("LAB_CONFIG_DIR", str(ROOT_DIR / "containerlab" / "config"))
)
FIREWALL_CONFIG_PATH = Path(
    os.getenv(
        "LAB_FIREWALL_CONFIG_PATH",
        str(ROOT_DIR / "containerlab" / "scripts" / "firewall-init.sh"),
    )
)
FAULT_LOG_PATH = ROOT_DIR / "dataset" / "Network Troubleshooting and Mornitoring" / "Fault Log" / "FAULT_LOG.csv"
LCORE_XGB_PATH = ROOT_DIR / "models" / "lcore_fault_xgb.joblib"
LCORE_RF_PATH = ROOT_DIR / "models" / "lcore_fault_rf.joblib"
LCORE_IF_PATH = ROOT_DIR / "models" / "lcore_anomaly_if.joblib"
LCORE_LSTM_PATH = ROOT_DIR / "models" / "lcore_lstm_ae.pt"

LAB_NODES = {
    "router1": {"role": "router", "ip": "172.30.10.10", "interfaces": ["eth0: 172.30.10.10/24", "eth1: 172.30.20.10/24"], "deployment": "docker-compose"},
    "switch1": {"role": "switch", "ip": "172.30.10.21", "interfaces": ["eth0: 172.30.10.21/24", "eth1: 172.30.20.21/24"], "deployment": "docker-compose"},
    "switch2": {"role": "switch", "ip": "172.30.20.22", "interfaces": ["eth0: 172.30.20.22/24"], "deployment": "docker-compose"},
    "fw1": {"role": "firewall", "ip": "10.10.10.1; 10.10.20.1; 198.51.100.1; 10.10.40.1; 10.10.60.1", "interfaces": ["eth1: 10.10.10.1/24 (LAN)", "eth2: 10.10.20.1/24 (DMZ)", "eth3: 198.51.100.1/24 (WAN)", "eth4: mirror -> ids1", "eth5: 10.10.40.1/24 (FW-LLM)", "eth6: 10.10.60.1/24 (FW-API)"], "deployment": "containerlab"},
    "ai-api1": {"role": "api_gateway", "ip": "10.10.60.10; 172.30.30.4", "interfaces": ["api_data: 10.10.60.10/24 (FW-API)", "eth1: 172.30.30.4/24 (ai-monitoring)"], "deployment": "containerlab"},
    "ollama": {"role": "llm_inference", "ip": "10.10.40.10", "interfaces": ["eth1: 10.10.40.10/24 (FW-LLM)"], "deployment": "containerlab"},
    "sw-fw-api": {"role": "fw_api_bridge", "ip": "none", "interfaces": ["eth1: fw1 eth6", "eth2: ai-api1 api_data"], "deployment": "containerlab"},
    "sw-fw-llm": {"role": "fw_llm_bridge", "ip": "none", "interfaces": ["eth1: fw1 eth5", "eth2: ollama eth1"], "deployment": "containerlab"},
    "sw-users": {"role": "lan_bridge", "ip": "none", "interfaces": ["eth1: client1", "eth2: fw1 eth1"], "deployment": "containerlab"},
    "sw-wan": {"role": "wan_bridge", "ip": "none", "interfaces": ["eth1: attacker1", "eth2: fw1 eth3"], "deployment": "containerlab"},
    "sw-dmz": {"role": "dmz_bridge", "ip": "none", "interfaces": ["eth1: fw1 eth2", "eth2: web1", "eth3: nt101-web", "eth4: nt101-tls", "eth5: attack-target"], "deployment": "containerlab"},
    "web1": {"role": "web", "ip": "10.10.20.10", "interfaces": ["eth1: 10.10.20.10/24"], "deployment": "containerlab"},
    "nt101-web": {"role": "app", "ip": "10.10.20.30", "interfaces": ["eth1: 10.10.20.30/24"], "deployment": "containerlab"},
    "nt101-tls": {"role": "tls_proxy", "ip": "10.10.20.31", "interfaces": ["eth1: 10.10.20.31/24"], "deployment": "containerlab"},
    "attack-target": {"role": "ids_decoy", "ip": "10.10.20.40", "interfaces": ["eth1: 10.10.20.40/24"], "deployment": "containerlab"},
    "client1": {"role": "lan_client", "ip": "10.10.10.10", "interfaces": ["eth1: 10.10.10.10/24"], "deployment": "containerlab"},
    "attacker1": {"role": "wan_client", "ip": "198.51.100.20", "interfaces": ["eth1: 198.51.100.20/24"], "deployment": "containerlab"},
    "ids1": {"role": "ids", "ip": "10.10.30.2", "interfaces": ["eth1: mirrored traffic", "eth2: 10.10.30.2/24"], "deployment": "containerlab"},
    "sw-ids-mgmt": {"role": "ids_management_bridge", "ip": "none", "interfaces": ["eth1: ids1 eth2", "eth2: ids-admin"], "deployment": "containerlab"},
    "ids-admin": {"role": "admin_desktop", "ip": "10.10.30.10; 172.30.30.6", "interfaces": ["ids_data: 10.10.30.10/24 (IDS management)", "ai-monitoring: 172.30.30.6/24"], "deployment": "containerlab"},
    "ai-ids": {"role": "ai_ids_exporter", "ip": "172.30.30.3", "interfaces": ["ai-monitoring: 172.30.30.3/24"], "deployment": "docker-compose"},
    "prometheus": {"role": "metrics", "ip": "172.30.30.2", "interfaces": ["ai-monitoring: 172.30.30.2/24"], "deployment": "docker-compose"},
    "cadvisor": {"role": "container_metrics", "ip": "172.30.30.5", "interfaces": ["ai-monitoring: 172.30.30.5/24"], "deployment": "docker-compose"},
    "postgres": {"role": "database", "ip": "172.30.20.30", "interfaces": ["servers: 172.30.20.30/24"], "deployment": "docker-compose"},
}
PUBLIC_SERVICE_NODES = {
    "web1": "DMZ web service",
    "nt101-web": "NT101 application",
    "nt101-tls": "NT101 HTTPS gateway",
}

DEVICE_PROBES = {
    "ai-api1": ("127.0.0.1", 8000),
    "ollama": ("10.10.40.10", 11434),
    "ai-ids": ("ai-ids", 9101),
    "prometheus": ("prometheus", 9090),
    "cadvisor": ("cadvisor", 8080),
}

DEVICE_CONFIG_FILES = {
    "fw1": {"firewall_policy": FIREWALL_CONFIG_PATH},
    "web1": {"nginx": LAB_CONFIG_DIR / "nginx-default.conf"},
    "nt101-tls": {"tls_proxy": LAB_CONFIG_DIR / "nt101-tls-proxy.conf"},
    "attack-target": {"nginx": LAB_CONFIG_DIR / "attack-target-nginx.conf"},
    "ids1": {
        "suricata": LAB_CONFIG_DIR / "suricata.yaml",
        "local_rules": LAB_CONFIG_DIR / "local.rules",
    },
}

ALLOWED_PLAYBOOKS = {
    "configure_vlan.yml",
    "backup_configs.yml",
    "reload_nginx.yml",
    "sync_firewall.yml",
}


def _docker_client():
    try:
        client = docker.from_env()
        client.ping()
        return client
    except (docker.errors.DockerException, OSError) as exc:
        logger.warning("Docker service management is unavailable: %s", exc)
        return None


class NetworkToolRegistry:
    def __init__(self) -> None:
        self.firewall_rules = [
            {"id": 1, "ip": "192.168.1.100", "port": 22, "action": "deny"}
        ]

    def execute(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        simulate_writes: bool = False,
    ) -> dict[str, Any]:
        if name == "get_network_logs":
            limit = min(int(arguments.get("limit", 20)), 100)
            device = arguments.get("device")
            return self._get_network_logs(
                limit=limit,
                device=str(device) if device else None,
                event_type=str(arguments["event_type"]) if arguments.get("event_type") else None,
            )
        if name == "check_service_status":
            service = arguments["service"]
            return self._check_service_status(service)
        if name == "view_firewall_rules":
            limit = min(int(arguments.get("limit", 20)), 100)
            return {"rules": self.firewall_rules[:limit]}
        if name == "restart_service":
            service = arguments["service"]
            if simulate_writes:
                return {
                    "service": service,
                    "status": "simulated",
                    "applied": False,
                    "reason": "write_sandbox",
                }
            client = _docker_client()
            if client is None:
                return {
                    "service": service,
                    "status": "unavailable",
                    "reason": "docker_daemon_unreachable",
                }
            container = self._find_service_container(client, service)
            if container is None:
                return {"service": service, "status": "not_found"}
            container.restart()
            return {"service": service, "status": "restarted", "source": "docker"}
        if name in {"start_service", "stop_service"}:
            service = arguments["service"]
            if simulate_writes:
                return {
                    "service": service,
                    "status": "simulated",
                    "applied": False,
                    "reason": "write_sandbox",
                }
            client = _docker_client()
            if client is None:
                return {
                    "service": service,
                    "status": "unavailable",
                    "reason": "docker_daemon_unreachable",
                }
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
            return {"ip": arguments["ip"], "status": "simulated", "applied": False}
        if name == "add_firewall_rule":
            rule_id = len(self.firewall_rules) + 1
            rule = {
                "id": rule_id,
                "ip": arguments["ip"],
                "port": arguments["port"],
                "action": arguments["action"],
            }
            if simulate_writes:
                return {
                    "rule": rule,
                    "status": "simulated",
                    "applied": False,
                    "storage": "write_sandbox",
                }
            self.firewall_rules.append(rule)
            return {
                "rule": rule,
                "status": "simulated",
                "applied": False,
                "storage": "in_memory",
            }
        if name == "delete_firewall_rule":
            rule_id = arguments["rule_id"]
            if simulate_writes:
                return {
                    "deleted": any(r["id"] == rule_id for r in self.firewall_rules),
                    "rule_id": rule_id,
                    "status": "simulated",
                    "applied": False,
                    "storage": "write_sandbox",
                }
            before = len(self.firewall_rules)
            self.firewall_rules = [r for r in self.firewall_rules if r["id"] != rule_id]
            return {
                "deleted": len(self.firewall_rules) != before,
                "rule_id": rule_id,
                "status": "simulated",
                "applied": False,
                "storage": "in_memory",
            }
        if name == "get_device_metrics":
            device = str(arguments.get("device", "all"))
            return self._get_device_metrics(device)
        if name == "get_network_inventory":
            return self._get_device_metrics("all")
        if name == "get_public_status":
            snapshot = self._get_device_metrics("all")
            statuses = snapshot.get("device_status", {})
            services = [
                {
                    "service": service_name,
                    "status": (
                        statuses.get(device, {}).get("status", "unknown")
                        if isinstance(statuses, dict)
                        and isinstance(statuses.get(device), dict)
                        else "unknown"
                    ),
                }
                for device, service_name in PUBLIC_SERVICE_NODES.items()
            ]
            return {
                "timestamp": snapshot["timestamp"],
                "services": services,
                "telemetry_available": not bool(snapshot.get("prometheus_error")),
            }
        if name == "check_connectivity":
            target = str(arguments.get("target", "10.10.20.10"))
            port = int(arguments.get("port", 80))
            return self._check_connectivity(target, port)
        if name == "get_interface_info":
            device = str(arguments.get("device", "fw1"))
            return self._get_interface_info(device)
        if name == "diagnose_fault":
            symptom = str(arguments.get("symptom", ""))
            device = str(arguments.get("device", "fw1"))
            metrics = self._get_device_metrics(device)
            logs = self._get_network_logs(
                limit=20,
                device=None if device == "all" else device,
                event_type="alert",
            )
            return self._diagnose_fault(
                symptom,
                device,
                evidence={"metrics": metrics, "logs": logs},
            )
        if name == "get_device_config":
            return self._get_device_config(
                str(arguments.get("device", "")),
                str(arguments.get("config_name", "")),
            )
        if name == "generate_config":
            config_type = str(arguments.get("config_type", "vlan"))
            target = str(arguments.get("target", "switch1"))
            params = arguments.get("parameters") or {}
            return self._generate_config(config_type, target, params)
        if name == "get_ids_alerts":
            limit = min(int(arguments.get("limit", 10)), 50)
            return self._get_ids_alerts(limit)
        if name == "run_automation_playbook":
            playbook = str(arguments["playbook"])
            targets = list(arguments.get("targets", []))
            return self._run_automation_playbook(playbook, targets)
        raise ValueError(f"Unknown tool: {name}")

    @staticmethod
    def _query_prometheus(query: str) -> list[dict[str, Any]]:
        resp = httpx.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={"query": query},
            timeout=2.0,
        )
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("status") != "success":
            raise RuntimeError(f"Prometheus query failed: {payload.get('error', 'unknown error')}")
        return payload.get("data", {}).get("result", [])

    def _get_device_metrics(self, device: str) -> dict[str, Any]:
        prom_targets: list[dict[str, Any]] = []
        resource_metrics: dict[str, dict[str, Any]] = {}
        container_last_seen: dict[str, float] = {}
        prometheus_error: str | None = None
        try:
            for item in self._query_prometheus("up"):
                metric = item.get("metric", {})
                value = item.get("value", [None, "0"])[1]
                target = {
                    "job": metric.get("job", "unknown"),
                    "instance": metric.get("instance", "unknown"),
                    "up": value == "1",
                }
                prom_targets.append(target)

            for item in self._query_prometheus(
                'container_last_seen{container_label_clab_node_name!=""} '
                'or container_last_seen{container_label_com_docker_compose_service!=""}'
            ):
                labels = item.get("metric", {})
                name = labels.get("container_label_clab_node_name")
                if not name:
                    name = labels.get("container_label_com_docker_compose_service")
                if name:
                    value = float(item.get("value", [None, "0"])[1])
                    container_last_seen[name] = max(
                        value, container_last_seen.get(name, 0.0)
                    )

            queries = {
                "cpu_cores_used": "rate(container_cpu_usage_seconds_total[5m])",
                "memory_bytes": "container_memory_working_set_bytes",
                "network_receive_bytes_per_second": (
                    "rate(container_network_receive_bytes_total[5m])"
                ),
                "network_transmit_bytes_per_second": (
                    "rate(container_network_transmit_bytes_total[5m])"
                ),
            }
            for metric_name, query in queries.items():
                for item in self._query_prometheus(query):
                    labels = item.get("metric", {})
                    node_name = labels.get("container_label_clab_node_name")
                    compose_service = labels.get("container_label_com_docker_compose_service")
                    container_name = labels.get("name", "").lstrip("/")
                    name = node_name or compose_service or container_name
                    if not name or (device != "all" and device.lower() not in name.lower()):
                        continue
                    value = float(item.get("value", [None, "0"])[1])
                    row = resource_metrics.setdefault(
                        name,
                        {
                            "containerlab_node": node_name,
                            "compose_service": compose_service,
                        },
                    )
                    if metric_name.startswith("network_"):
                        row[metric_name] = row.get(metric_name, 0.0) + value
                    else:
                        row[metric_name] = value
        except (httpx.HTTPError, ValueError, RuntimeError) as exc:
            logger.warning("Prometheus metrics are unavailable: %s", exc)
            prometheus_error = str(exc)

        nodes = (
            {device: LAB_NODES[device]}
            if device in LAB_NODES
            else (LAB_NODES if device == "all" else {})
        )
        now = time.time()
        device_status: dict[str, dict[str, Any]] = {}
        probe_results: dict[str, dict[str, Any]] = {}
        for name in nodes:
            if name in DEVICE_PROBES:
                target, port = DEVICE_PROBES[name]
                probe = self._check_connectivity(target, port, timeout=0.5)
                probe_results[name] = probe
                device_status[name] = {
                    "status": "up" if probe["tcp_reachable"] else "down",
                    "source": "tcp_service_probe",
                    "target": target,
                    "port": port,
                }
                continue
            seen_at = container_last_seen.get(name)
            if seen_at is None or prometheus_error is not None:
                device_status[name] = {
                    "status": "unknown",
                    "source": "cadvisor",
                    "reason": (
                        "prometheus_unavailable"
                        if prometheus_error is not None
                        else "no_recent_container_sample"
                    ),
                }
                continue
            age_seconds = max(0.0, now - seen_at)
            device_status[name] = {
                "status": "up" if age_seconds <= 15 else "down",
                "source": "cadvisor_container_last_seen",
                "last_seen_timestamp": seen_at,
                "age_seconds": round(age_seconds, 2),
            }

        scored_devices: dict[str, Any] = {}
        for name in nodes:
            dev_stat = device_status.get(name) if isinstance(device_status, dict) else None
            dev_probe = probe_results.get(name) if isinstance(probe_results, dict) else None
            scored = score_lcore_device(name, dev_stat, service_probe=dev_probe)
            if scored.get("scoring_available"):
                scored_devices[name] = scored

        if scored_devices:
            anomaly_status: dict[str, Any] = {
                "model_artifacts": [
                    name
                    for name, path in (
                        ("XGBoost", LCORE_XGB_PATH),
                        ("RandomForest", LCORE_RF_PATH),
                        ("LSTM_Autoencoder", LCORE_LSTM_PATH),
                        ("IsolationForest", LCORE_IF_PATH),
                    )
                    if path.exists()
                ],
                "scoring_available": True,
                "device_scores": scored_devices,
            }
        else:
            anomaly_status = {
                "model_artifacts": [
                    name
                    for name, path in (
                        ("LSTM_Autoencoder", LCORE_LSTM_PATH),
                        ("IsolationForest", LCORE_IF_PATH),
                    )
                    if path.exists()
                ],
                "scoring_available": False,
                "reason": "live_metrics_are_not_connected_to_anomaly_model",
            }
        result = {
            "device": device,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "prometheus_targets": prom_targets,
            "container_resources": resource_metrics,
            "lab_nodes": nodes,
            "device_status": device_status,
            "service_probes": probe_results,
            "ml_monitoring": anomaly_status,
        }
        if device != "all" and device not in LAB_NODES:
            result["device_error"] = "unknown_device"
            result["known_devices"] = sorted(LAB_NODES)
        if prometheus_error is not None:
            result["prometheus_error"] = prometheus_error
        return result

    @staticmethod
    def _check_connectivity(
        target: str, port: int, *, timeout: float = 2.0
    ) -> dict[str, Any]:
        tcp_reachable = False
        tcp_error: str | None = None
        try:
            with socket.create_connection((target, port), timeout=timeout):
                tcp_reachable = True
        except OSError as exc:
            tcp_error = str(exc)
        return {
            "target": target,
            "port": port,
            "tcp_reachable": tcp_reachable,
            "error": tcp_error,
        }

    @staticmethod
    def _get_interface_info(device: str) -> dict[str, Any]:
        if device in LAB_NODES:
            return {
                "device": device,
                "source": "static_lab_inventory",
                **LAB_NODES[device],
            }
        return {
            "device": device,
            "error": "unknown_device",
            "known_devices": sorted(LAB_NODES),
        }

    @staticmethod
    def _get_network_logs(
        limit: int = 20,
        device: str | None = None,
        event_type: str | None = None,
    ) -> dict[str, Any]:
        limit = min(max(int(limit), 1), 100)
        supported_types = {"alert", "flow", "http", "dns", "tls"}
        if event_type is not None and event_type not in supported_types:
            raise ValueError(f"Unsupported EVE event_type: {event_type}")
        if device is not None and device not in LAB_NODES:
            return {
                "status": "invalid_device",
                "device": device,
                "known_devices": sorted(LAB_NODES),
                "events": [],
            }
        if not EVE_LOG_PATH.is_file():
            return {
                "status": "unavailable",
                "source": "suricata_eve",
                "error": "eve_log_not_found",
                "events": [],
            }

        max_lines = min(max(limit * 100, 1000), 10000)
        try:
            with EVE_LOG_PATH.open("rb") as log_file:
                file_size = log_file.seek(0, os.SEEK_END)
                log_file.seek(max(0, file_size - 4 * 1024 * 1024))
                recent_lines = log_file.read().decode(
                    "utf-8", errors="replace"
                ).splitlines()[-max_lines:]
        except OSError as exc:
            logger.warning("Suricata EVE log is unavailable: %s", exc)
            return {
                "status": "unavailable",
                "source": "suricata_eve",
                "error": str(exc),
                "events": [],
            }

        device_ips: set[str] = set()
        if device is not None:
            device_ips = {
                item.strip()
                for item in str(LAB_NODES[device].get("ip", "")).split(";")
                if item.strip() and item.strip() != "none"
            }

        events: list[dict[str, Any]] = []
        scanned = 0
        for line in reversed(recent_lines):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            scanned += 1
            kind = event.get("event_type")
            if event_type and kind != event_type:
                continue
            src_ip = event.get("src_ip")
            dest_ip = event.get("dest_ip")
            if device_ips and src_ip not in device_ips and dest_ip not in device_ips:
                continue

            summary: dict[str, Any] = {
                "timestamp": event.get("timestamp"),
                "event_type": kind,
                "src_ip": src_ip,
                "src_port": event.get("src_port"),
                "dest_ip": dest_ip,
                "dest_port": event.get("dest_port"),
                "proto": event.get("proto"),
                "app_proto": event.get("app_proto"),
            }
            if kind == "alert":
                alert = event.get("alert", {})
                if isinstance(alert, dict):
                    summary["alert"] = {
                        "signature": alert.get("signature"),
                        "category": alert.get("category"),
                        "severity": alert.get("severity"),
                    }
            elif kind == "http":
                http_event = event.get("http", {})
                if isinstance(http_event, dict):
                    parsed_url = urlsplit(str(http_event.get("url", "")))
                    summary["http"] = {
                        "hostname": http_event.get("hostname"),
                        "url_path": urlunsplit(("", "", parsed_url.path, "", "")),
                        "http_method": http_event.get("http_method"),
                        "status": http_event.get("status"),
                    }
            elif kind == "flow":
                flow = event.get("flow", {})
                if isinstance(flow, dict):
                    summary["flow"] = {
                        "state": flow.get("state"),
                        "reason": flow.get("reason"),
                        "bytes_toserver": flow.get("bytes_toserver"),
                        "bytes_toclient": flow.get("bytes_toclient"),
                    }
            events.append(summary)
            if len(events) >= limit:
                break

        return {
            "status": "ok" if events else "empty",
            "source": "suricata_eve",
            "device": device,
            "event_type": event_type,
            "events_scanned": scanned,
            "count": len(events),
            "events": events,
        }

    @staticmethod
    def _get_device_config(device: str, config_name: str) -> dict[str, Any]:
        allowed_files = DEVICE_CONFIG_FILES.get(device, {})
        path = allowed_files.get(config_name)
        if path is None:
            return {
                "status": "not_found",
                "device": device,
                "config_name": config_name,
                "available_configs": sorted(allowed_files),
            }
        try:
            if path.stat().st_size > 65536:
                return {
                    "status": "unavailable",
                    "device": device,
                    "config_name": config_name,
                    "error": "config_file_exceeds_64_kib_limit",
                }
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            logger.warning("Device configuration is unavailable: %s", exc)
            return {
                "status": "unavailable",
                "device": device,
                "config_name": config_name,
                "error": str(exc),
            }
        return {
            "status": "ok",
            "device": device,
            "config_name": config_name,
            "source": "read_only_deployment_file",
            "runtime_config_verified": False,
            "content": content,
        }

    @staticmethod
    def _diagnose_fault(
        symptom: str,
        device: str,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        known_faults: list[str] = []
        fault_catalog_error: str | None = None
        if FAULT_LOG_PATH.exists():
            try:
                with FAULT_LOG_PATH.open("r", encoding="utf-8", errors="replace") as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        ft = (row.get("Fault Type ") or row.get("Fault Type") or "").strip()
                        if ft and ft not in known_faults:
                            known_faults.append(ft)
            except OSError as exc:
                logger.warning("Fault catalog is unavailable: %s", exc)
                fault_catalog_error = str(exc)
        else:
            fault_catalog_error = "fault_catalog_not_found"

        evidence = evidence or {}
        metrics = evidence.get("metrics", {})
        all_statuses = metrics.get("device_status", {})
        all_probes = metrics.get("service_probes", {})
        if device == "all":
            down_devices = sorted(
                name
                for name, value in all_statuses.items()
                if isinstance(value, dict) and value.get("status") == "down"
            )
            known_statuses = [
                value.get("status")
                for value in all_statuses.values()
                if isinstance(value, dict)
                and value.get("status") in {"up", "down"}
            ]
            device_status = {
                "status": (
                    "down"
                    if down_devices
                    else "up"
                    if known_statuses and all(value == "up" for value in known_statuses)
                    else "unknown"
                ),
                "affected_devices": down_devices,
            }
            failed_probes = sorted(
                name
                for name, value in all_probes.items()
                if isinstance(value, dict) and not value.get("tcp_reachable")
            )
            service_probe = {"failed_services": failed_probes}
        else:
            device_status = all_statuses.get(device, {})
            service_probe = all_probes.get(device, {})
        log_result = evidence.get("logs", {})
        relevant_alerts = [
            event
            for event in log_result.get("events", [])
            if isinstance(event, dict) and event.get("event_type") == "alert"
        ]
        telemetry_available = (
            device_status.get("status") in {"up", "down"}
            or bool(relevant_alerts)
        )

        if device_status.get("status") == "down":
            probable_cause = "device_or_service_unreachable"
            severity = "critical"
            confidence = "medium"
            recommendations = [
                "Check the device/container and the monitored service endpoint.",
                "Verify routing and firewall policy from the monitoring zone.",
            ]
        elif relevant_alerts:
            probable_cause = "correlated_suricata_alert"
            severity = "warning"
            confidence = "medium"
            recommendations = [
                "Review the correlated Suricata signatures and source/destination.",
                "Confirm the alert explains the symptom before changing policy.",
            ]
        elif device_status.get("status") == "up":
            probable_cause = "no_fault_observed_by_available_checks"
            severity = "info"
            confidence = "low"
            recommendations = [
                "Compare the affected path from its source node; this probe only tests its configured vantage point.",
                "Collect interface counters or a packet capture if the symptom persists.",
            ]
        else:
            probable_cause = "insufficient_live_telemetry"
            severity = "unknown"
            confidence = "low"
            recommendations = [
                "Restore Prometheus/cAdvisor connectivity or configure a service probe for this device.",
                "Do not treat the fault catalog or model artifact as a verified root cause.",
            ]

        ml_fault = score_lcore_device(
            device,
            device_status,
            service_probe=service_probe if isinstance(service_probe, dict) else None,
        )
        if ml_fault.get("scoring_available") and ml_fault.get("prediction") == "Faulty":
            if probable_cause == "no_fault_observed_by_available_checks":
                probable_cause = "lcore_ml_detected_fault"
                severity = "warning"
                confidence = "medium"
                recommendations.insert(
                    0,
                    f"LCORE-D {ml_fault.get('model')} classified '{device}' as Faulty "
                    f"(prob={ml_fault.get('fault_probability')}); inspect interface/link health.",
                )

        result = {
            "device": device,
            "symptom": symptom,
            "status": "diagnosed" if telemetry_available else "insufficient_data",
            "probable_root_cause": probable_cause,
            "severity": severity,
            "confidence": confidence,
            "evidence": {
                "device_status": device_status,
                "service_probe": service_probe,
                "suricata_alerts": relevant_alerts[:10],
            },
            "recommendations": recommendations,
            "ml_fault_classifier": ml_fault,
            "reference_fault_catalog": known_faults[:10],
        }
        if "prometheus_error" in metrics:
            result["telemetry_error"] = metrics["prometheus_error"]
        if log_result.get("status") == "unavailable":
            result["log_error"] = log_result.get("error")
        if fault_catalog_error is not None:
            result["fault_catalog_error"] = fault_catalog_error
        return result

    @staticmethod
    def _generate_config(
        config_type: str, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if config_type == "vlan":
            vlan_id = int(params.get("vlan_id", 10))
            subnet = str(params.get("subnet", "192.168.10.0/24"))
            rendered = (
                f"# Config preview for {target}\n"
                f"vlan {vlan_id}\n"
                f"  name LAB_VLAN_{vlan_id}\n"
                f"interface Vlan{vlan_id}\n"
                f"  ip address {subnet}\n"
            )
        elif config_type == "firewall_nftables":
            src_ip = str(params.get("ip", "198.51.100.20"))
            port = int(params.get("port", 22))
            action = str(params.get("action", "drop")).lower()
            rendered = (
                f"table inet filter {{\n"
                f"  chain input {{\n"
                f"    ip saddr {src_ip} tcp dport {port} {action}\n"
                f"  }}\n"
                f"}}\n"
            )
        elif config_type == "nginx_proxy":
            server_name = str(params.get("server_name", "nt101.test"))
            upstream = str(params.get("upstream", "10.10.20.30:3005"))
            rendered = (
                f"server {{\n"
                f"  listen 80;\n"
                f"  server_name {server_name};\n"
                f"  location / {{ proxy_pass http://{upstream}; }}\n"
                f"}}\n"
            )
        elif config_type == "ospf":
            area = str(params.get("area", "0.0.0.0"))
            network = str(params.get("network", "10.10.0.0/16"))
            rendered = (
                f"frr version 9.0.1\n"
                f"hostname {target}\n"
                f"router ospf\n"
                f" redistribute connected\n"
                f" network {network} area {area}\n"
                f"exit\n"
            )
        else:
            raise ValueError(f"Unsupported config_type: {config_type}")

        return {
            "config_type": config_type,
            "target": target,
            "applied": False,
            "preview": rendered,
        }

    @staticmethod
    def _get_ids_alerts(limit: int) -> dict[str, Any]:
        log_result = NetworkToolRegistry._get_network_logs(
            limit=min(max(limit, 1), 50),
            event_type="alert",
        )

        ai_ids_status: dict[str, Any] = {}
        try:
            resp = httpx.get(f"{AI_IDS_URL}/healthz", timeout=2.0)
            if resp.status_code == 200:
                ai_ids_status = resp.json()
            else:
                ai_ids_status = {
                    "status": "unavailable",
                    "http_status": resp.status_code,
                }
        except httpx.HTTPError as exc:
            ai_ids_status = {"status": "unreachable", "error": str(exc)}

        return {
            "suricata_alerts": log_result,
            "ai_ids": ai_ids_status,
        }

    @staticmethod
    def _run_automation_playbook(playbook: str, targets: list[str]) -> dict[str, Any]:
        if playbook not in ALLOWED_PLAYBOOKS:
            raise ValueError(f"Playbook not in whitelist: {playbook}")
        return {
            "playbook": playbook,
            "targets": targets or ["switch1", "switch2"],
            "status": "simulated",
            "applied": False,
            "reason": "no_playbook_runner_configured",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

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
                try:
                    snapshot = NetworkToolRegistry()._get_device_metrics("web1")
                    web1_status = snapshot.get("device_status", {}).get("web1", {})
                    if isinstance(web1_status, dict) and web1_status.get("status") == "up":
                        return {
                            "service": service,
                            "status": "running",
                            "node": "web1",
                            "source": web1_status.get("source", "cadvisor"),
                        }
                except Exception:
                    pass
                return {"service": service, "status": "unreachable", "node": "web1"}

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
