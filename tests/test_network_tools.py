import httpx

from src.tools import network_tools
from src.tools.network_tools import NetworkToolRegistry


def test_device_metrics_aggregates_prometheus_resources_by_lab_node(monkeypatch):
    def query_prometheus(query):
        if query == "up":
            return [
                {
                    "metric": {"job": "cadvisor", "instance": "cadvisor:8080"},
                    "value": [0, "1"],
                }
            ]
        if query.startswith("rate(container_network_receive_bytes_total"):
            return [
                {
                    "metric": {
                        "container_label_clab_node_name": "fw1",
                        "interface": "eth1",
                    },
                    "value": [0, "12.5"],
                },
                {
                    "metric": {
                        "container_label_clab_node_name": "fw1",
                        "interface": "eth2",
                    },
                    "value": [0, "7.5"],
                },
                {
                    "metric": {"container_label_clab_node_name": "ids1"},
                    "value": [0, "99"],
                },
            ]
        if query.startswith("rate(container_network_transmit_bytes_total"):
            return []
        if query == "container_memory_working_set_bytes":
            return [
                {
                    "metric": {"container_label_clab_node_name": "fw1"},
                    "value": [0, "2048"],
                }
            ]
        return [
            {
                "metric": {"container_label_clab_node_name": "fw1"},
                "value": [0, "0.25"],
            }
        ]

    monkeypatch.setattr(NetworkToolRegistry, "_query_prometheus", staticmethod(query_prometheus))

    result = NetworkToolRegistry()._get_device_metrics("fw1")

    assert result["prometheus_targets"] == [
        {"job": "cadvisor", "instance": "cadvisor:8080", "up": True}
    ]
    assert result["container_resources"]["fw1"] == {
        "containerlab_node": "fw1",
        "compose_service": None,
        "cpu_cores_used": 0.25,
        "memory_bytes": 2048.0,
        "network_receive_bytes_per_second": 20.0,
    }
    assert result["ml_monitoring"]["scoring_available"] is True
    assert "fw1" in result["ml_monitoring"]["device_scores"]


def test_device_metrics_surfaces_prometheus_unavailability(monkeypatch):
    def fail_query(query):
        request = httpx.Request("GET", "http://prometheus/api/v1/query")
        raise httpx.ConnectError("offline", request=request)

    monkeypatch.setattr(NetworkToolRegistry, "_query_prometheus", staticmethod(fail_query))
    monkeypatch.setattr(network_tools, "_docker_client", lambda: None)

    result = NetworkToolRegistry()._get_device_metrics("all")

    assert result["prometheus_error"]
    assert result["prometheus_targets"] == []


def test_fault_diagnosis_does_not_infer_cause_without_device_evidence():
    result = NetworkToolRegistry._diagnose_fault(
        "ping timeout",
        "fw1",
        evidence={
            "metrics": {
                "prometheus_targets": [
                    {"job": "cadvisor", "instance": "cadvisor:8080", "up": True}
                ],
                "device_status": {"fw1": {"status": "unknown"}},
            },
            "logs": {"status": "empty", "events": []},
        },
    )

    assert result["status"] == "insufficient_data"
    assert result["probable_root_cause"] == "insufficient_live_telemetry"
    assert result["severity"] == "unknown"
    assert result["ml_fault_classifier"]["scoring_available"] is False
    assert "live_telemetry" in result["ml_fault_classifier"]["reason"]


def test_fault_diagnosis_ignores_non_alert_suricata_events():
    result = NetworkToolRegistry._diagnose_fault(
        "Traffic is slow",
        "fw1",
        evidence={
            "metrics": {
                "device_status": {"fw1": {"status": "unknown"}},
                "prometheus_targets": [],
            },
            "logs": {
                "events": [
                    {"event_type": "flow", "src_ip": "10.10.10.10"}
                ]
            },
        },
    )

    assert result["status"] == "insufficient_data"
    assert result["evidence"]["suricata_alerts"] == []


def test_device_metrics_uses_compose_container_last_seen(monkeypatch):
    def query_prometheus(query):
        if query == "up":
            return [
                {
                    "metric": {"job": "cadvisor", "instance": "cadvisor:8080"},
                    "value": [0, "1"],
                }
            ]
        if query.startswith("container_last_seen"):
            assert "container_label_com_docker_compose_service" in query
            return [
                {
                    "metric": {
                        "container_label_com_docker_compose_service": "postgres"
                    },
                    "value": [0, "995"],
                }
            ]
        return []

    monkeypatch.setattr(
        NetworkToolRegistry, "_query_prometheus", staticmethod(query_prometheus)
    )
    monkeypatch.setattr(network_tools.time, "time", lambda: 1000)

    result = NetworkToolRegistry()._get_device_metrics("postgres")

    assert result["device_status"]["postgres"]["status"] == "up"
    assert result["device_status"]["postgres"]["source"] == "cadvisor_container_last_seen"


def test_network_logs_read_eve_and_strip_http_query_string(tmp_path, monkeypatch):
    eve_log = tmp_path / "eve.json"
    eve_log.write_text(
        "\n".join(
            (
                '{"event_type":"not-json"',
                '{"event_type":"http","src_ip":"10.10.20.10","dest_ip":"10.10.10.10",'
                '"http":{"hostname":"nt101.test","url":"/ticket?token=secret#section",'
                '"http_method":"GET","status":200}}',
                '{"event_type":"alert","src_ip":"10.10.20.10","dest_ip":"10.10.10.10",'
                '"alert":{"signature":"test alert","severity":2}}',
            )
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(network_tools, "EVE_LOG_PATH", eve_log)

    result = NetworkToolRegistry._get_network_logs(
        limit=5,
        device="web1",
        event_type="http",
    )

    assert result["status"] == "ok"
    assert result["count"] == 1
    assert result["events"][0]["http"]["url_path"] == "/ticket"
    assert "secret" not in str(result)


def test_device_config_is_read_only_and_allowlisted(tmp_path, monkeypatch):
    config_path = tmp_path / "firewall.conf"
    config_path.write_text("policy allow-list", encoding="utf-8")
    monkeypatch.setattr(
        network_tools,
        "DEVICE_CONFIG_FILES",
        {"fw1": {"firewall_policy": config_path}},
    )

    result = NetworkToolRegistry._get_device_config("fw1", "firewall_policy")
    missing = NetworkToolRegistry._get_device_config("fw1", "private_key")

    assert result["status"] == "ok"
    assert result["source"] == "read_only_deployment_file"
    assert result["runtime_config_verified"] is False
    assert result["content"] == "policy allow-list"
    assert missing["status"] == "not_found"


def test_playbook_tool_reports_simulation_not_execution():
    result = NetworkToolRegistry._run_automation_playbook(
        "configure_vlan.yml",
        ["switch1"],
    )

    assert result["status"] == "simulated"
    assert result["applied"] is False


def test_interface_info_uses_lab_inventory_and_rejects_unknown_devices():
    firewall = NetworkToolRegistry._get_interface_info("fw1")
    unknown = NetworkToolRegistry._get_interface_info("not-a-lab-node")

    assert firewall["source"] == "static_lab_inventory"
    assert any("FW-API" in item for item in firewall["interfaces"])
    assert any("FW-LLM" in item for item in firewall["interfaces"])
    assert unknown["error"] == "unknown_device"
