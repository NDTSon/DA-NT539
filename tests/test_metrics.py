from src.gateway.metrics import render_metrics, update_device_snapshot


def test_snapshot_exports_inventory_state_resources_and_probe():
    update_device_snapshot(
        {
            "lab_nodes": {
                "fw1": {
                    "role": "firewall",
                    "ip": "10.10.10.1",
                    "deployment": "containerlab",
                },
                "ollama": {
                    "role": "llm_inference",
                    "ip": "10.10.40.10",
                    "deployment": "containerlab",
                },
            },
            "device_status": {
                "fw1": {"status": "unknown"},
                "ollama": {"status": "down"},
            },
            "container_resources": {
                "fw1": {"memory_bytes": 2048.0},
            },
            "service_probes": {
                "ollama": {
                    "target": "10.10.40.10",
                    "port": 11434,
                    "tcp_reachable": False,
                },
            },
        }
    )

    metrics = render_metrics().decode("utf-8")

    assert (
        'network_lab_device_info{deployment="containerlab",device="fw1"'
        in metrics
    )
    assert 'network_lab_device_state{device="fw1",state="unknown"} 1.0' in metrics
    assert 'network_lab_device_state{device="ollama",state="down"} 1.0' in metrics
    assert (
        'network_lab_device_resource{device="fw1",resource="memory_bytes"} 2048.0'
        in metrics
    )
    assert 'network_lab_service_probe_up{device="ollama"' in metrics
