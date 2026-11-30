import csv

import numpy as np
import pytest

from src.ids_monitor.features import (
    FEATURE_COLUMNS,
    cicids_features,
    suricata_features,
)
from src.ids_monitor.train import collect_training_sample, normalize_attack_label


def test_suricata_flow_uses_cicids_feature_units_and_order():
    dataset_row = {
        "Destination Port": "443",
        "Flow Duration": "2000000",
        "Total Fwd Packets": "3",
        "Total Backward Packets": "2",
        "Total Length of Fwd Packets": "100",
        "Total Length of Bwd Packets": "50",
        "Flow Bytes/s": "75",
        "Flow Packets/s": "2.5",
    }
    event = {
        "event_type": "flow",
        "proto": "TCP",
        "dest_port": 443,
        "flow": {
            "start": "2026-01-01T00:00:00.000000+0000",
            "end": "2026-01-01T00:00:02.000000+0000",
            "pkts_toserver": 3,
            "pkts_toclient": 2,
            "bytes_toserver": 100,
            "bytes_toclient": 50,
        },
    }

    suricata_result = suricata_features(event)

    assert suricata_result is not None
    live_features, protocol = suricata_result
    assert protocol == "TCP"
    np.testing.assert_allclose(live_features, cicids_features(dataset_row))


def test_non_flow_event_is_not_scored():
    assert suricata_features({"event_type": "alert"}) is None


def test_monitor_skips_icmp_before_model_inference():
    from src.ids_monitor.service import (
        EVEModelMonitor,
        FLOW_BYTES,
        FLOW_PACKETS,
        FLOW_RECORDS,
        SKIPPED_EVENTS,
    )

    class ModelThatMustNotRun:
        def predict_proba(self, _features):
            raise AssertionError("Out-of-domain protocol reached model inference")

    monitor = EVEModelMonitor()
    monitor.model = ModelThatMustNotRun()
    skipped = SKIPPED_EVENTS.labels(reason="unsupported_protocol")
    before = skipped._value.get()
    flow_records = FLOW_RECORDS.labels(protocol="ICMP")
    packets = FLOW_PACKETS.labels(protocol="ICMP")
    byte_count = FLOW_BYTES.labels(protocol="ICMP")
    records_before = flow_records._value.get()
    packets_before = packets._value.get()
    bytes_before = byte_count._value.get()

    monitor._process_flow(
        {
            "event_type": "flow",
            "proto": "IPv6-ICMP",
            "flow": {
                "pkts_toserver": 1,
                "pkts_toclient": 1,
                "bytes_toserver": 70,
                "bytes_toclient": 30,
            },
        }
    )

    assert skipped._value.get() == before + 1
    assert flow_records._value.get() == records_before + 1
    assert packets._value.get() == packets_before + 2
    assert byte_count._value.get() == bytes_before + 100


def test_monitor_emits_multiclass_attack_with_source_and_destination():
    from src.ids_monitor.service import (
        ATTACK_PROBABILITY,
        FLOW_PREDICTIONS,
        LATEST_AI_ATTACK,
        EVEModelMonitor,
    )

    class MulticlassModel:
        classes_ = ["BENIGN", "DDoS", "DoS", "PortScan"]

        def predict_proba(self, _features):
            return np.asarray([[0.1, 0.8, 0.05, 0.05]])

    monitor = EVEModelMonitor()
    monitor.model = MulticlassModel()
    prediction = FLOW_PREDICTIONS.labels(attack_type="DDoS", protocol="TCP")
    before = prediction._value.get()

    monitor._process_flow(
        {
            "event_type": "flow",
            "proto": "TCP",
            "dest_port": 80,
            "src_ip": "198.51.100.20",
            "dest_ip": "10.10.20.40",
            "flow": {
                "start": "2026-01-01T00:00:00.000000+0000",
                "end": "2026-01-01T00:00:01.000000+0000",
                "pkts_toserver": 4,
                "pkts_toclient": 2,
                "bytes_toserver": 240,
                "bytes_toclient": 120,
            },
        }
    )

    latest = LATEST_AI_ATTACK.labels("DDoS", "198.51.100.20", "10.10.20.40")
    assert prediction._value.get() == before + 1
    assert latest._value.get() == 1
    assert ATTACK_PROBABILITY._value.get() == 0.9


def test_monitor_keeps_low_confidence_flow_benign():
    from src.ids_monitor.service import EVEModelMonitor, FLOW_PREDICTIONS

    class MulticlassModel:
        classes_ = ["BENIGN", "DDoS", "PortScan"]

        def predict_proba(self, _features):
            return np.asarray([[0.9, 0.06, 0.04]])

    monitor = EVEModelMonitor()
    monitor.model = MulticlassModel()
    prediction = FLOW_PREDICTIONS.labels(attack_type="BENIGN", protocol="TCP")
    before = prediction._value.get()

    monitor._process_flow(
        {
            "event_type": "flow",
            "proto": "TCP",
            "dest_port": 80,
            "flow": {"pkts_toserver": 1, "pkts_toclient": 1},
        }
    )

    assert prediction._value.get() == before + 1


def test_attack_labels_preserve_every_cicids2017_class():
    dataset_labels = [
        "BENIGN",
        "Bot",
        "DDoS",
        "DoS GoldenEye",
        "DoS Hulk",
        "DoS Slowhttptest",
        "DoS slowloris",
        "FTP-Patator",
        "Heartbleed",
        "Infiltration",
        "PortScan",
        "SSH-Patator",
        "Web Attack \ufffd Brute Force",
        "Web Attack \ufffd Sql Injection",
        "Web Attack \ufffd XSS",
    ]

    labels = [normalize_attack_label(label) for label in dataset_labels]

    assert len(set(labels)) == 15
    assert labels == [
        "BENIGN",
        "Bot",
        "DDoS",
        "DoS GoldenEye",
        "DoS Hulk",
        "DoS Slowhttptest",
        "DoS slowloris",
        "FTP-Patator",
        "Heartbleed",
        "Infiltration",
        "PortScan",
        "SSH-Patator",
        "Web Attack Brute Force",
        "Web Attack Sql Injection",
        "Web Attack XSS",
    ]


def test_training_loader_preserves_attack_families(tmp_path):
    csv_path = tmp_path / "flows.csv"
    fieldnames = [f" {column}" for column in FEATURE_COLUMNS] + [" Label"]
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for index in range(12):
            writer.writerow(
                {
                    **{f" {column}": str(index + 1) for column in FEATURE_COLUMNS},
                    " Label": "BENIGN",
                }
            )
        for index in range(4):
            writer.writerow(
                {
                    **{f" {column}": str(index + 20) for column in FEATURE_COLUMNS},
                    " Label": "DoS Hulk",
                }
            )
        for index in range(2):
            writer.writerow(
                {
                    **{f" {column}": str(index + 30) for column in FEATURE_COLUMNS},
                    " Label": "PortScan",
                }
            )
        for index in range(3):
            writer.writerow(
                {
                    **{f" {column}": str(index + 40) for column in FEATURE_COLUMNS},
                    " Label": "DDoS",
                }
            )
        for index in range(2):
            writer.writerow(
                {
                    **{f" {column}": str(index + 50) for column in FEATURE_COLUMNS},
                    " Label": "DoS GoldenEye",
                }
            )

    features, labels, counts, rows_scanned = collect_training_sample(tmp_path)

    assert features.shape == (23, len(FEATURE_COLUMNS))
    assert labels.tolist().count("BENIGN") == 12
    assert labels.tolist().count("DoS Hulk") == 4
    assert labels.tolist().count("PortScan") == 2
    assert labels.tolist().count("DDoS") == 3
    assert labels.tolist().count("DoS GoldenEye") == 2
    assert counts == {"BENIGN": 12, "DoS Hulk": 4, "PortScan": 2, "DDoS": 3, "DoS GoldenEye": 2}
    assert rows_scanned == 23


def test_training_loader_requires_benign_and_two_attack_labels(tmp_path):
    csv_path = tmp_path / "flows.csv"
    fieldnames = [f" {column}" for column in FEATURE_COLUMNS] + [" Label"]
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for label in ("DDoS", "PortScan", "DoS Hulk") * 2:
            writer.writerow(
                {
                    **{f" {column}": "1" for column in FEATURE_COLUMNS},
                    " Label": label,
                }
            )

    with pytest.raises(ValueError, match="missing BENIGN: True"):
        collect_training_sample(tmp_path)
