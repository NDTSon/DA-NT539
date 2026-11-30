from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Mapping

import numpy as np


FEATURE_COLUMNS = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
)

SUPPORTED_MODEL_PROTOCOLS = frozenset({"TCP"})

PROTOCOL_CATEGORIES = {
    "TCP": "TCP",
    "6": "TCP",
    "UDP": "UDP",
    "17": "UDP",
    "ICMP": "ICMP",
    "1": "ICMP",
    "ICMPV6": "ICMP",
    "IPV6-ICMP": "ICMP",
    "58": "ICMP",
}


def _number(value: Any) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return 0.0
    return result if math.isfinite(result) else 0.0


def _transform(values: list[float]) -> np.ndarray:
    features = np.asarray(values, dtype=np.float64)
    features[1:] = np.log1p(np.clip(features[1:], 0.0, 1e15))
    return features


def cicids_features(row: Mapping[str, Any]) -> np.ndarray:
    values = [_number(row.get(column)) for column in FEATURE_COLUMNS]
    return _transform(values)


def _protocol(event: Mapping[str, Any]) -> str:
    name = str(event.get("proto", "")).strip().upper()
    return PROTOCOL_CATEGORIES.get(name, "OTHER")


def suricata_flow_traffic(event: Mapping[str, Any]) -> tuple[str, float, float] | None:
    flow = event.get("flow")
    if not isinstance(flow, Mapping):
        return None

    packets = max(_number(flow.get("pkts_toserver")), 0.0) + max(
        _number(flow.get("pkts_toclient")), 0.0
    )
    byte_count = max(_number(flow.get("bytes_toserver")), 0.0) + max(
        _number(flow.get("bytes_toclient")), 0.0
    )
    return _protocol(event), byte_count, packets


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def suricata_features(event: Mapping[str, Any]) -> tuple[np.ndarray, str] | None:
    flow = event.get("flow")
    if not isinstance(flow, Mapping):
        return None

    protocol_name = _protocol(event)
    duration_seconds = max(_number(flow.get("age")), 0.0)
    start = _timestamp(flow.get("start"))
    end = _timestamp(flow.get("end"))
    if start is not None and end is not None:
        try:
            duration_seconds = max((end - start).total_seconds(), 0.0)
        except TypeError:
            pass

    forward_packets = max(_number(flow.get("pkts_toserver")), 0.0)
    backward_packets = max(_number(flow.get("pkts_toclient")), 0.0)
    forward_bytes = max(_number(flow.get("bytes_toserver")), 0.0)
    backward_bytes = max(_number(flow.get("bytes_toclient")), 0.0)
    duration_for_rates = max(duration_seconds, 1e-6)
    total_bytes = forward_bytes + backward_bytes
    total_packets = forward_packets + backward_packets

    values = [
        _number(event.get("dest_port")),
        duration_seconds * 1_000_000,
        forward_packets,
        backward_packets,
        forward_bytes,
        backward_bytes,
        total_bytes / duration_for_rates,
        total_packets / duration_for_rates,
    ]
    return _transform(values), protocol_name
