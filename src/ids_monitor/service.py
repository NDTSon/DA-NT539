from __future__ import annotations

import json
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import joblib
from fastapi import FastAPI
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

from src.ids_monitor.features import (
    SUPPORTED_MODEL_PROTOCOLS,
    suricata_features,
    suricata_flow_traffic,
)
from src.ids_monitor.train import train_model


logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("ai_ids")

EVE_LOG_PATH = Path(os.getenv("EVE_LOG_PATH", "/var/log/suricata/eve.json"))
DATASET_DIR = Path(os.getenv("DATASET_DIR", "/dataset/IDS"))
MODEL_PATH = Path(os.getenv("MODEL_PATH", "/models/cicids2017_multiclass.joblib"))
ATTACK_THRESHOLD = float(os.getenv("ATTACK_THRESHOLD", "0.5"))
POLL_INTERVAL_SECONDS = max(float(os.getenv("POLL_INTERVAL_SECONDS", "0.5")), 0.1)

EVE_EVENTS = Counter(
    "ai_ids_eve_events_processed",
    "Suricata EVE events processed by the AI IDS service.",
    ["event_type"],
)
FLOW_PREDICTIONS = Counter(
    "ai_ids_flow_predictions",
    "Suricata flows classified by attack type by the CICIDS-trained model.",
    ["attack_type", "protocol"],
)
FLOW_RECORDS = Counter(
    "ai_ids_flow_records",
    "Suricata network flows observed by the AI IDS service.",
    ["protocol"],
)
FLOW_PACKETS = Counter(
    "ai_ids_flow_packets",
    "Packets observed in Suricata network flows.",
    ["protocol"],
)
FLOW_BYTES = Counter(
    "ai_ids_flow_bytes",
    "Bytes observed in Suricata network flows.",
    ["protocol"],
)
SURICATA_ALERTS = Counter(
    "ai_ids_suricata_alerts",
    "Suricata signature alerts observed by the AI IDS service.",
    ["severity"],
)
SKIPPED_EVENTS = Counter(
    "ai_ids_skipped_events",
    "EVE records skipped by the AI IDS service.",
    ["reason"],
)
FILE_ERRORS = Counter("ai_ids_eve_file_errors", "EVE log read errors.")
ATTACK_PROBABILITY = Gauge(
    "ai_ids_last_attack_probability",
    "Attack probability for the most recently classified flow.",
)
LAST_EVENT_TIMESTAMP = Gauge(
    "ai_ids_last_flow_timestamp_seconds",
    "Unix timestamp of the most recently classified Suricata flow.",
)
MODEL_INFO = Gauge(
    "ai_ids_model_info",
    "Loaded CICIDS model metadata.",
    ["dataset", "version", "threshold"],
)
MODEL_VALIDATION = Gauge(
    "ai_ids_model_validation_score",
    "Held-out validation metrics calculated during model training.",
    ["metric"],
)
MODEL_SAMPLES = Gauge(
    "ai_ids_model_training_samples",
    "Number of sampled CICIDS training flows by attack type.",
    ["class"],
)
LATEST_AI_ATTACK = Gauge(
    "ai_ids_last_attack_info",
    "Most recent AI-classified attack and its network endpoints.",
    ["attack_type", "src_ip", "dest_ip"],
)
LATEST_SURICATA_ALERT = Gauge(
    "ai_ids_last_suricata_alert_info",
    "Most recent Suricata signature alert and its network endpoints.",
    ["signature", "src_ip", "dest_ip", "severity"],
)
PREDICTION_LATENCY = Histogram(
    "ai_ids_prediction_latency_seconds",
    "AI model inference time per Suricata flow.",
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0),
)


class EVEModelMonitor:
    def __init__(self) -> None:
        self.model: Any = None
        self.metadata: dict[str, Any] = {}
        self.last_attack_labels: tuple[str, str, str] | None = None
        self.last_alert_labels: tuple[str, str, str, str] | None = None
        self.offset = 0
        self.file_identity: tuple[int, int] | None = None
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None

    def load_model(self) -> None:
        if MODEL_PATH.exists():
            bundle = joblib.load(MODEL_PATH)
            model = bundle.get("model")
            if (
                bundle.get("schema_version") != 2
                or not hasattr(model, "predict_proba")
                or "BENIGN" not in {str(label) for label in getattr(model, "classes_", ())}
            ):
                raise ValueError(f"Unsupported AI IDS model artifact: {MODEL_PATH}")
        else:
            logger.info("No trained model found; training from CICIDS2017 at %s", DATASET_DIR)
            bundle = train_model(DATASET_DIR, MODEL_PATH)

        self.model = bundle["model"]
        self.metadata = bundle["metadata"]
        MODEL_INFO.labels(
            dataset=str(self.metadata["dataset"]),
            version=str(self.metadata["version"]),
            threshold=str(ATTACK_THRESHOLD),
        ).set(1)
        for metric, value in self.metadata.get("validation", {}).items():
            MODEL_VALIDATION.labels(metric=metric).set(float(value))
        for label, count in self.metadata.get("sample_counts", {}).items():
            MODEL_SAMPLES.labels(**{"class": label}).set(int(count))
        logger.info(
            "AI IDS model ready: version=%s validation=%s",
            self.metadata["version"],
            self.metadata.get("validation", {}),
        )

    def start(self) -> None:
        if self.model is None:
            raise RuntimeError("AI IDS model must be loaded before starting the EVE monitor")
        self.stop_event.clear()
        self.worker = threading.Thread(target=self._follow_eve, name="eve-monitor", daemon=True)
        self.worker.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.worker is not None:
            self.worker.join(timeout=3)

    def _follow_eve(self) -> None:
        while not self.stop_event.wait(POLL_INTERVAL_SECONDS):
            try:
                self._read_new_records()
            except OSError:
                FILE_ERRORS.inc()
                logger.exception("Could not read Suricata EVE log at %s", EVE_LOG_PATH)

    def _read_new_records(self) -> None:
        try:
            stat = EVE_LOG_PATH.stat()
        except FileNotFoundError:
            return

        identity = (stat.st_dev, stat.st_ino)
        if identity != self.file_identity or stat.st_size < self.offset:
            self.file_identity = identity
            self.offset = 0

        with EVE_LOG_PATH.open("rb") as source:
            source.seek(self.offset)
            while True:
                line = source.readline()
                if not line or not line.endswith(b"\n"):
                    break
                self.offset += len(line)
                try:
                    event = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    SKIPPED_EVENTS.labels(reason="invalid_json").inc()
                    continue
                if isinstance(event, dict):
                    self.process_event(event)

    def process_event(self, event: dict[str, Any]) -> None:
        event_type = event.get("event_type")
        if event_type == "flow":
            self._process_flow(event)
        elif event_type == "alert":
            self._process_alert(event)

    def _process_flow(self, event: dict[str, Any]) -> None:
        feature_result = suricata_features(event)
        if feature_result is None:
            SKIPPED_EVENTS.labels(reason="missing_flow").inc()
            return

        features, protocol = feature_result
        traffic = suricata_flow_traffic(event)
        if traffic is not None:
            _, byte_count, packet_count = traffic
            FLOW_RECORDS.labels(protocol=protocol).inc()
            FLOW_BYTES.labels(protocol=protocol).inc(byte_count)
            FLOW_PACKETS.labels(protocol=protocol).inc(packet_count)
        EVE_EVENTS.labels(event_type="flow").inc()

        if protocol not in SUPPORTED_MODEL_PROTOCOLS:
            SKIPPED_EVENTS.labels(reason="unsupported_protocol").inc()
            return

        try:
            started = time.perf_counter()
            probabilities = self.model.predict_proba(features.reshape(1, -1))[0]
            PREDICTION_LATENCY.observe(time.perf_counter() - started)
            classes = [str(label) for label in self.model.classes_]
            benign_probability = float(probabilities[classes.index("BENIGN")])
            attack_probability = min(max(1.0 - benign_probability, 0.0), 1.0)
            attack_classes = [
                (label, float(probabilities[index]))
                for index, label in enumerate(classes)
                if label != "BENIGN"
            ]
            if not attack_classes:
                raise ValueError("The loaded model has no attack classes")
            attack_type = max(attack_classes, key=lambda item: item[1])[0]
        except (IndexError, TypeError, ValueError):
            SKIPPED_EVENTS.labels(reason="inference_error").inc()
            logger.exception("Could not classify a Suricata flow")
            return

        detected_type = attack_type if attack_probability >= ATTACK_THRESHOLD else "BENIGN"
        FLOW_PREDICTIONS.labels(attack_type=detected_type, protocol=protocol).inc()
        ATTACK_PROBABILITY.set(attack_probability)
        if detected_type != "BENIGN":
            labels = (
                detected_type,
                self._ip_label(event.get("src_ip")),
                self._ip_label(event.get("dest_ip")),
            )
            if self.last_attack_labels is not None:
                LATEST_AI_ATTACK.remove(*self.last_attack_labels)
            LATEST_AI_ATTACK.labels(*labels).set(1)
            self.last_attack_labels = labels
        event_time = event.get("timestamp")
        if isinstance(event_time, str):
            try:
                parsed = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
                LAST_EVENT_TIMESTAMP.set(parsed.timestamp())
            except ValueError:
                pass

    def _process_alert(self, event: dict[str, Any]) -> None:
        alert = event.get("alert")
        if not isinstance(alert, dict):
            SKIPPED_EVENTS.labels(reason="missing_alert").inc()
            return
        severity = str(alert.get("severity", "unknown"))
        if severity not in {"1", "2", "3", "4"}:
            severity = "unknown"
        SURICATA_ALERTS.labels(severity=severity).inc()
        EVE_EVENTS.labels(event_type="alert").inc()
        signature = str(alert.get("signature", "unknown")).strip()[:120] or "unknown"
        labels = (
            signature,
            self._ip_label(event.get("src_ip")),
            self._ip_label(event.get("dest_ip")),
            severity,
        )
        if self.last_alert_labels is not None:
            LATEST_SURICATA_ALERT.remove(*self.last_alert_labels)
        LATEST_SURICATA_ALERT.labels(*labels).set(1)
        self.last_alert_labels = labels

    @staticmethod
    def _ip_label(value: Any) -> str:
        try:
            return str(ip_address(value))
        except (TypeError, ValueError):
            return "unknown"


monitor = EVEModelMonitor()


@asynccontextmanager
async def lifespan(_: FastAPI):
    monitor.load_model()
    monitor.start()
    try:
        yield
    finally:
        monitor.stop()


app = FastAPI(title="CICIDS AI IDS Exporter", lifespan=lifespan)


@app.get("/healthz")
def health() -> dict[str, Any]:
    return {
        "status": "ok" if monitor.model is not None else "starting",
        "model": monitor.metadata,
        "eve_log": str(EVE_LOG_PATH),
        "offset_bytes": monitor.offset,
    }


@app.get("/metrics")
def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
