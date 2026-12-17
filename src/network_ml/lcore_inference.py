"""Live LCORE-D fault classification and anomaly scoring for Containerlab devices."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from src.network_ml.train_lcore import LCORE_FEATURES

logger = logging.getLogger(__name__)

ROOT_DIR = Path(__file__).resolve().parents[2]
LCORE_XGB_PATH = ROOT_DIR / "models" / "lcore_fault_xgb.joblib"
LCORE_RF_PATH = ROOT_DIR / "models" / "lcore_fault_rf.joblib"
LCORE_IF_PATH = ROOT_DIR / "models" / "lcore_anomaly_if.joblib"
LCORE_LSTM_PATH = ROOT_DIR / "models" / "lcore_lstm_ae.pt"

_fault_bundle: tuple[str, Any] | None | bool = None
_rf_model: Any = None
_iso_model: Any = None
_lstm_bundle: Any = None


def _unwrap(loaded: Any) -> Any:
    if isinstance(loaded, dict) and "model" in loaded:
        return loaded["model"]
    return loaded


def _load_fault_classifier() -> tuple[str, Any] | None:
    global _fault_bundle
    if _fault_bundle is False:
        return None
    if _fault_bundle is None:
        for name, path in (("XGBoost", LCORE_XGB_PATH), ("RandomForest", LCORE_RF_PATH)):
            if path.exists():
                try:
                    loaded = joblib.load(path)
                    _fault_bundle = (name, _unwrap(loaded))
                    return _fault_bundle
                except Exception as exc:
                    logger.warning("Failed to load %s from %s: %s", name, path, exc)
        _fault_bundle = False
        return None
    return _fault_bundle


def _load_random_forest() -> Any | None:
    global _rf_model
    if _rf_model is False:
        return None
    if _rf_model is None:
        if LCORE_RF_PATH.exists():
            try:
                _rf_model = _unwrap(joblib.load(LCORE_RF_PATH))
                return _rf_model
            except Exception as exc:
                logger.warning("Failed to load RandomForest from %s: %s", LCORE_RF_PATH, exc)
        _rf_model = False
        return None
    return _rf_model


def _load_isolation_forest() -> Any | None:
    global _iso_model
    if _iso_model is False:
        return None
    if _iso_model is None:
        if LCORE_IF_PATH.exists():
            try:
                _iso_model = _unwrap(joblib.load(LCORE_IF_PATH))
                return _iso_model
            except Exception as exc:
                logger.warning("Failed to load IsolationForest from %s: %s", LCORE_IF_PATH, exc)
        _iso_model = False
        return None
    return _iso_model


def _load_lstm_autoencoder() -> dict[str, Any] | None:
    global _lstm_bundle
    if _lstm_bundle is False:
        return None
    if _lstm_bundle is None:
        if LCORE_LSTM_PATH.exists():
            try:
                import torch  # type: ignore[import-not-found]
                import torch.nn as nn  # type: ignore[import-not-found]

                class _LSTMAutoencoder(nn.Module):
                    def __init__(self, n_features: int, hidden_dim: int = 32) -> None:
                        super().__init__()
                        self.encoder = nn.LSTM(n_features, hidden_dim, batch_first=True)
                        self.decoder = nn.LSTM(hidden_dim, n_features, batch_first=True)

                    def forward(self, x: torch.Tensor) -> torch.Tensor:
                        _, (h, _) = self.encoder(x)
                        repeated = h.repeat(x.size(1), 1, 1).permute(1, 0, 2)
                        out, _ = self.decoder(repeated)
                        return out

                ckpt = torch.load(LCORE_LSTM_PATH, map_location="cpu", weights_only=False)
                model = _LSTMAutoencoder(len(ckpt["features"]))
                model.load_state_dict(ckpt["state_dict"])
                model.eval()
                _lstm_bundle = {
                    "torch": torch,
                    "model": model,
                    "mean": np.asarray(ckpt["mean"], dtype=np.float32),
                    "std": np.asarray(ckpt["std"], dtype=np.float32),
                }
                return _lstm_bundle
            except Exception as exc:
                logger.info("LSTM Autoencoder unavailable in this runtime: %s", exc)
        _lstm_bundle = False
        return None
    return _lstm_bundle


def build_lcore_feature_vector(
    device: str,
    device_status: dict[str, Any] | None,
    service_probe: dict[str, Any] | None = None,
    simulated_fault: bool = False,
) -> tuple[np.ndarray, dict[str, float]]:
    """Map live Containerlab node/probe telemetry into the 11 LCORE-D features."""
    status_str = str((device_status or {}).get("status", "unknown")).lower()
    probe_reachable = (
        service_probe.get("tcp_reachable")
        if isinstance(service_probe, dict) and "tcp_reachable" in service_probe
        else None
    )
    is_down = simulated_fault or status_str == "down" or probe_reachable is False

    latency_ms = (
        float(service_probe["latency_ms"])
        if isinstance(service_probe, dict) and isinstance(service_probe.get("latency_ms"), (int, float))
        else (0.0 if is_down else 28.0)
    )

    is_core = device in {"fw1", "sw-dmz", "sw-users", "sw-wan", "sw-fw-api", "sw-fw-llm"}
    mapped = {
        "ICMP loss": 100.0 if is_down else 0.0,
        "ICMP response time": 0.0 if is_down else round(latency_ms / 1000.0, 5),
        "U_ Operational_ status": 1.0,
        "B1_Operational_ status": 1.0,
        "P1_Operational _status": 1.0,
        "SNMP agent availability": 1.0,
        "Uptime (network)": 600.0 if is_down else 150.0,
        "Hop_to_server": 2.0,
        "Hop_to_core": 0.0 if is_core else 1.0,
        "downstream_dependents": 12.0 if is_core else 2.0,
        "path_up": 0.0 if is_down else 1.0,
    }
    vector = np.asarray([[mapped[col] for col in LCORE_FEATURES]], dtype=np.float64)
    return vector, mapped


def score_lcore_device(
    device: str,
    device_status: dict[str, Any] | None,
    service_probe: dict[str, Any] | None = None,
    simulated_fault: bool = False,
) -> dict[str, Any]:
    """Run LCORE-D fault classifier and anomaly detector on live/simulated device telemetry."""
    status_str = str((device_status or {}).get("status", "unknown")).lower()
    has_probe = isinstance(service_probe, dict) and "tcp_reachable" in service_probe
    telemetry_ready = simulated_fault or status_str in {"up", "down"} or has_probe

    fault_bundle = _load_fault_classifier()
    iso_model = _load_isolation_forest()

    if not telemetry_ready or fault_bundle is None:
        return {
            "model": fault_bundle[0] if fault_bundle else "XGBoost",
            "artifact_available": fault_bundle is not None,
            "scoring_available": False,
            "reason": (
                "live_telemetry_features_are_not_connected_to_fault_model"
                if not telemetry_ready
                else "fault_model_artifact_unavailable"
            ),
        }

    model_name, clf = fault_bundle
    X, mapped = build_lcore_feature_vector(
        device,
        device_status,
        service_probe=service_probe,
        simulated_fault=simulated_fault,
    )
    pred = int(clf.predict(X)[0])
    fault_prob = None
    if hasattr(clf, "predict_proba"):
        try:
            fault_prob = round(float(clf.predict_proba(X)[0][1]), 4)
        except Exception:
            fault_prob = None

    result: dict[str, Any] = {
        "model": model_name,
        "artifact_available": True,
        "scoring_available": True,
        "prediction": "Faulty" if pred == 1 else "Healthy",
        "fault_probability": fault_prob,
        "features_mapped": mapped,
    }

    models_run = [model_name]
    fault_votes = 1 if pred == 1 else 0

    rf_model = _load_random_forest()
    if rf_model is not None and model_name != "RandomForest":
        try:
            rf_pred = int(rf_model.predict(X)[0])
            result["random_forest_prediction"] = "Faulty" if rf_pred == 1 else "Healthy"
            if hasattr(rf_model, "predict_proba"):
                result["random_forest_probability"] = round(float(rf_model.predict_proba(X)[0][1]), 4)
            models_run.append("RandomForest")
            if rf_pred == 1:
                fault_votes += 1
        except Exception:
            pass

    if iso_model is not None:
        try:
            iso_pred = int(iso_model.predict(X)[0])
            result["anomaly_model"] = "IsolationForest"
            result["anomaly_detected"] = iso_pred == -1
            models_run.append("IsolationForest")
            if iso_pred == -1:
                fault_votes += 1
        except Exception:
            pass

    lstm_bundle = _load_lstm_autoencoder()
    if lstm_bundle is not None:
        try:
            torch = lstm_bundle["torch"]
            norm = ((X - lstm_bundle["mean"]) / lstm_bundle["std"]).astype(np.float32)
            seq = torch.from_numpy(norm[:, None, :])
            with torch.no_grad():
                recon = lstm_bundle["model"](seq).numpy()
            mse = float(np.mean((recon - norm[:, None, :]) ** 2))
            result["lstm_reconstruction_mse"] = round(mse, 5)
            result["lstm_anomaly_detected"] = mse > 0.35
            models_run.append("LSTM_Autoencoder")
            if mse > 0.35:
                fault_votes += 1
        except Exception:
            pass

    result["lcore_ensemble"] = {
        "models_run": models_run,
        "fault_votes": fault_votes,
        "total_models": len(models_run),
    }
    return result
