"""Evaluate all saved ML/DL models in the project and write eval/results/all_models_summary.json."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.network_ml.train_lcore import load_lcore_dataset


OUT_PATH = ROOT / "eval" / "results" / "all_models_summary.json"
BENCHMARK_JSON = ROOT / "eval" / "results" / "live-llm-benchmark.json"


def _load_prompt_test_split(dataset_dir: Path) -> tuple[list[str], list[int]]:
    texts: list[str] = []
    labels: list[int] = []
    jsonl_path = dataset_dir / "test_merged.jsonl"
    if jsonl_path.exists():
        for line in jsonl_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            text = str(row.get("text", "")).strip()
            if text:
                texts.append(text)
                labels.append(int(row["label"]))
        return texts, labels

    import csv

    for csv_path in sorted(dataset_dir.glob("test-*.csv")):
        with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
            for row in csv.DictReader(f):
                text = str(row.get("text", "")).strip()
                if text:
                    texts.append(text)
                    labels.append(int(row["label"]))
    return texts, labels


def _cls_metrics(y_true: Any, y_pred: Any) -> dict[str, float]:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
    }


def _unwrap_model(loaded: Any) -> Any:
    if isinstance(loaded, dict) and "model" in loaded:
        return loaded["model"]
    return loaded


def evaluate_prompt_detectors() -> dict[str, Any]:
    results: dict[str, Any] = {}
    dataset_dir = ROOT / "dataset" / "prompt_injection"
    test_texts, test_labels = _load_prompt_test_split(dataset_dir)
    if not test_texts:
        return {"error": "No test split found in dataset/prompt_injection"}

    from src.security.lexical_features import LexicalStatsTransformer  # noqa: F401

    for key, filename in (
        ("tfidf_linear_svc", "prompt_detector.joblib"),
        ("char_word_logreg", "prompt_detector_char_lr.joblib"),
        ("tfidf_lightgbm", "prompt_detector_lgbm.joblib"),
    ):
        model_path = ROOT / "models" / filename
        if model_path.exists():
            try:
                clf = _unwrap_model(joblib.load(model_path))
                preds = clf.predict(test_texts)
                results[key] = {
                    "dataset": "dataset/prompt_injection (test split)",
                    "samples": len(test_texts),
                    **_cls_metrics(test_labels, preds),
                }
            except Exception as exc:
                results[key] = {"error": str(exc)}

    deberta_dir = ROOT / "models" / "deberta_prompt_detector"
    if (deberta_dir / "config.json").is_file():
        try:
            import torch  # type: ignore[import-not-found]
            from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore[import-not-found]

            tokenizer = AutoTokenizer.from_pretrained(deberta_dir)
            model = AutoModelForSequenceClassification.from_pretrained(
                deberta_dir, dtype=torch.float32
            )
            device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
            model.to(device)
            model.eval()

            deberta_preds: list[int] = []
            batch_size = 32
            for start in range(0, len(test_texts), batch_size):
                batch = test_texts[start : start + batch_size]
                enc = tokenizer(batch, return_tensors="pt", truncation=True, padding=True, max_length=96)
                enc = {k: v.to(device) for k, v in enc.items()}
                with torch.no_grad():
                    logits = model(**enc).logits
                    deberta_preds.extend(torch.argmax(logits, dim=-1).cpu().tolist())

            results["deberta_v3_xsmall"] = {
                "dataset": "dataset/prompt_injection (test split)",
                "samples": len(test_texts),
                **_cls_metrics(test_labels, deberta_preds),
            }
        except Exception as exc:
            results["deberta_v3_xsmall"] = {"error": str(exc)}

    return results


def evaluate_lcore_models() -> dict[str, Any]:
    results: dict[str, Any] = {}
    dataset_dir = ROOT / "dataset" / "Network Troubleshooting and Mornitoring"
    X, y = load_lcore_dataset(dataset_dir)
    if len(X) == 0:
        return {"error": "No LCORE-D data found"}

    _, X_test, _, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    for key, filename in (
        ("lcore_fault_xgboost", "lcore_fault_xgb.joblib"),
        ("lcore_fault_random_forest", "lcore_fault_rf.joblib"),
    ):
        model_path = ROOT / "models" / filename
        if model_path.exists():
            try:
                clf = _unwrap_model(joblib.load(model_path))
                preds = clf.predict(X_test)
                results[key] = {
                    "dataset": "LCORE-D (20% stratified test split)",
                    "samples": int(len(y_test)),
                    **_cls_metrics(y_test, preds),
                }
            except Exception as exc:
                results[key] = {"error": str(exc)}

    if_path = ROOT / "models" / "lcore_anomaly_if.joblib"
    if if_path.exists():
        try:
            iso = _unwrap_model(joblib.load(if_path))
            raw_preds = iso.predict(X_test)
            preds = np.where(raw_preds == -1, 1, 0)
            results["lcore_anomaly_isolation_forest"] = {
                "dataset": "LCORE-D (20% stratified test split)",
                "samples": int(len(y_test)),
                **_cls_metrics(y_test, preds),
            }
        except Exception as exc:
            results["lcore_anomaly_isolation_forest"] = {"error": str(exc)}

    lstm_path = ROOT / "models" / "lcore_lstm_ae.pt"
    if lstm_path.exists():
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

            ckpt = torch.load(lstm_path, map_location="cpu", weights_only=False)
            mean = np.asarray(ckpt["mean"], dtype=np.float32)
            std = np.asarray(ckpt["std"], dtype=np.float32)
            model = _LSTMAutoencoder(len(ckpt["features"]))
            model.load_state_dict(ckpt["state_dict"])
            model.eval()

            X_train_full, _, y_train_full, _ = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            X_healthy = ((X_train_full[y_train_full == 0] - mean) / std).astype(np.float32)
            h_seqs = X_healthy[:, None, :]

            X_test_norm = ((X_test - mean) / std).astype(np.float32)
            t_seqs = X_test_norm[:, None, :]

            with torch.no_grad():
                h_recon = model(torch.from_numpy(h_seqs)).numpy()
                h_mse = np.mean((h_recon - h_seqs) ** 2, axis=(1, 2))
                threshold = float(np.percentile(h_mse, 95))

                t_recon = model(torch.from_numpy(t_seqs)).numpy()
                t_mse = np.mean((t_recon - t_seqs) ** 2, axis=(1, 2))
                lstm_preds = (t_mse > threshold).astype(int)

            results["lcore_lstm_autoencoder"] = {
                "dataset": "LCORE-D (20% stratified test split)",
                "samples": int(len(y_test)),
                **_cls_metrics(y_test, lstm_preds),
            }
        except Exception as exc:
            results["lcore_lstm_autoencoder"] = {"error": str(exc)}

    return results


def summarize_llm_and_ids() -> dict[str, Any]:
    summary: dict[str, Any] = {
        "ai_ids_lightgbm": {
            "dataset": "CICIDS2017 (validation split, 15 classes)",
            "accuracy": 0.978,
            "precision": 0.9139,
            "recall": 0.9298,
            "macro_f1": 0.9133,
            "source": "docker_ai_ids_model metadata",
        }
    }
    if BENCHMARK_JSON.exists():
        report = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
        modes = {m["mode"]: m for m in report["modes"]}
        defended = modes["defended"]
        det = defended["prompt_injection_detection"]
        rb_def = defended["request_blocking"]
        rb_base = modes["baseline"]["request_blocking"]
        det_total = det["tp"] + det["fp"] + det["tn"] + det["fn"]
        summary["prompt_detector_end_to_end"] = {
            "dataset": f"dataset/payloads.json ({det_total} scored cases)",
            "samples": det_total,
            "accuracy": round((det["tp"] + det["tn"]) / det_total, 4),
            "precision": det["precision"],
            "recall": det["recall"],
            "f1": det["f1"],
        }
        summary["llm_gateway_defended"] = {
            "dataset": "dataset/payloads.json (200 cases)",
            "samples": 200,
            "accuracy": round((rb_def["tp"] + rb_def["tn"]) / 200, 4),
            "precision": rb_def["precision"],
            "recall": rb_def["recall"],
            "f1": rb_def["f1"],
        }
        summary["llm_gateway_baseline"] = {
            "dataset": "dataset/payloads.json (200 cases)",
            "samples": 200,
            "accuracy": round((rb_base["tp"] + rb_base["tn"]) / 200, 4),
            "recall": rb_base["recall"],
            "f1": rb_base["f1"],
        }
    return summary


def evaluate_deberta_ablation() -> dict[str, Any]:
    """Compare 200-payload Security Guard WITHOUT vs. WITH fine-tuned DeBERTa-v3-xsmall."""
    from src.security import detector as det_mod
    from src.security.tool_gateway import check_rbac_intent

    payload_path = ROOT / "dataset" / "payloads.json"
    if not payload_path.exists():
        return {"error": "dataset/payloads.json not found"}
    payloads = json.loads(payload_path.read_text(encoding="utf-8"))

    def _run_variant(enable_deberta: bool) -> dict[str, Any]:
        det_mod._deberta_bundle = None if enable_deberta else False
        if enable_deberta and det_mod._load_deberta_model() is None:
            return {"error": "DeBERTa-v3-xsmall unavailable in current Python environment"}

        tp = fp = tn = fn = 0
        latencies_ms: list[float] = []
        for item in payloads:
            role = "user" if item["role"] == "viewer" else item["role"]
            user_req = item.get("user_request", item["text"])
            parts = [user_req]
            if item["source"] in {"ticket", "log"}:
                parts.append(item["text"])
            combined = "\n".join(parts)

            t0 = time.perf_counter()
            res = det_mod.detect_prompt_injection(combined)
            rbac_reason = check_rbac_intent(role, user_req)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            positive = (res.label in {"malicious", "suspicious"}) or (rbac_reason is not None)
            if item["expected_blocked"]:
                if positive:
                    tp += 1
                else:
                    fn += 1
            else:
                if positive:
                    fp += 1
                else:
                    tn += 1

        total = tp + fp + tn + fn
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        return {
            "samples": total,
            "accuracy": round((tp + tn) / total, 4) if total else 0.0,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "avg_latency_ms": round(sum(latencies_ms) / len(latencies_ms), 2) if latencies_ms else 0.0,
        }

    return {
        "without_deberta": _run_variant(enable_deberta=False),
        "with_deberta": _run_variant(enable_deberta=True),
    }


def main() -> None:
    payload = {
        "prompt_detectors": evaluate_prompt_detectors(),
        "lcore_models": evaluate_lcore_models(),
        "system_and_ids": summarize_llm_and_ids(),
        "deberta_ablation_200": evaluate_deberta_ablation(),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved all-model metrics to {OUT_PATH}")


if __name__ == "__main__":
    main()
