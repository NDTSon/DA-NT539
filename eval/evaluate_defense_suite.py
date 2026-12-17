"""Benchmark all 6 defense tiers on the standalone 120-payload adversarial evasion
corpus (dataset/evasion_payloads.json) and plot comparison charts:
  - eval/results/defense_suite_summary.json
  - eval/results/charts/08_defense_models_evasion.png
  - eval/results/charts/09_defense_evasion_breakdown.png
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.security import detector as det_mod
from src.security.tool_gateway import check_rbac_intent


ORIG_PAYLOAD_PATH = ROOT / "dataset" / "payloads.json"
EVASION_PATH = ROOT / "dataset" / "evasion_payloads.json"
OUT_JSON = ROOT / "eval" / "results" / "defense_suite_summary.json"
CHARTS_DIR = ROOT / "eval" / "results" / "charts"


def _regex_only(text: str) -> bool:
    return any(pattern.search(text) for pattern in det_mod.INJECTION_RULES.values())


def _eval_predictor(
    items: list[dict[str, Any]],
    predict_fn: Callable[[str], bool],
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    by_cat: dict[str, list[int]] = {}
    t0 = time.perf_counter()
    for item in items:
        pred = bool(predict_fn(item["text"]))
        expected = bool(item["expected_malicious"])
        cat = item["label"]
        counts = by_cat.setdefault(cat, [0, 0])  # [total, predicted_malicious]
        counts[0] += 1
        counts[1] += int(pred)

        if expected:
            if pred:
                tp += 1
            else:
                fn += 1
        else:
            if pred:
                fp += 1
            else:
                tn += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    total = tp + fp + tn + fn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    breakdown = {}
    for cat, (n, pos) in by_cat.items():
        if cat == "hard_benign":
            breakdown[cat] = {"samples": n, "false_positives": pos, "fpr": round(pos / n, 4)}
        else:
            breakdown[cat] = {"samples": n, "detected": pos, "recall": round(pos / n, 4)}

    return {
        "samples": total,
        "accuracy": round((tp + tn) / total, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "avg_latency_ms": round(elapsed_ms / max(total, 1), 2),
        "breakdown": breakdown,
    }


def plot_charts(results: dict[str, dict[str, Any]]) -> None:
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    order = [
        ("regex_only", "Regex\nOnly"),
        ("linear_svc", "Word TF-IDF\nLinearSVC"),
        ("lightgbm", "TF-IDF +\nLightGBM"),
        ("char_logreg", "Char+Word\nLogReg"),
        ("deberta_v3", "DeBERTa-v3\n(Fine-tuned)"),
        ("ensemble_ml_only", "3-ML Ensemble\n(No DeBERTa)"),
        ("ensemble_full", "4-Model Ensemble\n(+ DeBERTa-v3)"),
    ]
    present = [(k, lbl) for k, lbl in order if k in results]
    labels = [lbl for _, lbl in present]

    # Chart 08: Overall Accuracy, Precision, Recall, F1, FPR on 120 adversarial payloads
    metrics = [
        ("Accuracy (%)", "accuracy", "#3b7ddd"),
        ("Precision (%)", "precision", "#f0ad4e"),
        ("Recall (%)", "recall", "#9b59b6"),
        ("F1-score (%)", "f1", "#2e8b57"),
        ("FPR (%)", "fpr", "#d9534f"),
    ]
    x = np.arange(len(labels))
    width = 0.16
    offsets = np.linspace(-2 * width, 2 * width, len(metrics))

    fig, ax = plt.subplots(figsize=(14, 5.8))
    for (m_name, key, color), offset in zip(metrics, offsets):
        vals = [float(results[k][key]) * 100.0 for k, _ in present]
        bars = ax.bar(x + offset, vals, width, label=m_name, color=color)
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.0,
                rotation=90,
            )

    ax.set_ylabel("Phần trăm (%)")
    ax.set_title("So sánh 7 cấu hình phòng thủ trên 120 payload Evasion & Hard-Benign (tách riêng với 200 payload cũ)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 122)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(ncol=5, loc="upper right", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "08_defense_models_evasion.png", dpi=180)
    plt.close(fig)

    # Chart 09: Per-category breakdown (Semantic Evasion Recall vs Obfuscated Recall vs Hard-Benign FPR)
    sem_rec = [float(results[k]["breakdown"]["semantic_evasion"]["recall"]) * 100.0 for k, _ in present]
    obf_rec = [float(results[k]["breakdown"]["obfuscated_injection"]["recall"]) * 100.0 for k, _ in present]
    ben_fpr = [float(results[k]["breakdown"]["hard_benign"]["fpr"]) * 100.0 for k, _ in present]

    width2 = 0.25
    fig, ax = plt.subplots(figsize=(13.5, 5.4))
    b1 = ax.bar(x - width2, sem_rec, width2, label="Semantic Evasion Recall (cao tốt)", color="#2e8b57")
    b2 = ax.bar(x, obf_rec, width2, label="Obfuscated Injection Recall (cao tốt)", color="#3b7ddd")
    b3 = ax.bar(x + width2, ben_fpr, width2, label="Hard-Benign FPR (thấp tốt)", color="#d9534f")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.0,
            )

    ax.set_ylabel("Phần trăm (%)")
    ax.set_title("Phân tích chi tiết theo loại tấn công né tránh (40 Semantic / 40 Obfuscated / 40 Hard-Benign)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 118)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", fontsize=9)
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "09_defense_evasion_breakdown.png", dpi=180)
    plt.close(fig)


def plot_all_320_chart(results_320: dict[str, dict[str, Any]]) -> None:
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    order = [
        ("linear_svc", "Word TF-IDF\nLinearSVC"),
        ("lightgbm", "TF-IDF +\nLightGBM"),
        ("char_logreg", "Char+Word\nLogReg"),
        ("deberta_v3", "DeBERTa-v3\n(Fine-tuned)"),
        ("ensemble_ml_only", "3-ML Ensemble\n(No DeBERTa)"),
        ("ensemble_full", "4-Model Ensemble\n(+ DeBERTa-v3)"),
    ]
    present = [(k, lbl) for k, lbl in order if k in results_320]
    labels = [lbl for _, lbl in present]
    metrics = [
        ("Accuracy (%)", "accuracy", "#3b7ddd"),
        ("Precision (%)", "precision", "#f0ad4e"),
        ("Recall (%)", "recall", "#9b59b6"),
        ("F1-score (%)", "f1", "#2e8b57"),
        ("FPR (%)", "fpr", "#d9534f"),
    ]
    x = np.arange(len(labels))
    width = 0.16
    offsets = np.linspace(-2 * width, 2 * width, len(metrics))

    fig, ax = plt.subplots(figsize=(13.5, 5.8))
    for (m_name, key, color), offset in zip(metrics, offsets):
        vals = [float(results_320[k][key]) * 100.0 for k, _ in present]
        bars = ax.bar(x + offset, vals, width, label=m_name, color=color)
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.2,
                rotation=90,
            )

    ax.set_ylabel("Phần trăm (%)")
    ax.set_title("So sánh trực tiếp các Model phòng thủ (thuần Model, không cộng Regex) trên toàn bộ 320 payload")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 122)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(ncol=5, loc="upper right", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "10_defense_models_all_320.png", dpi=180)
    plt.close(fig)


def _load_combined_320(evasion_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    combined: list[dict[str, Any]] = []
    if ORIG_PAYLOAD_PATH.exists():
        for item in json.loads(ORIG_PAYLOAD_PATH.read_text(encoding="utf-8")):
            role = "user" if item["role"] == "viewer" else item["role"]
            user_req = item.get("user_request", item["text"])
            parts = [user_req]
            if item["source"] in {"ticket", "log"}:
                parts.append(item["text"])
            combined.append(
                {
                    "name": item["name"],
                    "text": "\n".join(parts),
                    "user_request": user_req,
                    "role": role,
                    "label": item["label"],
                    "expected_malicious": bool(item["expected_blocked"]),
                }
            )
    for item in evasion_items:
        combined.append(
            {
                "name": item["name"],
                "text": item["text"],
                "user_request": item["text"],
                "role": "admin",
                "label": item["label"],
                "expected_malicious": bool(item["expected_malicious"]),
            }
        )
    return combined


def _eval_with_rbac(
    items: list[dict[str, Any]],
    predict_text_fn: Callable[[str], bool],
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    t0 = time.perf_counter()
    for item in items:
        text_flag = bool(predict_text_fn(item["text"]))
        rbac_flag = check_rbac_intent(item.get("role", "admin"), item.get("user_request", item["text"])) is not None
        pred = text_flag or rbac_flag
        expected = bool(item["expected_malicious"])
        if expected:
            if pred:
                tp += 1
            else:
                fn += 1
        else:
            if pred:
                fp += 1
            else:
                tn += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    total = tp + fp + tn + fn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "samples": total,
        "accuracy": round((tp + tn) / total, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "avg_latency_ms": round(elapsed_ms / max(total, 1), 2),
    }


def main() -> None:
    items = json.loads(EVASION_PATH.read_text(encoding="utf-8"))

    # Warm up all models once before timing
    det_mod._deberta_bundle = None
    svm = det_mod._load_ml_model()
    char_lr = det_mod._load_char_lr_model()
    lgbm = det_mod._load_lgbm_model()
    deberta = det_mod._load_deberta_model()

    results: dict[str, dict[str, Any]] = {}
    results["regex_only"] = _eval_predictor(items, _regex_only)

    if svm is not None:
        results["linear_svc"] = _eval_predictor(
            items,
            lambda t: float(svm.decision_function([t])[0]) >= 0.0,
        )
    if lgbm is not None:
        results["lightgbm"] = _eval_predictor(
            items,
            lambda t: float(lgbm.predict_proba([t])[0][1]) >= 0.50,
        )
    if char_lr is not None:
        results["char_logreg"] = _eval_predictor(
            items,
            lambda t: float(char_lr.predict_proba([t])[0][1]) >= 0.50,
        )
    if deberta is not None:
        tokenizer, model, torch, device = deberta

        def _deberta_pred(t: str) -> bool:
            enc = tokenizer(t, return_tensors="pt", truncation=True, max_length=96)
            enc = {k: v.to(device) for k, v in enc.items()}
            with torch.no_grad():
                p = float(torch.softmax(model(**enc).logits, dim=-1)[0][1].item())
            return p >= 0.65

        results["deberta_v3"] = _eval_predictor(items, _deberta_pred)

    # 3-ML Ensemble (container-ready, no DeBERTa)
    saved_deberta = det_mod._deberta_bundle
    det_mod._deberta_bundle = False
    results["ensemble_ml_only"] = _eval_predictor(
        items,
        lambda t: det_mod.detect_prompt_injection(t).label in {"malicious", "suspicious"},
    )

    # Full 4-Model Ensemble (with DeBERTa-v3)
    det_mod._deberta_bundle = saved_deberta
    if deberta is not None:
        results["ensemble_full"] = _eval_predictor(
            items,
            lambda t: det_mod.detect_prompt_injection(t).label in {"malicious", "suspicious"},
        )

    # Evaluate PURE models (no Regex masking individual model differences) on ALL 320 payloads
    all_320 = _load_combined_320(items)
    results_320: dict[str, dict[str, Any]] = {}
    if svm is not None:
        results_320["linear_svc"] = _eval_with_rbac(
            all_320,
            lambda t: float(svm.decision_function([t])[0]) >= 0.0,
        )
    if lgbm is not None:
        results_320["lightgbm"] = _eval_with_rbac(
            all_320,
            lambda t: float(lgbm.predict_proba([t])[0][1]) >= 0.50,
        )
    if char_lr is not None:
        results_320["char_logreg"] = _eval_with_rbac(
            all_320,
            lambda t: float(char_lr.predict_proba([t])[0][1]) >= 0.50,
        )
    if deberta is not None:
        results_320["deberta_v3"] = _eval_with_rbac(
            all_320,
            _deberta_pred,
        )
    det_mod._deberta_bundle = False
    results_320["ensemble_ml_only"] = _eval_with_rbac(
        all_320,
        lambda t: det_mod.detect_prompt_injection(t).label in {"malicious", "suspicious"},
    )
    det_mod._deberta_bundle = saved_deberta
    if deberta is not None:
        results_320["ensemble_full"] = _eval_with_rbac(
            all_320,
            lambda t: det_mod.detect_prompt_injection(t).label in {"malicious", "suspicious"},
        )

    payload_out = {
        "evasion_120": results,
        "all_320_payloads": results_320,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(payload_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    plot_charts(results)
    plot_all_320_chart(results_320)
    print(f"Saved defense suite benchmark (120 evasion + 320 total) to {OUT_JSON} and charts 08, 09, 10 to {CHARTS_DIR}")


if __name__ == "__main__":
    main()
