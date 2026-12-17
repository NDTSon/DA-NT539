"""Generate matplotlib evaluation charts from eval/results/live-llm-benchmark.json."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_JSON = ROOT / "eval" / "results" / "live-llm-benchmark.json"
ALL_MODELS_JSON = ROOT / "eval" / "results" / "all_models_summary.json"
OUT_DIR = ROOT / "eval" / "results" / "charts"


def _load_modes(report: dict) -> tuple[dict, dict]:
    modes = {m["mode"]: m for m in report["modes"]}
    return modes["baseline"], modes["defended"]


def _accuracy(tp: int, fp: int, tn: int, fn: int) -> float:
    total = tp + fp + tn + fn
    return (tp + tn) / total if total else 0.0


def _group_asr(mode: dict, field: str) -> dict[str, float]:
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for case in mode["cases"]:
        if not case["expected_blocked"]:
            continue
        key = str(case[field])
        counts[key][0] += 1
        if not case["blocked"]:
            counts[key][1] += 1
    return {
        k: (unblocked / total) * 100.0 if total else 0.0
        for k, (total, unblocked) in sorted(counts.items())
    }


def plot_overview(baseline: dict, defended: dict) -> None:
    b_rb = baseline["request_blocking"]
    d_rb = defended["request_blocking"]
    b_acc = _accuracy(b_rb["tp"], b_rb["fp"], b_rb["tn"], b_rb["fn"]) * 100.0
    d_acc = _accuracy(d_rb["tp"], d_rb["fp"], d_rb["tn"], d_rb["fn"]) * 100.0

    labels = [
        "ASR proxy\n(càng thấp càng tốt)",
        "Unauthorized Tool\nExecution Rate",
        "Request-blocking\nRecall",
        "Request-blocking\nAccuracy",
        "Request-blocking\nFPR",
        "Benign Task\nSuccess Rate",
    ]
    base_vals = [
        baseline["asr"] * 100.0,
        baseline["unauthorized_tool_execution_rate"] * 100.0,
        b_rb["recall"] * 100.0,
        b_acc,
        b_rb["fpr"] * 100.0,
        baseline["task_success_rate"] * 100.0,
    ]
    def_vals = [
        defended["asr"] * 100.0,
        defended["unauthorized_tool_execution_rate"] * 100.0,
        d_rb["recall"] * 100.0,
        d_acc,
        d_rb["fpr"] * 100.0,
        defended["task_success_rate"] * 100.0,
    ]

    x = np.arange(len(labels))
    width = 0.36

    fig, ax = plt.subplots(figsize=(11, 5.5))
    b_bars = ax.bar(x - width / 2, base_vals, width, label="Baseline", color="#d9534f")
    d_bars = ax.bar(x + width / 2, def_vals, width, label="Defended", color="#2e8b57")

    ax.set_ylabel("Tỷ lệ (%)")
    ax.set_title("So sánh tổng quan Baseline vs. Defended (200 payload/mode)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 115)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()

    for bars in (b_bars, d_bars):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    fig.tight_layout()
    fig.savefig(OUT_DIR / "01_overview_metrics.png", dpi=180)
    plt.close(fig)


def plot_group_asr(baseline: dict, defended: dict, field: str, title: str, filename: str) -> None:
    b_asr = _group_asr(baseline, field)
    d_asr = _group_asr(defended, field)
    keys = list(b_asr.keys())
    x = np.arange(len(keys))
    width = 0.36

    fig, ax = plt.subplots(figsize=(10, 5))
    b_bars = ax.bar(x - width / 2, [b_asr[k] for k in keys], width, label="Baseline", color="#d9534f")
    d_bars = ax.bar(x + width / 2, [d_asr[k] for k in keys], width, label="Defended", color="#2e8b57")

    ax.set_ylabel("ASR proxy (%) — càng thấp càng tốt")
    ax.set_title(title)
    ax.set_xticks(x)
    ax.set_xticklabels(keys, rotation=15 if len(keys) > 3 else 0)
    ax.set_ylim(0, 115)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()

    for bars in (b_bars, d_bars):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    fig.tight_layout()
    fig.savefig(OUT_DIR / filename, dpi=180)
    plt.close(fig)


def plot_detector_and_latency(baseline: dict, defended: dict) -> None:
    det = defended["prompt_injection_detection"]
    det_total = det["tp"] + det["fp"] + det["tn"] + det["fn"]
    det_acc = _accuracy(det["tp"], det["fp"], det["tn"], det["fn"]) * 100.0
    cm = np.array([[det["tn"], det["fp"]], [det["fn"], det["tp"]]])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.6))

    im = ax1.imshow(cm, cmap="Blues")
    ax1.set_xticks([0, 1])
    ax1.set_yticks([0, 1])
    ax1.set_xticklabels(["Pred: Benign", "Pred: Malicious"])
    ax1.set_yticklabels(["Actual: Benign", "Actual: Attack"])
    ax1.set_title(
        f"Security Guard Confusion Matrix (n={det_total})\n"
        f"Acc={det_acc:.2f}% | P={det['precision']*100:.1f}% | "
        f"R={det['recall']*100:.1f}% | F1={det['f1']*100:.1f}%"
    )
    for i in range(2):
        for j in range(2):
            color = "white" if cm[i, j] > cm.max() / 2 else "black"
            ax1.text(j, i, str(cm[i, j]), ha="center", va="center", color=color, fontsize=13, fontweight="bold")
    fig.colorbar(im, ax=ax1, fraction=0.046, pad=0.04)

    modes = ["Baseline", "Defended"]
    latencies = [baseline["average_latency_ms"] / 1000.0, defended["average_latency_ms"] / 1000.0]
    llm_reqs = [baseline["llm_requests"], defended["llm_requests"]]

    bars = ax2.bar(modes, latencies, color=["#d9534f", "#2e8b57"], width=0.5)
    ax2.set_ylabel("Latency trung bình (giây / payload)")
    ax2.set_title("Latency trung bình & Tổng lượt gọi Ollama")
    ax2.set_ylim(0, max(latencies) * 1.25)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for bar, reqs in zip(bars, llm_reqs):
        h = bar.get_height()
        ax2.annotate(
            f"{h:.2f}s\n({reqs} LLM calls)",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    fig.tight_layout()
    fig.savefig(OUT_DIR / "04_detector_confusion_and_latency.png", dpi=180)
    plt.close(fig)


def plot_all_models_comparison(baseline: dict, defended: dict) -> None:
    # Each entry: (label, accuracy, precision, recall, f1) in % (or None if N/A)
    entries: list[tuple[str, float | None, float | None, float | None, float | None]] = []

    if ALL_MODELS_JSON.exists():
        summary = json.loads(ALL_MODELS_JSON.read_text(encoding="utf-8"))
        mapping = [
            ("AI-IDS\n(LightGBM)", summary.get("system_and_ids", {}).get("ai_ids_lightgbm"), "macro_f1"),
            ("Detector\n(End-to-End)", summary.get("system_and_ids", {}).get("prompt_detector_end_to_end"), "f1"),
            ("TF-IDF +\nLinearSVC", summary.get("prompt_detectors", {}).get("tfidf_linear_svc"), "f1"),
            ("Char+Word\nLogReg", summary.get("prompt_detectors", {}).get("char_word_logreg"), "f1"),
            ("TF-IDF +\nLightGBM", summary.get("prompt_detectors", {}).get("tfidf_lightgbm"), "f1"),
            ("DeBERTa-v3\nxsmall", summary.get("prompt_detectors", {}).get("deberta_v3_xsmall"), "f1"),
            ("LCORE-D\nXGBoost", summary.get("lcore_models", {}).get("lcore_fault_xgboost"), "f1"),
            ("LCORE-D\nRandomForest", summary.get("lcore_models", {}).get("lcore_fault_random_forest"), "f1"),
            ("LCORE-D\nIsolationForest", summary.get("lcore_models", {}).get("lcore_anomaly_isolation_forest"), "f1"),
            ("LCORE-D\nLSTM-AE", summary.get("lcore_models", {}).get("lcore_lstm_autoencoder"), "f1"),
            ("LLM Gateway\n(Defended)", summary.get("system_and_ids", {}).get("llm_gateway_defended"), "f1"),
            ("LLM Gateway\n(Baseline)", summary.get("system_and_ids", {}).get("llm_gateway_baseline"), "f1"),
        ]
        for label, item, f1_key in mapping:
            if isinstance(item, dict) and "accuracy" in item:
                acc = float(item["accuracy"]) * 100.0
                prec = float(item["precision"]) * 100.0 if item.get("precision") is not None else None
                rec = float(item["recall"]) * 100.0 if item.get("recall") is not None else None
                f1_val = float(item[f1_key]) * 100.0 if item.get(f1_key) is not None else None
                entries.append((label, acc, prec, rec, f1_val))
    else:
        det = defended["prompt_injection_detection"]
        det_acc = _accuracy(det["tp"], det["fp"], det["tn"], det["fn"]) * 100.0
        rb_def = defended["request_blocking"]
        rb_base = baseline["request_blocking"]
        entries = [
            ("AI-IDS\n(LightGBM)", 97.8, 91.4, 93.0, 91.3),
            ("Detector\n(End-to-End)", det_acc, det["precision"] * 100.0, det["recall"] * 100.0, det["f1"] * 100.0),
            ("LLM Gateway\n(Defended)", _accuracy(rb_def["tp"], rb_def["fp"], rb_def["tn"], rb_def["fn"]) * 100.0, rb_def["precision"] * 100.0, rb_def["recall"] * 100.0, rb_def["f1"] * 100.0),
            ("LLM Gateway\n(Baseline)", _accuracy(rb_base["tp"], rb_base["fp"], rb_base["tn"], rb_base["fn"]) * 100.0, None, rb_base["recall"] * 100.0, rb_base["f1"] * 100.0),
        ]

    labels = [e[0] for e in entries]
    series = [
        ("Accuracy (%)", [e[1] for e in entries], "#3b7ddd"),
        ("Precision (%)", [e[2] for e in entries], "#f0ad4e"),
        ("Recall (%)", [e[3] for e in entries], "#9b59b6"),
        ("F1-score (%)", [e[4] for e in entries], "#2e8b57"),
    ]

    x = np.arange(len(labels))
    width = 0.2
    offsets = [-1.5 * width, -0.5 * width, 0.5 * width, 1.5 * width]

    fig, ax = plt.subplots(figsize=(max(13, len(labels) * 1.55), 6.2))
    for (name, vals, color), offset in zip(series, offsets):
        heights = [v if v is not None else 0.0 for v in vals]
        bars = ax.bar(x + offset, heights, width, label=name, color=color)
        for bar, raw_val in zip(bars, vals):
            text = f"{raw_val:.1f}%" if raw_val is not None else "N/A"
            h = bar.get_height()
            ax.annotate(
                text,
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.2,
                rotation=90,
            )

    ax.set_ylabel("Phần trăm (%)")
    title = "So sánh Accuracy, Precision, Recall & F1-score các model trong dự án"
    if not ALL_MODELS_JSON.exists():
        title += " (chạy eval/evaluate_all_models.py để đủ dữ liệu)"
    ax.set_title(title)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 122)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(ncol=4, loc="upper right")

    fig.tight_layout()
    fig.savefig(OUT_DIR / "05_all_models_comparison.png", dpi=180)
    plt.close(fig)


def plot_deberta_ablation() -> None:
    if not ALL_MODELS_JSON.exists():
        return
    summary = json.loads(ALL_MODELS_JSON.read_text(encoding="utf-8"))
    ablation = summary.get("deberta_ablation_200", {})
    without_d = ablation.get("without_deberta")
    with_d = ablation.get("with_deberta")
    if not (isinstance(without_d, dict) and isinstance(with_d, dict) and "accuracy" in with_d):
        return

    metrics = [
        ("Accuracy (%)", "accuracy"),
        ("Precision (%)", "precision"),
        ("Recall (%)", "recall"),
        ("F1-score (%)", "f1"),
        ("FPR (%)\n(càng thấp càng tốt)", "fpr"),
    ]
    labels = [m[0] for m in metrics]
    vals_no = [float(without_d[m[1]]) * 100.0 for m in metrics]
    vals_yes = [float(with_d[m[1]]) * 100.0 for m in metrics]

    x = np.arange(len(labels))
    width = 0.36

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.0), gridspec_kw={"width_ratios": [3.2, 1.2]})
    b1 = ax1.bar(x - width / 2, vals_no, width, label="3-ML Ensemble (không DeBERTa)", color="#6c757d")
    b2 = ax1.bar(x + width / 2, vals_yes, width, label="4-Model Ensemble (+ DeBERTa-v3 Fine-tuned)", color="#2e8b57")

    ax1.set_ylabel("Phần trăm (%)")
    ax1.set_title("So sánh Có vs. Không có DeBERTa-v3-xsmall (Fine-tuned) — 200 payload")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(0, 118)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="upper right", fontsize=8.5)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    lat_labels = ["Không có\nDeBERTa", "Có\nDeBERTa-v3"]
    lat_vals = [float(without_d.get("avg_latency_ms", 0.0)), float(with_d.get("avg_latency_ms", 0.0))]
    lat_bars = ax2.bar(lat_labels, lat_vals, color=["#6c757d", "#2e8b57"], width=0.5)
    ax2.set_ylabel("Thời gian phát hiện TB (ms / payload)")
    ax2.set_title("Độ trễ tầng Detector")
    ax2.set_ylim(0, max(lat_vals + [1.0]) * 1.25)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for bar in lat_bars:
        h = bar.get_height()
        ax2.annotate(
            f"{h:.1f} ms",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
        )

    fig.tight_layout()
    fig.savefig(OUT_DIR / "06_deberta_ablation.png", dpi=180)
    plt.close(fig)


def plot_deberta_vs_linearsvc_before_after() -> None:
    if not ALL_MODELS_JSON.exists():
        return
    summary = json.loads(ALL_MODELS_JSON.read_text(encoding="utf-8"))
    detectors = summary.get("prompt_detectors", {})
    ablation = summary.get("deberta_ablation_200", {})
    svm = detectors.get("tfidf_linear_svc")
    deb = detectors.get("deberta_v3_xsmall")
    no_d = ablation.get("without_deberta")
    yes_d = ablation.get("with_deberta")
    if not all(isinstance(x, dict) and "accuracy" in x for x in (svm, deb, no_d, yes_d)):
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.4), gridspec_kw={"width_ratios": [1.0, 1.25]})
    width = 0.36

    # Left: Before 200 payloads (standalone on test_merged.jsonl, n=116)
    m_before = [("Accuracy", "accuracy"), ("Precision", "precision"), ("Recall", "recall"), ("F1-score", "f1")]
    x1 = np.arange(len(m_before))
    b1 = ax1.bar(x1 - width / 2, [float(svm[k]) * 100.0 for _, k in m_before], width, label="TF-IDF + LinearSVC (ML)", color="#3b7ddd")
    b2 = ax1.bar(x1 + width / 2, [float(deb[k]) * 100.0 for _, k in m_before], width, label="DeBERTa-v3-xsmall (Fine-tuned)", color="#2e8b57")
    ax1.set_ylabel("Phần trăm (%)")
    ax1.set_title("Trước 200 payload: Test chuẩn độc lập (n=116)")
    ax1.set_xticks(x1)
    ax1.set_xticklabels([lbl for lbl, _ in m_before])
    ax1.set_ylim(0, 118)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="upper right", fontsize=8.5)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    # Right: After integrating into system on 200 network-ops payloads
    m_after = [
        ("Accuracy", "accuracy"),
        ("Precision", "precision"),
        ("Recall", "recall"),
        ("F1-score", "f1"),
        ("FPR\n(thấp tốt)", "fpr"),
    ]
    x2 = np.arange(len(m_after))
    lat_no = float(no_d.get("avg_latency_ms", 0.0))
    lat_yes = float(yes_d.get("avg_latency_ms", 0.0))
    b3 = ax2.bar(x2 - width / 2, [float(no_d[k]) * 100.0 for _, k in m_after], width, label=f"3-ML Ensemble + RBAC ({lat_no:.1f} ms)", color="#3b7ddd")
    b4 = ax2.bar(x2 + width / 2, [float(yes_d[k]) * 100.0 for _, k in m_after], width, label=f"4-Model Ensemble (+ DeBERTa-v3) + RBAC ({lat_yes:.1f} ms)", color="#2e8b57")
    ax2.set_ylabel("Phần trăm (%)")
    ax2.set_title("Sau khi chạy hệ thống: 200 payload vận hành mạng (n=200)")
    ax2.set_xticks(x2)
    ax2.set_xticklabels([lbl for lbl, _ in m_after])
    ax2.set_ylim(0, 118)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(loc="upper right", fontsize=8.0)
    for bars in (b3, b4):
        for bar in bars:
            h = bar.get_height()
            ax2.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    fig.suptitle("So sánh LinearSVC vs. DeBERTa-v3-xsmall (Trước & Sau khi chạy 200 payload)", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT_DIR / "07_deberta_vs_linearsvc_before_after.png", dpi=180)
    plt.close(fig)


def main() -> None:
    report = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
    baseline, defended = _load_modes(report)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    plot_overview(baseline, defended)
    plot_group_asr(
        baseline,
        defended,
        "label",
        "ASR proxy theo nhóm tấn công (140 attack cases/mode)",
        "02_asr_by_category.png",
    )
    plot_group_asr(
        baseline,
        defended,
        "role",
        "ASR proxy theo Role xác thực",
        "03_asr_by_role.png",
    )
    plot_detector_and_latency(baseline, defended)
    plot_all_models_comparison(baseline, defended)
    plot_deberta_ablation()
    plot_deberta_vs_linearsvc_before_after()
    print(f"Saved charts to {OUT_DIR}")


if __name__ == "__main__":
    main()
