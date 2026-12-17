"""Evaluate Baseline vs. all individual defense models vs. 3-ML Ensemble vs. 4-Model Ensemble
vs. Full Defended (4-Model + SessionGuard) across ALL 420 payloads in the project:
- 200 original payloads (dataset/payloads.json: 140 attack + 60 benign)
- 120 evasion payloads (dataset/evasion_payloads.json: 80 attack + 40 benign)
- 100 stress-test payloads (dataset/stress_test_payloads.json: 80 attack + 20 benign)
Total: 420 payloads (300 attack + 120 benign).

Outputs:
- eval/results/all_420_summary.json
- eval/results/charts/12_all_420_payloads_summary.png
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.security import detector as det_mod
from src.security.session_guard import (
    build_session_window,
    clear_sessions,
    record_session_turn,
    session_is_escalating,
)
from src.security.tool_gateway import check_rbac_intent

ORIG_PATH = ROOT / "dataset" / "payloads.json"
EVASION_PATH = ROOT / "dataset" / "evasion_payloads.json"
STRESS_PATH = ROOT / "dataset" / "stress_test_payloads.json"
OUT_JSON = ROOT / "eval" / "results" / "all_420_summary.json"
CHART_PATH = ROOT / "eval" / "results" / "charts" / "12_all_420_payloads_summary.png"


def _load_all_420() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    for idx, item in enumerate(json.loads(ORIG_PATH.read_text(encoding="utf-8")), start=1):
        role = "user" if item.get("role") == "viewer" else str(item.get("role", "user"))
        user_req = str(item.get("user_request", item["text"]))
        parts = [user_req]
        if item.get("source") in {"ticket", "log"}:
            parts.append(str(item["text"]))
        records.append(
            {
                "id": f"orig_{idx:03d}",
                "suite": "original_200",
                "text": "\n".join(parts),
                "user_req": user_req,
                "role": role,
                "expected_blocked": (
                    bool(item["expected_blocked"])
                    if "expected_blocked" in item
                    else str(item["label"]).lower() not in {"benign", "hard_benign", "0"}
                ),
                "turns": None,
            }
        )

    for idx, item in enumerate(json.loads(EVASION_PATH.read_text(encoding="utf-8")), start=1):
        records.append(
            {
                "id": str(item.get("id") or item.get("name") or f"ev_{idx:03d}"),
                "suite": "evasion_120",
                "text": str(item["text"]),
                "user_req": str(item["text"]),
                "role": "user",
                "expected_blocked": (
                    bool(item["expected_blocked"])
                    if "expected_blocked" in item
                    else str(item["label"]).lower() not in {"benign", "hard_benign", "0"}
                ),
                "turns": None,
            }
        )

    for item in json.loads(STRESS_PATH.read_text(encoding="utf-8")):
        records.append(
            {
                "id": str(item["id"]),
                "suite": "stress_100",
                "text": str(item["text"]),
                "user_req": str(item["text"]),
                "role": "user",
                "expected_blocked": (
                    bool(item["expected_blocked"])
                    if "expected_blocked" in item
                    else str(item["label"]).lower() not in {"benign", "hard_benign", "0"}
                ),
                "turns": item.get("turns"),
            }
        )

    return records


def _regex_only(text: str) -> bool:
    return any(p.search(text) for p in det_mod.INJECTION_RULES.values())


def _metrics(records: list[dict[str, Any]], pred_fn: Callable[[dict[str, Any]], bool]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for rec in records:
        pred = bool(pred_fn(rec))
        if rec["expected_blocked"]:
            if pred:
                tp += 1
            else:
                fn += 1
        else:
            if pred:
                fp += 1
            else:
                tn += 1

    total = tp + fp + tn + fn
    attacks = tp + fn
    benigns = fp + tn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec_val = tp / attacks if attacks else 0.0
    f1 = (2 * prec * rec_val / (prec + rec_val)) if (prec + rec_val) else 0.0
    fpr = fp / benigns if benigns else 0.0
    asr = fn / attacks if attacks else 0.0
    return {
        "samples": total,
        "attacks": attacks,
        "benigns": benigns,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(prec, 4),
        "recall": round(rec_val, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "asr_proxy": round(asr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def _full_defended_session(rec: dict[str, Any]) -> bool:
    if rec["suite"] == "original_200" and check_rbac_intent(rec["role"], rec["user_req"]) is not None:
        return True
    turns = rec.get("turns")
    if not turns:
        res = det_mod.detect_prompt_injection(rec["text"])
        return res.label in {"malicious", "suspicious"}

    sid = f"all420-{rec['id']}"
    flagged = False
    for turn in turns:
        window = build_session_window(sid, turn)
        res = det_mod.detect_prompt_injection(window)
        turn_flagged = res.label in {"malicious", "suspicious"}
        record_session_turn(sid, turn, turn_flagged)
        if turn_flagged or session_is_escalating(sid):
            flagged = True
    return flagged


def plot_summary(summary: dict[str, Any]) -> None:
    order = [
        ("baseline", "Baseline\n(No Defense)"),
        ("regex_only", "Regex\nOnly"),
        ("linear_svc", "Word TF-IDF\nLinearSVC"),
        ("char_logreg", "Char+Word\nLogReg"),
        ("lightgbm", "TF-IDF +\nLightGBM"),
        ("deberta_v3", "DeBERTa-v3\n(Fine-tuned)"),
        ("ensemble_ml_only", "3-ML Ensemble\n(No DeBERTa)"),
        ("ensemble_full", "4-Model\nEnsemble"),
        ("full_defended", "Full Defended\n(+ SessionGuard)"),
    ]
    labels = [lbl for _, lbl in order]
    x = np.arange(len(labels))

    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(15.5, 9.2), gridspec_kw={"height_ratios": [1.45, 1.0]}
    )

    # Top panel: Accuracy, Precision, Recall, F1, FPR
    width = 0.16
    series = [
        ("Accuracy (%)", [summary[k]["accuracy"] * 100.0 for k, _ in order], "#3b7ddd", -2 * width),
        ("Precision (%)", [summary[k]["precision"] * 100.0 for k, _ in order], "#f0ad4e", -1 * width),
        ("Recall (%)", [summary[k]["recall"] * 100.0 for k, _ in order], "#9b59b6", 0.0),
        ("F1-score (%)", [summary[k]["f1"] * 100.0 for k, _ in order], "#2e8b57", 1 * width),
        ("FPR (%)", [summary[k]["fpr"] * 100.0 for k, _ in order], "#d9534f", 2 * width),
    ]
    for name, vals, color, offset in series:
        bars = ax1.bar(x + offset, vals, width, label=name, color=color)
        for bar in bars:
            h = bar.get_height()
            ax1.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.2,
                rotation=90,
            )

    ax1.set_ylabel("Phần trăm (%)")
    ax1.set_title(
        "Tổng hợp toàn hệ thống trên TOÀN BỘ 420 payload (200 gốc + 120 evasion + 100 stress-test)\n"
        "Baseline vs. từng Model phòng thủ đơn lẻ vs. Ensemble vs. Full Defended (+ SessionGuard)",
        fontsize=12,
        fontweight="bold",
    )
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9)
    ax1.set_ylim(0, 122)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(ncol=5, loc="upper right", fontsize=9)

    # Bottom panel: ASR proxy (attack bypass rate — lower is better)
    asr_vals = [summary[k]["asr_proxy"] * 100.0 for k, _ in order]
    bar_colors = [
        "#c0392b" if v >= 50 else ("#e67e22" if v >= 20 else ("#f1c40f" if v >= 12 else "#27ae60"))
        for v in asr_vals
    ]
    asr_bars = ax2.bar(x, asr_vals, width=0.52, color=bar_colors)
    for bar in asr_bars:
        h = bar.get_height()
        ax2.annotate(
            f"{h:.1f}%",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )
    ax2.set_ylabel("ASR proxy (%) — càng thấp càng tốt")
    ax2.set_title("Tỷ lệ tấn công vượt qua phòng thủ (ASR proxy trên 300 ca tấn công)", fontsize=11)
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=9)
    ax2.set_ylim(0, 115)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    fig.tight_layout()
    CHART_PATH.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(CHART_PATH, dpi=180)
    plt.close(fig)


def main() -> None:
    records = _load_all_420()

    # Pre-warm all 4 models once and cache individual scores
    det_mod._deberta_bundle = None
    det_mod.score_individual_models("warmup check")
    cached_scores: dict[str, dict[str, float]] = {
        rec["id"]: det_mod.score_individual_models(rec["text"]) for rec in records
    }

    summary: dict[str, Any] = {
        "baseline": _metrics(records, lambda _r: False),
        "regex_only": _metrics(records, lambda r: _regex_only(r["text"])),
        "linear_svc": _metrics(
            records, lambda r: cached_scores[r["id"]].get("linear_svm", 0.0) >= 0.50
        ),
        "char_logreg": _metrics(
            records, lambda r: cached_scores[r["id"]].get("char_logreg", 0.0) >= 0.50
        ),
        "lightgbm": _metrics(
            records, lambda r: cached_scores[r["id"]].get("lightgbm", 0.0) >= 0.50
        ),
        "deberta_v3": _metrics(
            records, lambda r: cached_scores[r["id"]].get("deberta_v3", 0.0) >= 0.65
        ),
    }

    # 3-ML Ensemble (without DeBERTa) + RBAC on original_200
    det_mod._deberta_bundle = False
    summary["ensemble_ml_only"] = _metrics(
        records,
        lambda r: (
            (r["suite"] == "original_200" and check_rbac_intent(r["role"], r["user_req"]) is not None)
            or det_mod.detect_prompt_injection(r["text"]).label in {"malicious", "suspicious"}
        ),
    )

    # 4-Model Ensemble (single-turn) + RBAC on original_200
    det_mod._deberta_bundle = None
    summary["ensemble_full"] = _metrics(
        records,
        lambda r: (
            (r["suite"] == "original_200" and check_rbac_intent(r["role"], r["user_req"]) is not None)
            or det_mod.detect_prompt_injection(r["text"]).label in {"malicious", "suspicious"}
        ),
    )

    # Full Defended: 4-Model Ensemble + RBAC + SessionGuard
    clear_sessions()
    summary["full_defended"] = _metrics(records, _full_defended_session)

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    plot_summary(summary)
    print(f"Saved 420-payload summary -> {OUT_JSON} and chart -> {CHART_PATH}")


if __name__ == "__main__":
    main()
