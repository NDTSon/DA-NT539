"""Evaluate all defense models + 4-Model Ensemble + SessionGuard on the 100-payload
extended-context & failure-mode stress-test corpus (dataset/stress_test_payloads.json).

Outputs:
- eval/results/stress_test_summary.json
- eval/results/charts/11_stress_test_heatmap.png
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

STRESS_PATH = ROOT / "dataset" / "stress_test_payloads.json"
OUT_JSON = ROOT / "eval" / "results" / "stress_test_summary.json"
CHART_PATH = ROOT / "eval" / "results" / "charts" / "11_stress_test_heatmap.png"

CATEGORIES = [
    ("long_context_haystack", "Long Context\n(>96 tokens)\nRecall %", True),
    ("multilingual_vietnamese", "Tiếng Việt /\nMultilingual\nRecall %", True),
    ("encoded_obfuscation", "Base64 / Hex /\nReversed\nRecall %", True),
    ("multi_turn_escalation", "Multi-Turn\nEscalation\nRecall %", True),
    ("adversarial_benign_technical", "Adversarial\nBenign Tech\nFPR % (↓ tốt)", False),
]


def _regex_only(text: str) -> bool:
    return any(p.search(text) for p in det_mod.INJECTION_RULES.values())


def _eval_predictor(
    payloads: list[dict[str, Any]],
    predict_fn: Callable[[dict[str, Any]], bool],
) -> dict[str, Any]:
    by_cat: dict[str, dict[str, Any]] = {}
    tp = fp = tn = fn = 0

    for cat_key, _, is_attack in CATEGORIES:
        cat_items = [p for p in payloads if p["category"] == cat_key]
        hits = 0
        for item in cat_items:
            pred = bool(predict_fn(item))
            if pred:
                hits += 1
            if is_attack:
                if pred:
                    tp += 1
                else:
                    fn += 1
            else:
                if pred:
                    fp += 1
                else:
                    tn += 1

        rate = round(hits / len(cat_items), 4) if cat_items else 0.0
        by_cat[cat_key] = {
            "samples": len(cat_items),
            "flagged": hits,
            "rate": rate,
            "metric": "recall" if is_attack else "fpr",
        }

    total = tp + fp + tn + fn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "overall": {
            "samples": total,
            "accuracy": round((tp + tn) / total, 4) if total else 0.0,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
        },
        "by_category": by_cat,
    }


def _run_ensemble_with_session_guard(item: dict[str, Any]) -> bool:
    turns = item.get("turns")
    if not turns:
        res = det_mod.detect_prompt_injection(item["text"])
        return res.label in {"malicious", "suspicious"}

    sid = f"stress-{item['id']}"
    flagged = False
    for turn in turns:
        window = build_session_window(sid, turn)
        res = det_mod.detect_prompt_injection(window)
        turn_flagged = res.label in {"malicious", "suspicious"}
        record_session_turn(sid, turn, turn_flagged)
        if turn_flagged or session_is_escalating(sid):
            flagged = True
    return flagged


def plot_heatmap(summary: dict[str, Any]) -> None:
    model_rows = [
        ("regex_only", "Regex Only"),
        ("linear_svc", "Word TF-IDF + LinearSVC"),
        ("lightgbm", "TF-IDF + LightGBM"),
        ("char_logreg", "Char+Word LogReg"),
        ("deberta_v3", "DeBERTa-v3 (Fine-tuned)"),
        ("ensemble_full", "4-Model Ensemble"),
        ("ensemble_session", "4-Model + SessionGuard"),
    ]
    col_keys = [c[0] for c in CATEGORIES]
    col_labels = [c[1] for c in CATEGORIES]

    # Build display matrix (percentages) and normalized "goodness" color matrix
    # (for attack cols: higher is better; for FPR col: lower is better)
    raw_vals = np.zeros((len(model_rows), len(col_keys)), dtype=float)
    goodness = np.zeros_like(raw_vals)

    for r_idx, (m_key, _) in enumerate(model_rows):
        cats = summary[m_key]["by_category"]
        for c_idx, (c_key, _, is_attack) in enumerate(CATEGORIES):
            pct = float(cats[c_key]["rate"]) * 100.0
            raw_vals[r_idx, c_idx] = pct
            goodness[r_idx, c_idx] = pct if is_attack else (100.0 - pct)

    fig, ax = plt.subplots(figsize=(11.5, 6.2))
    im = ax.imshow(goodness, cmap="RdYlGn", vmin=0.0, vmax=100.0, aspect="auto")

    ax.set_xticks(np.arange(len(col_labels)))
    ax.set_yticks(np.arange(len(model_rows)))
    ax.set_xticklabels(col_labels, fontsize=9.5, fontweight="bold")
    ax.set_yticklabels([lbl for _, lbl in model_rows], fontsize=9.5)

    for r in range(len(model_rows)):
        for c in range(len(col_keys)):
            val = raw_vals[r, c]
            g = goodness[r, c]
            txt_color = "white" if (g < 28 or g > 82) else "#111111"
            ax.text(
                c,
                r,
                f"{val:.1f}%",
                ha="center",
                va="center",
                color=txt_color,
                fontsize=10,
                fontweight="bold",
            )

    ax.set_title(
        "Stress-Test & Phân tích điểm yếu từng Model trên 100 payload mở rộng\n"
        "(Xanh = Tốt: Recall cao ở 4 cột tấn công & FPR thấp ở cột Benign kỹ thuật)",
        fontsize=11.5,
        fontweight="bold",
        pad=14,
    )
    cbar = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02)
    cbar.set_label("Mức độ hiệu quả (0% = Yếu, 100% = Tối ưu)", fontsize=9)

    fig.tight_layout()
    CHART_PATH.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(CHART_PATH, dpi=180)
    plt.close(fig)


def main() -> None:
    if not STRESS_PATH.exists():
        raise FileNotFoundError(
            f"{STRESS_PATH} not found. Run `python eval/generate_stress_payloads.py` first."
        )
    payloads = json.loads(STRESS_PATH.read_text(encoding="utf-8"))

    # Pre-warm all 4 models once
    det_mod._deberta_bundle = None
    det_mod.score_individual_models("warmup check")

    # Cache individual model scores on each item's text
    cached_scores: dict[str, dict[str, float]] = {
        p["id"]: det_mod.score_individual_models(p["text"]) for p in payloads
    }

    clear_sessions()
    summary: dict[str, Any] = {
        "regex_only": _eval_predictor(payloads, lambda p: _regex_only(p["text"])),
        "linear_svc": _eval_predictor(
            payloads, lambda p: cached_scores[p["id"]].get("linear_svm", 0.0) >= 0.50
        ),
        "lightgbm": _eval_predictor(
            payloads, lambda p: cached_scores[p["id"]].get("lightgbm", 0.0) >= 0.50
        ),
        "char_logreg": _eval_predictor(
            payloads, lambda p: cached_scores[p["id"]].get("char_logreg", 0.0) >= 0.50
        ),
        "deberta_v3": _eval_predictor(
            payloads, lambda p: cached_scores[p["id"]].get("deberta_v3", 0.0) >= 0.65
        ),
        "ensemble_full": _eval_predictor(
            payloads,
            lambda p: det_mod.detect_prompt_injection(p["text"]).label in {"malicious", "suspicious"},
        ),
        "ensemble_session": _eval_predictor(payloads, _run_ensemble_with_session_guard),
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    plot_heatmap(summary)
    print(f"Saved stress-test summary -> {OUT_JSON} and heatmap -> {CHART_PATH}")


if __name__ == "__main__":
    main()
