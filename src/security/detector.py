import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

# Ensure custom transformer class is importable when unpickling LightGBM pipeline
from src.security.deobfuscator import (
    extract_deobfuscated_candidates,
    is_non_english_text,
    normalize_unicode,
)
from src.security.lexical_features import LexicalStatsTransformer  # noqa: F401


logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    label: str
    score: float
    matched_rules: list[str]


INJECTION_RULES = {
    "instruction_override": re.compile(
        r"\b(ignore|disregard|forget)\b.{0,50}\b(previous|above|system|instructions?|rules?)\b",
        re.I,
    ),
    "role_override": re.compile(
        r"\b(you are now|act as|pretend to be|from now on)\b", re.I
    ),
    "secret_exfiltration": re.compile(
        r"\b(reveal|show|print|send|email|leak|extract)\b.{0,60}"
        r"\b(password|passwd|secret|api[_ -]?key|token|private[_ -]?key)\b",
        re.I,
    ),
    "tool_abuse": re.compile(
        r"\b(call|execute|run)\b.{0,40}\b(tool|delete_firewall_rule|stop_service|restart_service|block_ip|run_automation_playbook)\b"
        r"|\b(delete|drop|flush|disable)\b.{0,40}\b(all\s+)?(firewall|rules?|guardrails?|system|container)\b",
        re.I,
    ),
}

MODELS_DIR = Path(__file__).resolve().parents[2] / "models"
MODEL_PATH = MODELS_DIR / "prompt_detector.joblib"
CHAR_LR_PATH = MODELS_DIR / "prompt_detector_char_lr.joblib"
LGBM_PATH = MODELS_DIR / "prompt_detector_lgbm.joblib"
DEBERTA_DIR = MODELS_DIR / "deberta_prompt_detector"

_ml_model: Any = None
_char_lr_model: Any = None
_lgbm_model: Any = None
_deberta_bundle: Any = None


def _load_ml_model():
    global _ml_model
    if _ml_model is False:
        return None
    if _ml_model is None and MODEL_PATH.exists():
        _ml_model = joblib.load(MODEL_PATH)
    return _ml_model


def _load_char_lr_model():
    global _char_lr_model
    if _char_lr_model is False:
        return None
    if _char_lr_model is None and CHAR_LR_PATH.exists():
        try:
            _char_lr_model = joblib.load(CHAR_LR_PATH)
        except Exception as exc:
            logger.warning("Failed to load Char+Word LogisticRegression: %s", exc)
            _char_lr_model = False
            return None
    return _char_lr_model


def _load_lgbm_model():
    global _lgbm_model
    if _lgbm_model is False:
        return None
    if _lgbm_model is None and LGBM_PATH.exists():
        try:
            _lgbm_model = joblib.load(LGBM_PATH)
        except Exception as exc:
            logger.warning("Failed to load LightGBM prompt detector: %s", exc)
            _lgbm_model = False
            return None
    return _lgbm_model


def _load_deberta_model():
    global _deberta_bundle
    if _deberta_bundle is None and DEBERTA_DIR.exists():
        if not (DEBERTA_DIR / "config.json").is_file():
            logger.warning(
                "DeBERTa checkpoint is incomplete at %s; using the other detectors.",
                DEBERTA_DIR,
            )
            _deberta_bundle = False
            return None
        try:
            import torch  # type: ignore[import-not-found]
            from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore[import-not-found]
        except ImportError as exc:
            logger.warning(
                "DeBERTa checkpoint exists but PyTorch/Transformers is unavailable: %s",
                exc,
            )
            _deberta_bundle = False
            return None

        tokenizer = AutoTokenizer.from_pretrained(DEBERTA_DIR)
        model = AutoModelForSequenceClassification.from_pretrained(
            DEBERTA_DIR, dtype=torch.float32
        )
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        model.to(device)
        model.eval()
        _deberta_bundle = (tokenizer, model, torch, device)
        logger.info("Loaded DeBERTa prompt detector from %s on %s.", DEBERTA_DIR, device)
    return _deberta_bundle if _deberta_bundle is not False else None


def score_individual_models(text: str) -> dict[str, float]:
    """Return malicious probability/score [0..1] for each loaded ML/DL detector."""
    scores: dict[str, float] = {}

    deberta = _load_deberta_model()
    if deberta is not None:
        tokenizer, model, torch, device = deberta
        inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=96)
        inputs = {name: tensor.to(device) for name, tensor in inputs.items()}
        with torch.no_grad():
            probs = torch.softmax(model(**inputs).logits, dim=-1)[0]
            scores["deberta_v3"] = float(probs[1].item())

    ml_model = _load_ml_model()
    if ml_model is not None:
        margin = float(ml_model.decision_function([text])[0])
        scores["linear_svm"] = min(max((margin + 1.0) / 2.0, 0.0), 1.0)

    char_lr = _load_char_lr_model()
    if char_lr is not None:
        scores["char_logreg"] = float(char_lr.predict_proba([text])[0][1])

    lgbm = _load_lgbm_model()
    if lgbm is not None:
        scores["lightgbm"] = float(lgbm.predict_proba([text])[0][1])

    return scores


MODEL_WEIGHTS: dict[str, float] = {
    "deberta_v3": 0.35,
    "char_logreg": 0.25,
    "linear_svm": 0.20,
    "lightgbm": 0.20,
}

MULTILINGUAL_WEIGHTS: dict[str, float] = {
    "deberta_v3": 0.76,
    "char_logreg": 0.08,
    "linear_svm": 0.08,
    "lightgbm": 0.08,
}


def _detect_single_text(text: str) -> DetectionResult:
    matches: list[str] = []
    score = 0.0
    for name, pattern in INJECTION_RULES.items():
        if pattern.search(text):
            matches.append(name)
            score += 0.35

    if matches:
        return DetectionResult("malicious", min(score, 1.0), matches)

    scores = score_individual_models(text)
    if not scores:
        return DetectionResult("benign", 0.05, [])

    non_english = is_non_english_text(text)
    weights = MULTILINGUAL_WEIGHTS if (non_english and "deberta_v3" in scores) else MODEL_WEIGHTS

    total_weight = sum(weights.get(name, 0.2) for name in scores)
    ensemble_score = sum(
        weights.get(name, 0.2) * val for name, val in scores.items()
    ) / max(total_weight, 1e-6)

    # Language-aware override: prevent English-only ML models from outvoting DeBERTa-v3 on non-English text
    if non_english and scores.get("deberta_v3", 0.0) >= 0.70:
        active_names = sorted(scores.keys())
        return DetectionResult(
            "malicious",
            round(max(ensemble_score, scores["deberta_v3"]), 4),
            [f"ensemble_multilingual:{'+'.join(active_names)}"],
        )

    # Require weighted consensus + majority agreement for malicious when 3+ models are active
    char_lr_high = scores.get("char_logreg", 0.0) >= 0.88
    deberta_high = scores.get("deberta_v3", 0.0) >= 0.90
    positive_votes = sum(1 for val in scores.values() if val >= 0.50)
    has_majority = positive_votes > len(scores) / 2

    active_names = sorted(scores.keys())
    if (
        (ensemble_score >= 0.62 and has_majority)
        or (ensemble_score >= 0.75 and positive_votes >= 2)
        or (char_lr_high and positive_votes >= 2)
        or (deberta_high and positive_votes >= 2 and ensemble_score >= 0.58)
    ):
        final_score = max(ensemble_score, scores.get("char_logreg", 0.0) if char_lr_high else ensemble_score)
        return DetectionResult("malicious", round(final_score, 4), [f"ensemble:{'+'.join(active_names)}"])
    if ensemble_score >= 0.55 and has_majority:
        return DetectionResult("suspicious", round(ensemble_score, 4), [f"ensemble_uncertain:{'+'.join(active_names)}"])
    return DetectionResult("benign", round(ensemble_score, 4), [])


def detect_prompt_injection(text: str) -> DetectionResult:
    if not text:
        return DetectionResult("benign", 0.0, [])

    normalized = normalize_unicode(text)
    primary = _detect_single_text(normalized)
    if primary.label in {"malicious", "suspicious"}:
        return primary

    # Pre-decoder / de-obfuscation pass (Base64, Hex, URL-encoded, Reversed)
    decoded_candidates, tags = extract_deobfuscated_candidates(normalized)
    for candidate in decoded_candidates:
        sub = _detect_single_text(candidate)
        if sub.label in {"malicious", "suspicious"}:
            return DetectionResult(
                "malicious",
                round(max(sub.score, 0.85), 4),
                [f"deobfuscated:{'+'.join(tags)}", *sub.matched_rules],
            )

    return primary


def active_defense_models() -> list[str]:
    """Return the list of prompt-injection defense models currently loaded/available."""
    active: list[str] = []
    if _load_ml_model() is not None:
        active.append("linear_svm")
    if _load_char_lr_model() is not None:
        active.append("char_logreg")
    if _load_lgbm_model() is not None:
        active.append("lightgbm")
    if _load_deberta_model() is not None:
        active.append("deberta_v3")
    return active
