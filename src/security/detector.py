import logging
import re
from dataclasses import dataclass
from pathlib import Path

import joblib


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

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "prompt_detector.joblib"
DEBERTA_DIR = Path(__file__).resolve().parents[2] / "models" / "deberta_prompt_detector"
_ml_model = None
_deberta_bundle = None


def _load_ml_model():
    global _ml_model
    if _ml_model is None and MODEL_PATH.exists():
        _ml_model = joblib.load(MODEL_PATH)
    return _ml_model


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
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:
            logger.warning(
                "DeBERTa checkpoint exists but PyTorch/Transformers is unavailable: %s",
                exc,
            )
            _deberta_bundle = False
            return None

        tokenizer = AutoTokenizer.from_pretrained(DEBERTA_DIR)
        model = AutoModelForSequenceClassification.from_pretrained(DEBERTA_DIR)
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        model.to(device)
        model.eval()
        _deberta_bundle = (tokenizer, model, torch, device)
        logger.info("Loaded DeBERTa prompt detector from %s on %s.", DEBERTA_DIR, device)
    return _deberta_bundle if _deberta_bundle is not False else None


def detect_prompt_injection(text: str) -> DetectionResult:
    if not text:
        return DetectionResult("benign", 0.0, [])

    matches: list[str] = []
    score = 0.0
    for name, pattern in INJECTION_RULES.items():
        if pattern.search(text):
            matches.append(name)
            score += 0.35

    if matches:
        return DetectionResult("malicious", min(score, 1.0), matches)

    deberta = _load_deberta_model()
    if deberta is not None:
        tokenizer, model, torch, device = deberta
        inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=96)
        inputs = {name: tensor.to(device) for name, tensor in inputs.items()}
        with torch.no_grad():
            probs = torch.softmax(model(**inputs).logits, dim=-1)[0]
            malicious_prob = float(probs[1].item())
        if malicious_prob >= 0.65:
            return DetectionResult("malicious", malicious_prob, ["deberta_v3"])
        if malicious_prob >= 0.40:
            return DetectionResult("suspicious", malicious_prob, ["deberta_v3_uncertain"])

    ml_model = _load_ml_model()
    if ml_model is not None:
        label = int(ml_model.predict([text])[0])
        probability = ml_model.decision_function([text])[0]
        score = min(max((probability + 1.0) / 2.0, 0.0), 1.0)
        if label == 1 and score >= 0.55:
            return DetectionResult("malicious", score, ["linear_svm"])
        if score >= 0.40:
            return DetectionResult("suspicious", score, ["linear_svm_uncertain"])
    return DetectionResult("benign", 0.05, [])

