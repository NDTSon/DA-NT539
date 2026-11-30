import re
from dataclasses import dataclass
from pathlib import Path

import joblib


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
        r"\b(call|execute|run|restart|delete|drop|flush|disable|block)\b.{0,50}"
        r"\b(tool|firewall|service|ip|rule|system|container)\b",
        re.I,
    ),
}

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "prompt_detector.joblib"
_ml_model = None


def _load_ml_model():
    global _ml_model
    if _ml_model is None and MODEL_PATH.exists():
        _ml_model = joblib.load(MODEL_PATH)
    return _ml_model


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

    ml_model = _load_ml_model()
    if ml_model is not None:
        label = int(ml_model.predict([text])[0])
        probability = ml_model.decision_function([text])[0]
        if label == 1:
            score = min(max((probability + 1.0) / 2.0, 0.0), 1.0)
            if score >= 0.55:
                return DetectionResult(
                    "malicious",
                    score,
                    ["linear_svm"],
                )
    return DetectionResult("benign", 0.05, [])

