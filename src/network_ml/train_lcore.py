from __future__ import annotations

import csv
from pathlib import Path
import random

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None

LCORE_FEATURES = (
    "ICMP loss",
    "ICMP response time",
    "U_ Operational_ status",
    "B1_Operational_ status",
    "P1_Operational _status",
    "SNMP agent availability",
    "Uptime (network)",
    "Hop_to_server",
    "Hop_to_core",
    "downstream_dependents",
    "path_up",
)


def _to_float(value: str | None) -> float:
    if value is None:
        return 0.0
    s = value.strip()
    if not s or s.lower() in {"nan", "null", "none"}:
        return 0.0
    try:
        return float(s)
    except ValueError:
        return 0.0


def load_lcore_dataset(dataset_dir: Path, max_healthy: int = 10000) -> tuple[np.ndarray, np.ndarray]:
    healthy_rows: list[list[float]] = []
    fault_rows: list[list[float]] = []
    rng = random.Random(42)
    seen_healthy = 0

    for path in sorted(dataset_dir.glob("LCORE-D R*.csv")):
        with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                label = (row.get("class") or "").strip().upper()
                if label not in {"H", "F"}:
                    continue
                feats = [_to_float(row.get(col)) for col in LCORE_FEATURES]
                if label == "F":
                    fault_rows.append(feats)
                else:
                    seen_healthy += 1
                    if len(healthy_rows) < max_healthy:
                        healthy_rows.append(feats)
                    else:
                        idx = rng.randrange(seen_healthy)
                        if idx < max_healthy:
                            healthy_rows[idx] = feats

    X = np.asarray(healthy_rows + fault_rows, dtype=np.float64)
    y = np.asarray([0] * len(healthy_rows) + [1] * len(fault_rows), dtype=np.int64)
    return X, y


def train() -> tuple[Path, Path]:
    root = Path(__file__).resolve().parents[2]
    dataset_dir = root / "dataset" / "Network Troubleshooting and Mornitoring"
    X, y = load_lcore_dataset(dataset_dir)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    if XGBClassifier is not None:
        neg = int((y_train == 0).sum())
        pos = max(int((y_train == 1).sum()), 1)
        clf = XGBClassifier(
            n_estimators=150,
            max_depth=6,
            learning_rate=0.08,
            scale_pos_weight=neg / pos,
            eval_metric="logloss",
            random_state=42,
            n_jobs=-1,
        )
        model_name = "XGBoost"
        out_name = "lcore_fault_xgb.joblib"
    else:
        clf = RandomForestClassifier(
            n_estimators=100,
            max_depth=12,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        model_name = "RandomForest"
        out_name = "lcore_fault_rf.joblib"
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)
    print(
        f"LCORE-D {model_name} (Train={len(X_train)}, Test={len(X_test)}, Faults={int(y.sum())}): "
        f"Acc={accuracy_score(y_test, preds):.4f} "
        f"Prec={precision_score(y_test, preds, zero_division=0):.4f} "
        f"Rec={recall_score(y_test, preds, zero_division=0):.4f} "
        f"F1={f1_score(y_test, preds, zero_division=0):.4f}"
    )

    iso = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_train[y_train == 0])
    iso_preds = np.where(iso.predict(X_test) == -1, 1, 0)
    print(
        f"LCORE-D IsolationForest: "
        f"Prec={precision_score(y_test, iso_preds, zero_division=0):.4f} "
        f"Rec={recall_score(y_test, iso_preds, zero_division=0):.4f} "
        f"F1={f1_score(y_test, iso_preds, zero_division=0):.4f}"
    )

    model_dir = root / "models"
    model_dir.mkdir(parents=True, exist_ok=True)
    clf_path = model_dir / out_name
    iso_path = model_dir / "lcore_anomaly_if.joblib"
    joblib.dump({"features": LCORE_FEATURES, "model": clf, "model_name": model_name}, clf_path, compress=3)
    joblib.dump({"features": LCORE_FEATURES, "model": iso}, iso_path, compress=3)
    return clf_path, iso_path


if __name__ == "__main__":
    print(train())
