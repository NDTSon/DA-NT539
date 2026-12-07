from __future__ import annotations

import csv
import os
import random
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

try:
    from lightgbm import LGBMClassifier
except (ImportError, OSError):
    LGBMClassifier = None

from src.ids_monitor.features import FEATURE_COLUMNS, cicids_features


BENIGN_SAMPLE_LIMIT = 20_000
ATTACK_LABEL_SAMPLE_LIMIT = 5_000
RANDOM_SEED = 42


def normalize_attack_label(value: str) -> str:
    # CICIDS2017's web labels contain a replacement character where a separator was
    # lost during CSV decoding; remove that artifact without combining attack types.
    label = " ".join(value.strip().replace("\ufffd", " ").split())
    return "BENIGN" if label.casefold() == "benign" else label


def _reservoir_add(
    samples: dict[str, list[np.ndarray]],
    seen: Counter[str],
    label: str,
    features: np.ndarray,
    rng: random.Random,
) -> None:
    limit = BENIGN_SAMPLE_LIMIT if label.casefold() == "benign" else ATTACK_LABEL_SAMPLE_LIMIT
    seen[label] += 1
    bucket = samples[label]
    if len(bucket) < limit:
        bucket.append(features)
        return
    replacement = rng.randrange(seen[label])
    if replacement < limit:
        bucket[replacement] = features


def collect_training_sample(dataset_dir: Path) -> tuple[np.ndarray, np.ndarray, dict[str, int], int]:
    paths = sorted(dataset_dir.glob("*.csv"))
    if not paths:
        raise FileNotFoundError(f"No CICIDS CSV files found in {dataset_dir}")

    rng = random.Random(RANDOM_SEED)
    samples: dict[str, list[np.ndarray]] = defaultdict(list)
    seen: Counter[str] = Counter()
    rows_scanned = 0

    for path in paths:
        with path.open("r", newline="", encoding="utf-8-sig", errors="replace") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames:
                raise ValueError(f"CSV has no header: {path.name}")
            columns = {name.strip(): name for name in reader.fieldnames if name}
            required = (*FEATURE_COLUMNS, "Label")
            missing = [column for column in required if column not in columns]
            if missing:
                raise ValueError(f"{path.name} is missing required columns: {missing}")

            for raw_row in reader:
                label_value = (raw_row.get(columns["Label"]) or "").strip()
                if not label_value:
                    continue
                label = normalize_attack_label(label_value)
                row = {column: raw_row.get(columns[column]) for column in FEATURE_COLUMNS}
                features = cicids_features(row)
                _reservoir_add(samples, seen, label, features, rng)
                rows_scanned += 1

    counts = {label: len(rows) for label, rows in samples.items()}
    insufficient = [label for label, count in counts.items() if count < 2]
    if "BENIGN" not in counts or len(counts) < 3 or insufficient:
        raise ValueError(
            "Multiclass training requires BENIGN and at least two samples for every label, "
            f"including two attack classes; missing BENIGN: {'BENIGN' not in counts}; "
            f"insufficient classes: {insufficient}"
        )

    X = np.asarray([row for rows in samples.values() for row in rows], dtype=np.float64)
    y = np.asarray(
        [label for label, rows in samples.items() for _ in rows],
        dtype=str,
    )
    return X, y, counts, rows_scanned


def train_model(dataset_dir: Path, model_path: Path) -> dict[str, Any]:
    X, y, sample_counts, rows_scanned = collect_training_sample(dataset_dir)
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=RANDOM_SEED,
        stratify=y,
    )
    if LGBMClassifier is not None:
        model = LGBMClassifier(
            n_estimators=120,
            num_leaves=31,
            learning_rate=0.08,
            class_weight="balanced",
            random_state=RANDOM_SEED,
            n_jobs=-1,
            verbose=-1,
        )
        version = "lightgbm-multiclass-v1"
    else:
        model = HistGradientBoostingClassifier(
            max_iter=100,
            max_leaf_nodes=15,
            min_samples_leaf=30,
            l2_regularization=1.0,
            class_weight="balanced",
            random_state=RANDOM_SEED,
        )
        version = "multiclass-v1"
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    labels = [str(label) for label in model.classes_]
    metadata = {
        "dataset": "CICIDS2017",
        "version": version,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "rows_scanned": rows_scanned,
        "sample_counts": sample_counts,
        "class_labels": labels,
        "validation": {
            "accuracy": float(accuracy_score(y_test, predictions)),
            "macro_f1": float(f1_score(y_test, predictions, labels=labels, average="macro", zero_division=0)),
            "macro_precision": float(
                precision_score(y_test, predictions, labels=labels, average="macro", zero_division=0)
            ),
            "macro_recall": float(
                recall_score(y_test, predictions, labels=labels, average="macro", zero_division=0)
            ),
        },
    }
    bundle = {"schema_version": 2, "features": FEATURE_COLUMNS, "model": model, "metadata": metadata}

    model_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = model_path.with_name(f"{model_path.name}.{os.getpid()}.tmp")
    try:
        joblib.dump(bundle, temporary_path, compress=3)
        os.replace(temporary_path, model_path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
    return bundle
