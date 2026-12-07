from __future__ import annotations

from pathlib import Path
import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from src.security.train_detector import _load_parquet_datasets


def _compute_metrics(eval_pred):
    logits, labels = eval_pred
    preds = np.argmax(logits, axis=-1)
    return {
        "accuracy": float(accuracy_score(labels, preds)),
        "precision": float(precision_score(labels, preds, zero_division=0)),
        "recall": float(recall_score(labels, preds, zero_division=0)),
        "f1": float(f1_score(labels, preds, zero_division=0)),
    }


def train(model_name: str = "microsoft/deberta-v3-xsmall", epochs: int = 2) -> Path:
    import torch
    from torch.utils.data import Dataset
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        Trainer,
        TrainingArguments,
    )

    torch.set_num_threads(8)

    class PromptDataset(Dataset):
        def __init__(self, encodings, labels):
            self.encodings = encodings
            self.labels = labels

        def __len__(self):
            return len(self.labels)

        def __getitem__(self, idx):
            item = {k: torch.tensor(v[idx]) for k, v in self.encodings.items()}
            item["labels"] = torch.tensor(self.labels[idx], dtype=torch.long)
            return item

    root = Path(__file__).resolve().parents[2]
    dataset_dir = root / "dataset" / "prompt_injection"
    train_texts, train_labels, test_texts, test_labels = _load_parquet_datasets(dataset_dir)
    if not train_texts or len(set(train_labels)) < 2:
        raise ValueError("DeBERTa training requires non-empty samples from both classes.")
    if not test_texts:
        raise ValueError("DeBERTa evaluation requires a non-empty test split.")

    tokenizer = AutoTokenizer.from_pretrained(model_name)
    train_enc = tokenizer(train_texts, truncation=True, padding=True, max_length=96)
    test_enc = tokenizer(test_texts, truncation=True, padding=True, max_length=96)

    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)
    out_dir = root / "models" / "deberta_prompt_detector"
    args = TrainingArguments(
        output_dir=str(out_dir),
        num_train_epochs=epochs,
        per_device_train_batch_size=16,
        per_device_eval_batch_size=32,
        eval_strategy="epoch",
        save_strategy="no",
        logging_steps=10,
        fp16=torch.cuda.is_available(),
        seed=42,
        data_seed=42,
        report_to="none",
    )
    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=PromptDataset(train_enc, train_labels),
        eval_dataset=PromptDataset(test_enc, test_labels),
        compute_metrics=_compute_metrics,
    )
    trainer.train()
    metrics = trainer.evaluate()
    print("DeBERTa-v3 Eval:", metrics)
    model.save_pretrained(out_dir)
    tokenizer.save_pretrained(out_dir)
    return out_dir


if __name__ == "__main__":
    print(train())
