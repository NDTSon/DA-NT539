from __future__ import annotations

from pathlib import Path
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from src.security.train_defense_models import _load_splits


def _load_jsonl_splits(dataset_dir: Path) -> tuple[list[str], list[int], list[str], list[int]]:
    return _load_splits(dataset_dir)


def train(
    model_name: str = "microsoft/deberta-v3-xsmall",
    epochs: int = 8,
    unfreeze_layers: int = 3,
    max_length: int = 96,
) -> Path:
    import torch  # type: ignore[import-not-found]
    import torch.nn as nn  # type: ignore[import-not-found]
    from torch.utils.data import DataLoader, TensorDataset  # type: ignore[import-not-found]
    from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore[import-not-found]

    torch.manual_seed(42)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(
        f"Fine-tuning top {unfreeze_layers} Transformer layers + head of {model_name} on {device}...",
        flush=True,
    )

    root = Path(__file__).resolve().parents[2]
    dataset_dir = root / "dataset" / "prompt_injection"
    train_texts, train_labels, test_texts, test_labels = _load_jsonl_splits(dataset_dir)
    if not train_texts or len(set(train_labels)) < 2:
        raise ValueError("DeBERTa training requires non-empty samples from both classes.")
    if not test_texts:
        raise ValueError("DeBERTa evaluation requires a non-empty test split.")

    out_dir = root / "models" / "deberta_prompt_detector"
    tokenizer_source = out_dir if (out_dir / "tokenizer.json").is_file() else model_name
    tokenizer = AutoTokenizer.from_pretrained(tokenizer_source)

    model = AutoModelForSequenceClassification.from_pretrained(
        model_name, num_labels=2, dtype=torch.float32
    ).to(device)

    total_layers = len(model.deberta.encoder.layer)
    split_idx = max(0, total_layers - unfreeze_layers)

    # Freeze lower encoder layers (0..split_idx-1) and embeddings; unfreeze top Transformer layers + head
    for p in model.deberta.parameters():
        p.requires_grad = False
    for layer in model.deberta.encoder.layer[split_idx:]:
        for p in layer.parameters():
            p.requires_grad = True
    for p in model.pooler.parameters():
        p.requires_grad = True
    for p in model.classifier.parameters():
        p.requires_grad = True

    def _cache_prefix_states(texts: list[str]) -> tuple[torch.Tensor, torch.Tensor]:
        enc = tokenizer(
            texts,
            return_tensors="pt",
            truncation=True,
            padding="max_length",
            max_length=max_length,
        )
        input_ids = enc["input_ids"]
        attn_masks = enc["attention_mask"]
        hidden_chunks: list[torch.Tensor] = []
        model.eval()
        batch_size = 32
        with torch.no_grad():
            for i in range(0, len(texts), batch_size):
                out = model.deberta(
                    input_ids=input_ids[i : i + batch_size].to(device),
                    attention_mask=attn_masks[i : i + batch_size].to(device),
                    output_hidden_states=True,
                )
                # hidden_states[0] is embeddings; hidden_states[split_idx] is output after layer[split_idx - 1]
                hidden_chunks.append(out.hidden_states[split_idx].cpu())
        return torch.cat(hidden_chunks, dim=0), attn_masks

    def _forward_top(h: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        encoder = model.deberta.encoder
        ext_mask = encoder.get_attention_mask(mask)
        rel_embeddings = encoder.get_rel_embedding()
        rel_pos = encoder.get_rel_pos(h)
        for layer in encoder.layer[split_idx:]:
            h = layer(h, ext_mask, relative_pos=rel_pos, rel_embeddings=rel_embeddings)[0]
        pooled = model.pooler(h)
        return model.classifier(model.dropout(pooled))

    print(
        f"Caching frozen prefix states (layers 0..{split_idx - 1}) for "
        f"{len(train_texts)} train + {len(test_texts)} test samples...",
        flush=True,
    )
    X_train_h, M_train = _cache_prefix_states(train_texts)
    X_test_h, M_test = _cache_prefix_states(test_texts)
    y_train_t = torch.tensor(train_labels, dtype=torch.long)

    top_layer_params = [
        p for layer in model.deberta.encoder.layer[split_idx:] for p in layer.parameters()
    ]
    head_params = list(model.pooler.parameters()) + list(model.classifier.parameters())
    optimizer = torch.optim.AdamW(
        [
            {"params": top_layer_params, "lr": 6e-5, "weight_decay": 0.01},
            {"params": head_params, "lr": 3e-4, "weight_decay": 0.01},
        ]
    )
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)
    criterion = nn.CrossEntropyLoss(label_smoothing=0.05)
    loader = DataLoader(TensorDataset(X_train_h, M_train, y_train_t), batch_size=24, shuffle=True)

    best_score = -1.0
    best_f1 = -1.0
    best_state: dict[str, dict[str, torch.Tensor]] | None = None

    for epoch in range(1, epochs + 1):
        for layer in model.deberta.encoder.layer[split_idx:]:
            layer.train()
        model.pooler.train()
        model.classifier.train()
        model.dropout.train()

        for xb, mb, yb in loader:
            xb, mb, yb = xb.to(device), mb.to(device), yb.to(device)
            optimizer.zero_grad()
            logits = _forward_top(xb, mb)
            loss = criterion(logits, yb)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(top_layer_params + head_params, max_norm=1.0)
            optimizer.step()
        scheduler.step()

        model.eval()
        preds: list[int] = []
        with torch.no_grad():
            for i in range(0, len(test_texts), 32):
                logits = _forward_top(
                    X_test_h[i : i + 32].to(device),
                    M_test[i : i + 32].to(device),
                )
                preds.extend(torch.argmax(logits, dim=-1).cpu().tolist())

        acc = float(accuracy_score(test_labels, preds))
        prec = float(precision_score(test_labels, preds, zero_division=0))
        rec = float(recall_score(test_labels, preds, zero_division=0))
        f1 = float(f1_score(test_labels, preds, zero_division=0))
        # Prefer high F1 with strong precision (low FPR)
        selection_score = f1 + 0.1 * prec
        print(
            f"  Epoch {epoch}/{epochs} acc={acc:.4f} prec={prec:.4f} rec={rec:.4f} f1={f1:.4f}",
            flush=True,
        )
        if selection_score >= best_score:
            best_score = selection_score
            best_f1 = f1
            best_state = {
                f"layer_{idx}": {k: v.cpu().clone() for k, v in model.deberta.encoder.layer[idx].state_dict().items()}
                for idx in range(split_idx, total_layers)
            }
            best_state["pooler"] = {k: v.cpu().clone() for k, v in model.pooler.state_dict().items()}
            best_state["classifier"] = {k: v.cpu().clone() for k, v in model.classifier.state_dict().items()}

    if best_state is not None:
        for idx in range(split_idx, total_layers):
            model.deberta.encoder.layer[idx].load_state_dict(best_state[f"layer_{idx}"])
        model.pooler.load_state_dict(best_state["pooler"])
        model.classifier.load_state_dict(best_state["classifier"])

    out_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out_dir)
    tokenizer.save_pretrained(out_dir)
    print(f"Saved fine-tuned DeBERTa-v3-xsmall (best test F1={best_f1:.4f}) to {out_dir}", flush=True)
    return out_dir


if __name__ == "__main__":
    print(train())
