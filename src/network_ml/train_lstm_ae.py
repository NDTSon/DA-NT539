from __future__ import annotations

from pathlib import Path
import numpy as np

from src.network_ml.train_lcore import LCORE_FEATURES, load_lcore_dataset


def build_sequences(X: np.ndarray, seq_len: int = 10) -> np.ndarray:
    if len(X) < seq_len:
        return np.empty((0, seq_len, X.shape[1]), dtype=np.float32)
    return np.stack([X[i : i + seq_len] for i in range(0, len(X) - seq_len + 1, seq_len)]).astype(np.float32)


def train(epochs: int = 10, seq_len: int = 10) -> Path:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset

    class LSTMAutoencoder(nn.Module):
        def __init__(self, n_features: int, hidden_dim: int = 32) -> None:
            super().__init__()
            self.encoder = nn.LSTM(n_features, hidden_dim, batch_first=True)
            self.decoder = nn.LSTM(hidden_dim, n_features, batch_first=True)

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            _, (h, _) = self.encoder(x)
            repeated = h.repeat(x.size(1), 1, 1).permute(1, 0, 2)
            out, _ = self.decoder(repeated)
            return out

    root = Path(__file__).resolve().parents[2]
    dataset_dir = root / "dataset" / "Network Troubleshooting and Mornitoring"
    X, y = load_lcore_dataset(dataset_dir, max_healthy=5000)
    X_healthy = X[y == 0]
    mean = X_healthy.mean(axis=0, keepdims=True)
    std = np.where(X_healthy.std(axis=0, keepdims=True) < 1e-6, 1.0, X_healthy.std(axis=0, keepdims=True))
    seqs = build_sequences((X_healthy - mean) / std, seq_len=seq_len)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = LSTMAutoencoder(len(LCORE_FEATURES)).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3)
    criterion = nn.MSELoss()
    loader = DataLoader(TensorDataset(torch.from_numpy(seqs)), batch_size=64, shuffle=True)

    model.train()
    for epoch in range(epochs):
        total_loss = 0.0
        for (batch,) in loader:
            batch = batch.to(device)
            optimizer.zero_grad()
            loss = criterion(model(batch), batch)
            loss.backward()
            optimizer.step()
            total_loss += float(loss.item())
        print(f"Epoch {epoch + 1}/{epochs} loss={total_loss / max(len(loader), 1):.4f}")

    out_path = root / "models" / "lcore_lstm_ae.pt"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.state_dict(), "mean": mean, "std": std, "features": LCORE_FEATURES}, out_path)
    return out_path


if __name__ == "__main__":
    print(train())
