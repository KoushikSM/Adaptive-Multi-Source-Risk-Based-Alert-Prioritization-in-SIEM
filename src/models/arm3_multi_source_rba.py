"""Arm 3: Multi-source RBA with learnable temporal decay.

Two innovations over Arm 2:

  1. Multi-source fusion. Every entity has ONE risk score built from all five
     sources. Each source has a learned weight w_s telling the model how much
     that source matters.

  2. Learnable decay. The rate at which past evidence fades (alpha) is a
     parameter learned jointly with the source weights, not hand-picked.

Training uses time-binned aggregation (15-minute bins) so the recurrence is
efficient to compute in PyTorch. For each (entity, bin) we predict whether
that entity had attacker activity in that bin using accumulated multi-source
risk.
"""

from __future__ import annotations

import math

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F
import yaml

from src.utils.paths import (
    LABELED_DIR,
    RESULTS_DIR,
    CONFIGS_DIR,
    ensure_output_dirs,
)
from src.models.schema import ALERT_COLUMNS


BIN_MINUTES = 15
SOURCES = ["dns", "apache", "auth", "vpn", "audit"]
ENTITY_COL = {
    "dns": "client_ip",
    "apache": "client_ip",
    "auth": "user",
    "vpn": "user",
    "audit": "acct",
}


# ---------------------------------------------------------------------------
# Data loading: flatten all sources into one long-format event table
# ---------------------------------------------------------------------------
def load_all_events() -> pd.DataFrame:
    """Load 5 labelled parquets, attach Arm 1 event scores, unify to a single table."""
    arm1 = pd.read_parquet(RESULTS_DIR / "arm1_alerts.parquet")
    arm1["source_file"] = arm1["source_file"].fillna("").astype(str)

    frames = []
    for source in SOURCES:
        df = pd.read_parquet(LABELED_DIR / f"{source}.parquet")
        if "source_file" not in df.columns:
            df["source_file"] = ""
        df["source_file"] = df["source_file"].fillna("").astype(str)

        src_arm1 = arm1[arm1["source"] == source]
        scores = (
            src_arm1.groupby(["source_file", "line_no"])["severity"]
            .sum()
            .reset_index()
            .rename(columns={"severity": "event_score"})
        )
        df = df.merge(scores, on=["source_file", "line_no"], how="left")
        df["event_score"] = df["event_score"].fillna(0.0)

        entity_col = ENTITY_COL[source]
        if entity_col not in df.columns:
            df[entity_col] = None
        df["entity"] = df[entity_col].astype(str)
        df = df[df["entity"].notna() & (df["entity"] != "") & (df["entity"] != "None")]

        df["source"] = source
        frames.append(df[["timestamp", "entity", "source", "event_score", "is_attacker", "line_no", "source_file"]])

    return pd.concat(frames, ignore_index=True)


# ---------------------------------------------------------------------------
# Build training tensors: [n_entities, n_bins, n_sources] and [n_entities, n_bins]
# ---------------------------------------------------------------------------
def build_tensors(events: pd.DataFrame, bin_minutes: int = BIN_MINUTES):
    events = events.copy()

    t_min = events["timestamp"].min().floor("h")
    t_max = events["timestamp"].max().ceil("h")
    bin_edges = pd.date_range(start=t_min, end=t_max, freq=f"{bin_minutes}min")
    n_bins = len(bin_edges) - 1
    if n_bins < 1:
        raise ValueError("Not enough time span to build bins")

    entities = sorted(events["entity"].unique().tolist())
    entity_to_idx = {e: i for i, e in enumerate(entities)}
    source_to_idx = {s: i for i, s in enumerate(SOURCES)}
    n_entities = len(entities)
    n_sources = len(SOURCES)

    # tz-safe bin assignment using pd.cut with datetime edges
    events["bin_idx"] = pd.cut(
        events["timestamp"],
        bins=bin_edges,
        labels=False,
        include_lowest=True,
        right=False,
    )
    events = events[events["bin_idx"].notna()].copy()
    events["bin_idx"] = events["bin_idx"].astype(int)
    events["e_idx"] = events["entity"].map(entity_to_idx).astype(int)
    events["s_idx"] = events["source"].map(source_to_idx).astype(int)

    X = np.zeros((n_entities, n_bins, n_sources), dtype=np.float32)
    np.add.at(
        X,
        (events["e_idx"].values, events["bin_idx"].values, events["s_idx"].values),
        events["event_score"].astype(np.float32).values,
    )
    # Log-scale to prevent DNS dominance: log(1 + score) keeps ordering but compresses range
    X = np.log1p(X).astype(np.float32)

    Y = np.zeros((n_entities, n_bins), dtype=np.float32)
    attacker = events[events["is_attacker"]]
    np.add.at(Y, (attacker["e_idx"].values, attacker["bin_idx"].values), 1.0)
    Y = (Y > 0).astype(np.float32)

    return X, Y, entities, bin_edges


# ---------------------------------------------------------------------------
# PyTorch model
# ---------------------------------------------------------------------------
class MultiSourceRBA(nn.Module):
    """Multi-source RBA with a single learnable decay rate.

    - w_s = softplus(raw_weights[s])   -> positive, per-source contribution weight
    - alpha = sigmoid(logit_alpha)     -> in (0, 1), the per-bin decay factor
    - bias                             -> global threshold offset

    Forward pass:
      contrib[e, t] = sum_s w_s * X[e, t, s]
      risk[e, t]    = alpha * risk[e, t-1] + contrib[e, t]
      logit[e, t]   = risk[e, t] - bias
    """

    def __init__(self, n_sources: int = 5, init_half_life_hours: float = 24.0, bin_minutes: int = BIN_MINUTES):
        super().__init__()
        self.n_sources = n_sources
        self.bin_minutes = bin_minutes
        # Small random init so sources can differentiate through training
        self.raw_weights = nn.Parameter(torch.randn(n_sources) * 0.3)
        # alpha = exp(-ln2 / (half_life_bins))
        half_life_bins = init_half_life_hours * 60.0 / bin_minutes
        init_alpha = math.exp(-math.log(2) / half_life_bins)
        init_alpha = min(max(init_alpha, 1e-4), 1 - 1e-4)
        self.logit_alpha = nn.Parameter(torch.tensor(math.log(init_alpha / (1 - init_alpha)), dtype=torch.float32))
        self.bias = nn.Parameter(torch.tensor(0.0))

    def get_weights(self) -> torch.Tensor:
        return F.softplus(self.raw_weights)

    def get_alpha(self) -> torch.Tensor:
        return torch.sigmoid(self.logit_alpha)

    def get_half_life_hours(self) -> float:
        alpha = float(self.get_alpha().item())
        if alpha >= 1.0:
            return float("inf")
        half_life_bins = math.log(2) / -math.log(alpha)
        return half_life_bins * self.bin_minutes / 60.0

    def forward(self, X: torch.Tensor) -> torch.Tensor:
        w = self.get_weights()
        alpha = self.get_alpha()

        # Per-bin weighted contribution
        contrib = (X * w).sum(dim=-1)  # [n_entities, n_bins]

        # Recurrence: risk_t = alpha * risk_{t-1} + contrib_t
        n_bins = contrib.shape[1]
        risk_out = torch.zeros_like(contrib)
        risk_prev = torch.zeros(contrib.shape[0], dtype=contrib.dtype, device=contrib.device)
        for t in range(n_bins):
            risk_prev = alpha * risk_prev + contrib[:, t]
            risk_out[:, t] = risk_prev

        logits = risk_out - self.bias
        return logits, risk_out


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------
def train(X: np.ndarray, Y: np.ndarray, epochs: int, lr: float, bin_minutes: int, init_half_life_hours: float) -> MultiSourceRBA:
    # Reproducibility: fix the random seed so every run gives identical weights.
    torch.manual_seed(42)
    np.random.seed(42)

    X_t = torch.tensor(X, dtype=torch.float32)
    Y_t = torch.tensor(Y, dtype=torch.float32)

    pos = float(Y_t.sum().item())
    neg = float(Y_t.numel() - pos)
    pos_weight = torch.tensor([neg / max(pos, 1.0)], dtype=torch.float32)

    model = MultiSourceRBA(n_sources=X.shape[2], init_half_life_hours=init_half_life_hours, bin_minutes=bin_minutes)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)

    print(f"Training tensor shape={X.shape}, positive bins={int(pos)}, negative bins={int(neg)}")
    print(f"pos_weight (for class imbalance) = {pos_weight.item():.2f}")

    for epoch in range(1, epochs + 1):
        logits, _ = model(X_t)
        loss = F.binary_cross_entropy_with_logits(logits, Y_t, pos_weight=pos_weight)
        optimizer.zero_grad()
        loss.backward()
        optimizer.step()

        if epoch % 5 == 0 or epoch == 1:
            w = model.get_weights().detach().numpy().round(3)
            hl = model.get_half_life_hours()
            b = float(model.bias.item())
            print(f"epoch {epoch:3d}: loss={loss.item():.4f}  weights={w.tolist()}  half_life={hl:.2f}h  bias={b:.2f}")

    return model


# ---------------------------------------------------------------------------
# Alert generation from the trained model
# ---------------------------------------------------------------------------
def generate_alerts(model: MultiSourceRBA, X: np.ndarray, entities: list[str], bin_edges: pd.DatetimeIndex, prob_threshold: float = 0.3) -> pd.DataFrame:
    """Alert on every (entity, bin) where the model's sigmoid probability is above
    the threshold.

    Earlier versions fired only on threshold crossings, which drops most of the
    model's information. This version fires on every bin the model is worried
    about, so downstream metrics (recall, accuracy) reflect the model's actual
    output rather than a summary of it.
    """
    X_t = torch.tensor(X, dtype=torch.float32)
    with torch.no_grad():
        logits, risk = model(X_t)
        probs = torch.sigmoid(logits).numpy()

    # Save the full per-(entity, bin) probability grid so the evaluation
    # script can use it for per-event decisions.
    _save_predictions(probs, entities, bin_edges)

    print(f"Alert on every bin where probability >= {prob_threshold}")

    above = probs >= prob_threshold
    e_idx, t_idx = np.where(above)
    if len(e_idx) == 0:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    return pd.DataFrame(
        {
            "alert_time": bin_edges[t_idx].values,
            "entity": [entities[i] for i in e_idx],
            "source": "multi",
            "rule_name": "arm3_multi_source",
            "severity": np.clip((probs[e_idx, t_idx] * 5).astype(int) + 1, 1, 5),
            "line_no": -1,
            "source_file": "",
        }
    )


def _save_predictions(probs: np.ndarray, entities: list[str], bin_edges: pd.DatetimeIndex) -> None:
    """Save per-(entity, bin) probabilities as a long-format parquet.

    Columns: entity, bin_start, bin_end, prob. Used by the comparison script
    to compute per-event predictions that can consider high-confidence bins
    on their own, not just alert crossings.
    """
    n_entities, n_bins = probs.shape
    rows = []
    for e_idx in range(n_entities):
        for t_idx in range(n_bins):
            rows.append({
                "entity": entities[e_idx],
                "bin_start": bin_edges[t_idx],
                "bin_end": bin_edges[t_idx + 1] if t_idx + 1 < len(bin_edges) else bin_edges[t_idx],
                "prob": float(probs[e_idx, t_idx]),
            })
    df = pd.DataFrame(rows)
    out_path = RESULTS_DIR / "arm3_predictions.parquet"
    df.to_parquet(out_path, index=False)
    print(f"Saved per-bin probabilities ({len(df)} rows) to {out_path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    ensure_output_dirs()

    with open(CONFIGS_DIR / "scenario.yaml") as f:
        cfg = yaml.safe_load(f)

    lr = float(cfg["arm3"]["lr"])
    epochs = int(cfg["arm3"]["epochs"])
    init_hl = float(cfg["arm3"]["decay_init_hours"])
    threshold_pct = float(cfg["arm3"]["threshold_percentile"])

    print("Arm 3 config:")
    print(f"  lr={lr}, epochs={epochs}, initial half-life={init_hl}h, threshold={threshold_pct}%\n")

    print("Loading all events...")
    events = load_all_events()
    print(f"Total events: {len(events)}, distinct entities: {events['entity'].nunique()}")

    print("\nBuilding training tensors...")
    X, Y, entities, bin_edges = build_tensors(events, bin_minutes=BIN_MINUTES)
    print(f"X shape: {X.shape} (entities x bins x sources)")
    print(f"Y shape: {Y.shape}   positive={int(Y.sum())}, negative={int(Y.size - Y.sum())}")

    print("\nTraining...")
    model = train(X, Y, epochs=epochs, lr=lr, bin_minutes=BIN_MINUTES, init_half_life_hours=init_hl)

    print("\nLearned parameters:")
    weights = model.get_weights().detach().numpy()
    for source, w in zip(SOURCES, weights):
        print(f"  weight[{source:<7}] = {w:.3f}")
    print(f"  half-life         = {model.get_half_life_hours():.2f} hours")
    print(f"  bias              = {float(model.bias.item()):.3f}")

    print("\nGenerating alerts...")
    # Fire on every bin where the model's probability is above 0.3.
    # Lower threshold + all-bins (not just crossings) gives the model room to
    # express recall properly.
    alerts = generate_alerts(model, X, entities, bin_edges, prob_threshold=0.3)
    out_path = RESULTS_DIR / "arm3_alerts.parquet"
    alerts.to_parquet(out_path, index=False)
    print(f"Arm 3 produced {len(alerts)} alerts, saved to {out_path}")

    if len(alerts):
        tmp = alerts.copy()
        tmp["date"] = pd.to_datetime(tmp["alert_time"], utc=True).dt.date
        print("\nAlerts per day:")
        for date, n in tmp.groupby("date").size().items():
            print(f"  {date}  {n}")


if __name__ == "__main__":
    main()
