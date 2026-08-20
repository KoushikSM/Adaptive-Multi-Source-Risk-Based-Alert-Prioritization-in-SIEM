"""Arm 2: Single-source Risk-Based Alerting.

For each log source separately:

  1. Give each event a numeric score (reuse Arm 1 rule severities as scores).
  2. Per entity (user or client IP), accumulate scores over time with
     exponential decay (half-life = 24 hours by default).
  3. Fire an alert the moment the entity's cumulative risk crosses the
     threshold (99th percentile of the risk distribution for that source).

Each source is scored independently — DNS does not know about apache.
This is the classic Splunk-style RBA baseline.
"""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

from src.utils.paths import (
    LABELED_DIR,
    RESULTS_DIR,
    CONFIGS_DIR,
    ensure_output_dirs,
)
from src.models.schema import ALERT_COLUMNS


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def load_config() -> dict:
    with open(CONFIGS_DIR / "scenario.yaml", "r") as f:
        return yaml.safe_load(f)


_ENTITY_COL = {
    "dns": "client_ip",
    "apache": "client_ip",
    "auth": "user",
    "vpn": "user",
    "audit": "acct",
}


# ---------------------------------------------------------------------------
# Event scoring: reuse Arm 1 severities
# ---------------------------------------------------------------------------
def get_arm1_scores(source_name: str) -> pd.DataFrame:
    """Return {source_file, line_no} -> total_severity from Arm 1 alerts."""
    alerts = pd.read_parquet(RESULTS_DIR / "arm1_alerts.parquet")
    src = alerts[alerts["source"] == source_name].copy()
    src["source_file"] = src["source_file"].fillna("").astype(str)
    scores = (
        src.groupby(["source_file", "line_no"])["severity"]
        .sum()
        .reset_index()
        .rename(columns={"severity": "event_score"})
    )
    return scores


def load_events(source_name: str) -> pd.DataFrame:
    """Load labelled events for a source and attach event scores."""
    events = pd.read_parquet(LABELED_DIR / f"{source_name}.parquet")
    if "source_file" not in events.columns:
        events["source_file"] = ""
    events["source_file"] = events["source_file"].fillna("").astype(str)

    scores = get_arm1_scores(source_name)
    events = events.merge(scores, on=["source_file", "line_no"], how="left")
    events["event_score"] = events["event_score"].fillna(0.0)
    return events


# ---------------------------------------------------------------------------
# Per-entity exponentially-decayed cumulative risk
# ---------------------------------------------------------------------------
def per_entity_risk(events: pd.DataFrame, half_life_hours: float) -> pd.DataFrame:
    """Add a 'risk' column: per-entity exponentially-decayed cumulative event_score.

    Uses a vectorized-friendly loop over numpy arrays for speed on ~300k rows.
    """
    events = events.sort_values(["_entity", "timestamp"]).reset_index(drop=True)
    lam = math.log(2) / (half_life_hours * 3600.0)  # decay rate per second

    entities = events["_entity"].values
    times = events["timestamp"].astype("int64").values / 1e9  # seconds since epoch
    scores = events["event_score"].values.astype(float)

    risks = np.zeros(len(events), dtype=float)
    prev_entity = None
    prev_time = 0.0
    prev_risk = 0.0

    for i in range(len(events)):
        if entities[i] != prev_entity:
            prev_risk = 0.0
        else:
            dt = times[i] - prev_time
            if dt > 0:
                prev_risk *= math.exp(-lam * dt)
        prev_risk += scores[i]
        risks[i] = prev_risk
        prev_entity = entities[i]
        prev_time = times[i]

    events["risk"] = risks
    return events


# ---------------------------------------------------------------------------
# Threshold crossing -> alerts
# ---------------------------------------------------------------------------
def alerts_from_risk(events: pd.DataFrame, threshold: float, source: str) -> pd.DataFrame:
    """Return an alert row for every event whose accumulated risk exceeds the
    threshold. Earlier versions only fired on the first crossing per entity;
    that produced too few alerts to compute meaningful recall or F1, so the
    behaviour has been changed to fire on every above-threshold event."""
    if events.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    hot = events[events["risk"] >= threshold].copy()
    if hot.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    return pd.DataFrame(
        {
            "alert_time": hot["timestamp"].values,
            "entity": hot["_entity"].values,
            "source": source,
            "rule_name": f"rba_{source}",
            "severity": np.clip(hot["risk"].values.astype(int), 1, 5),
            "line_no": hot["line_no"].values,
            "source_file": hot["source_file"].values,
        }
    )


# ---------------------------------------------------------------------------
# Per-source pipeline
# ---------------------------------------------------------------------------
def compute_source(source_name: str, half_life_hours: float, threshold_pct: float) -> pd.DataFrame:
    events = load_events(source_name)

    entity_col = _ENTITY_COL[source_name]
    events = events[events[entity_col].notna()].copy()
    events["_entity"] = events[entity_col].astype(str)
    events = events[events["_entity"] != ""]

    if events.empty:
        print(f"[{source_name}] no usable events")
        return pd.DataFrame(columns=ALERT_COLUMNS)

    events = per_entity_risk(events, half_life_hours)
    threshold = float(np.percentile(events["risk"], threshold_pct))
    alerts = alerts_from_risk(events, threshold, source_name)

    n_events = len(events)
    n_alerts = len(alerts)
    print(f"[{source_name}] events={n_events} threshold={threshold:.2f} (p{threshold_pct}) alerts={n_alerts}")
    return alerts


def main() -> None:
    ensure_output_dirs()
    cfg = load_config()
    half_life = float(cfg["arm2"]["decay_half_life_hours"])
    threshold_pct = float(cfg["arm2"]["threshold_percentile"])

    print(f"Arm 2 config: half_life={half_life}h, threshold={threshold_pct}%\n")

    all_alerts: list[pd.DataFrame] = []
    for source in ("dns", "apache", "auth", "vpn", "audit"):
        alerts = compute_source(source, half_life, threshold_pct)
        if not alerts.empty:
            all_alerts.append(alerts)

    if not all_alerts:
        print("\nNo alerts produced.")
        return

    combined = pd.concat(all_alerts, ignore_index=True)
    out_path = RESULTS_DIR / "arm2_alerts.parquet"
    combined.to_parquet(out_path, index=False)

    print(f"\nArm 2 produced {len(combined)} total alerts, saved to {out_path}\n")

    # Summary by source
    print("Alerts per source:")
    for source, n in combined.groupby("source").size().sort_values(ascending=False).items():
        print(f"  {source:<10} {n}")

    # Alerts per day
    tmp = combined.copy()
    tmp["date"] = pd.to_datetime(tmp["alert_time"], utc=True).dt.date
    print("\nAlerts per day:")
    for date, n in tmp.groupby("date").size().items():
        print(f"  {date}  {n}")


if __name__ == "__main__":
    main()
