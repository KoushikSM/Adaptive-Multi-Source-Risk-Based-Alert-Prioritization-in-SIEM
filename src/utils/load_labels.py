"""Join AIT-LDS ground-truth labels onto the parsed parquet files.

Label files under D:\\Dataset_capstone\\labels are sparse JSONL. Each row:

    {"line": 4331, "labels": ["attacker_vpn", "foothold"], "rules": {...}}

Only attacker-labelled lines appear in the file, keyed by 1-based line number
in the corresponding raw log.

For each parsed source we produce a labelled parquet in data/labels/ with
three extra columns:

  * is_attacker  (bool)
  * labels       (comma-separated string of raw label names, e.g. "attacker_vpn,foothold")
  * attack_stage (str, the first non-"attacker_" label — usually foothold, escalate, ...)

Usage:  python -m src.utils.load_labels
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from src.utils.paths import (
    PARSED_DIR,
    LABELED_DIR,
    ensure_output_dirs,
    VPN_LABELS,
    DNS_LABELS,
    APACHE_ACCESS_LABELS,
    AUTH_LABELS,
    AUDIT_INTRANET_LABELS,
    AUDIT_SHARE_LABELS,
)


def load_label_file(path: Path) -> dict[int, dict]:
    """Read a sparse JSONL label file. Return {line_no: {'labels': str, 'attack_stage': str|None}}."""
    if not path or not path.exists():
        print(f"  (label file missing: {path})")
        return {}

    result: dict[int, dict] = {}
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            line_no = obj["line"]
            labels = obj.get("labels", [])
            # First label that doesn't start with "attacker_" is the stage
            stage = next((l for l in labels if not l.startswith("attacker_")), None)
            result[line_no] = {
                "labels": ",".join(labels),
                "attack_stage": stage,
            }
    return result


def _apply_labels(df: pd.DataFrame, labels_map: dict[int, dict], target_mask=None) -> pd.DataFrame:
    """Add is_attacker, labels, attack_stage columns based on line_no lookup.

    target_mask (optional) is a boolean Series marking rows eligible for labelling.
    Rows outside the mask are always marked benign.
    """
    df = df.copy()
    df["labels"] = ""
    df["attack_stage"] = None

    if target_mask is None:
        target_mask = pd.Series(True, index=df.index)

    line_to_labels = {ln: info["labels"] for ln, info in labels_map.items()}
    line_to_stage = {ln: info["attack_stage"] for ln, info in labels_map.items()}

    matched = df.loc[target_mask, "line_no"].map(line_to_labels)
    df.loc[target_mask, "labels"] = matched.fillna("")

    matched_stage = df.loc[target_mask, "line_no"].map(line_to_stage)
    df.loc[target_mask, "attack_stage"] = matched_stage

    df["is_attacker"] = df["labels"].astype(str).str.len() > 0
    return df


def _print_summary(name: str, df: pd.DataFrame) -> None:
    total = len(df)
    n_att = int(df["is_attacker"].sum())
    pct = 100.0 * n_att / total if total else 0.0
    stage_counts = df.loc[df["is_attacker"], "attack_stage"].value_counts().to_dict()
    print(f"[{name}] rows={total}, attacker={n_att} ({pct:.2f}%), stages={stage_counts}")


def label_vpn() -> pd.DataFrame:
    df = pd.read_parquet(PARSED_DIR / "vpn.parquet")
    labels = load_label_file(VPN_LABELS)
    df = _apply_labels(df, labels)
    df.to_parquet(LABELED_DIR / "vpn.parquet", index=False)
    _print_summary("vpn", df)
    return df


def label_dns() -> pd.DataFrame:
    df = pd.read_parquet(PARSED_DIR / "dns.parquet")
    labels = load_label_file(DNS_LABELS)
    df = _apply_labels(df, labels)
    df.to_parquet(LABELED_DIR / "dns.parquet", index=False)
    _print_summary("dns", df)
    return df


def label_apache() -> pd.DataFrame:
    df = pd.read_parquet(PARSED_DIR / "apache.parquet")
    labels = load_label_file(APACHE_ACCESS_LABELS)
    # Labels only exist for rotation .log.2
    target = df["source_file"] == "intranet.smith.russellmitchell.com-access.log.2"
    df = _apply_labels(df, labels, target_mask=target)
    df.to_parquet(LABELED_DIR / "apache.parquet", index=False)
    _print_summary("apache", df)
    return df


def label_auth() -> pd.DataFrame:
    df = pd.read_parquet(PARSED_DIR / "auth.parquet")
    labels = load_label_file(AUTH_LABELS)
    # Labels only exist for auth.log (not auth.log.1)
    target = df["source_file"] == "auth.log"
    df = _apply_labels(df, labels, target_mask=target)
    df.to_parquet(LABELED_DIR / "auth.parquet", index=False)
    _print_summary("auth", df)
    return df


def label_audit() -> pd.DataFrame:
    df = pd.read_parquet(PARSED_DIR / "audit.parquet")
    labels_intranet = load_label_file(AUDIT_INTRANET_LABELS)
    labels_share = load_label_file(AUDIT_SHARE_LABELS)

    df = df.copy()
    df["labels"] = ""
    df["attack_stage"] = None

    # Intranet server audit rows
    mask_intranet = df["host"] == "intranet_server"
    line_to_labels = {ln: info["labels"] for ln, info in labels_intranet.items()}
    line_to_stage = {ln: info["attack_stage"] for ln, info in labels_intranet.items()}
    df.loc[mask_intranet, "labels"] = df.loc[mask_intranet, "line_no"].map(line_to_labels).fillna("")
    df.loc[mask_intranet, "attack_stage"] = df.loc[mask_intranet, "line_no"].map(line_to_stage)

    # Internal share audit rows
    mask_share = df["host"] == "internal_share"
    line_to_labels = {ln: info["labels"] for ln, info in labels_share.items()}
    line_to_stage = {ln: info["attack_stage"] for ln, info in labels_share.items()}
    df.loc[mask_share, "labels"] = df.loc[mask_share, "line_no"].map(line_to_labels).fillna("")
    df.loc[mask_share, "attack_stage"] = df.loc[mask_share, "line_no"].map(line_to_stage)

    df["is_attacker"] = df["labels"].astype(str).str.len() > 0
    df.to_parquet(LABELED_DIR / "audit.parquet", index=False)
    _print_summary("audit", df)
    return df


def main() -> None:
    ensure_output_dirs()
    print("Joining labels onto parsed events...\n")
    label_vpn()
    label_dns()
    label_apache()
    label_auth()
    label_audit()
    print("\nDone. Labelled parquets in", LABELED_DIR)


if __name__ == "__main__":
    main()
