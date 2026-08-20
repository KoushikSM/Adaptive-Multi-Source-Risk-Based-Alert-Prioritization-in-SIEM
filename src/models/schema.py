"""Shared alert schema used by all three detection arms.

Every arm (Sigma rule, single-source RBA, multi-source RBA) produces a
DataFrame with these columns. Task 8 compares them apples-to-apples.
"""

from __future__ import annotations

import pandas as pd

ALERT_COLUMNS = [
    "alert_time",   # pd.Timestamp
    "entity",       # str: user or IP or host
    "source",       # str: dns, apache, auth, vpn, audit, or multi
    "rule_name",    # str: which rule/model produced this alert
    "severity",     # int 1..5 (1 low, 5 critical)
    "line_no",      # int: line number in the raw log (for label lookup)
    "source_file",  # str: which raw file (used for apache rotations, auth rotations)
]


def empty_alerts_df() -> pd.DataFrame:
    """Return an empty DataFrame with the alert schema."""
    return pd.DataFrame({col: pd.Series(dtype="object") for col in ALERT_COLUMNS})
