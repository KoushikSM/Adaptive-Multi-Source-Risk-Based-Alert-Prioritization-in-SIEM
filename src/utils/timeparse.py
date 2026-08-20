"""Timestamp parsers shared across log sources.

The russellmitchell scenario runs from 2022-01-21 to 2022-01-25. Logs from
different sources use different formats:

  - syslog (dnsmasq, auth.log):   "Jan 21 00:00:09"           (no year)
  - openvpn:                       "2022-01-21 00:09:11"      (ISO-like)
  - apache combined log:           "[23/Jan/2022:06:36:13 +0000]"
  - auditd:                        "audit(1642723741.072:375)"  (unix ts with ms)

This module provides one helper per format, all returning a tz-aware UTC
pandas.Timestamp.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
import pandas as pd


SCENARIO_YEAR = 2022  # russellmitchell scenario calendar year

_MONTH_TO_NUM = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
)}


def parse_syslog_ts(token: str, year: int = SCENARIO_YEAR) -> pd.Timestamp:
    """Parse 'Jan 21 00:00:09' style syslog timestamps. Assumes scenario year."""
    # token format: "Mon DD HH:MM:SS" possibly with single-digit day padded with space
    parts = token.split()
    month_name, day, hms = parts[0], parts[1], parts[2]
    month = _MONTH_TO_NUM[month_name]
    h, m, s = hms.split(":")
    dt = datetime(year, month, int(day), int(h), int(m), int(s), tzinfo=timezone.utc)
    return pd.Timestamp(dt)


def parse_openvpn_ts(token: str) -> pd.Timestamp:
    """Parse '2022-01-21 00:09:11' from openvpn.log."""
    dt = datetime.strptime(token, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return pd.Timestamp(dt)


_APACHE_TS_RE = re.compile(r"\[(.*?)\]")


def parse_apache_ts(bracketed: str) -> pd.Timestamp:
    """Parse '[23/Jan/2022:06:36:13 +0000]' from Apache combined log format.

    Accepts either the full bracketed token or just the inner string.
    """
    inner = bracketed.strip("[]")
    dt = datetime.strptime(inner, "%d/%b/%Y:%H:%M:%S %z")
    return pd.Timestamp(dt)


_AUDIT_TS_RE = re.compile(r"audit\(([\d.]+):\d+\)")


def parse_audit_ts(audit_field: str) -> pd.Timestamp:
    """Parse 'audit(1642723741.072:375)' field from auditd lines.

    The unix timestamp (with optional fractional seconds) is the first group.
    """
    m = _AUDIT_TS_RE.search(audit_field)
    if not m:
        raise ValueError(f"Cannot parse audit timestamp from {audit_field!r}")
    ts = float(m.group(1))
    return pd.Timestamp(ts, unit="s", tz="UTC")


if __name__ == "__main__":
    # Smoke tests
    samples = [
        ("syslog", parse_syslog_ts("Jan 21 00:00:09")),
        ("openvpn", parse_openvpn_ts("2022-01-21 00:09:11")),
        ("apache", parse_apache_ts("[23/Jan/2022:06:36:13 +0000]")),
        ("audit", parse_audit_ts("audit(1642723741.072:375)")),
    ]
    for name, ts in samples:
        print(f"{name:<10} -> {ts}")
