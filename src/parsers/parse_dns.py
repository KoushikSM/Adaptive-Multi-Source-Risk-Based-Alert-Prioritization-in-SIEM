"""Parse dnsmasq log (inet-firewall dnsmasq.log).

Common line shapes:

    Jan 21 00:00:09 dnsmasq[3468]: query[A] domain.name from 10.143.0.103
    Jan 21 00:00:09 dnsmasq[3468]: forwarded domain.name to 192.168.231.254
    Jan 21 00:00:09 dnsmasq[3468]: reply domain.name is 195.128.194.168

Attacker activity in this dataset shows up as long, encoded subdomains used
for DNS-tunneling exfiltration.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
from tqdm import tqdm

from src.utils.paths import DNS_RAW, PARSED_DIR, ensure_output_dirs
from src.utils.timeparse import parse_syslog_ts


def parse_line(line: str) -> dict | None:
    """Parse one dnsmasq syslog line."""
    line = line.rstrip("\n").rstrip("\r")
    parts = line.split(None, 5)
    if len(parts) < 5:
        return None

    ts_str = f"{parts[0]} {parts[1]} {parts[2]}"
    try:
        timestamp = parse_syslog_ts(ts_str)
    except Exception:
        return None

    proc_pid = parts[3].rstrip(":")
    process = None
    pid = None
    if "[" in proc_pid and proc_pid.endswith("]"):
        process = proc_pid.split("[", 1)[0]
        try:
            pid = int(proc_pid.split("[", 1)[1].rstrip("]"))
        except ValueError:
            pid = None
    else:
        process = proc_pid

    event_type_raw = parts[4]  # e.g. "query[A]", "forwarded", "reply", "config"
    event_type = event_type_raw.split("[", 1)[0]

    query_type = None
    if "[" in event_type_raw and event_type_raw.endswith("]"):
        query_type = event_type_raw.split("[", 1)[1].rstrip("]")

    tail = parts[5] if len(parts) >= 6 else ""

    domain = None
    client_ip = None
    upstream_ip = None
    answer = None

    tail_tokens = tail.split()

    if event_type == "query" and len(tail_tokens) >= 3 and tail_tokens[-2] == "from":
        domain = tail_tokens[0]
        client_ip = tail_tokens[-1]
    elif event_type == "forwarded" and len(tail_tokens) >= 3 and tail_tokens[-2] == "to":
        domain = tail_tokens[0]
        upstream_ip = tail_tokens[-1]
    elif event_type == "reply" and len(tail_tokens) >= 3 and tail_tokens[-2] == "is":
        domain = tail_tokens[0]
        answer = tail_tokens[-1]
    elif event_type in ("cached", "cached-stale") and len(tail_tokens) >= 3 and tail_tokens[-2] == "is":
        domain = tail_tokens[0]
        answer = tail_tokens[-1]

    return {
        "timestamp": timestamp,
        "process": process,
        "pid": pid,
        "event_type": event_type,
        "query_type": query_type,
        "domain": domain,
        "client_ip": client_ip,
        "upstream_ip": upstream_ip,
        "answer": answer,
        "raw_tail": tail,
    }


def parse_file(path: Path) -> pd.DataFrame:
    """Parse the full dnsmasq log."""
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(tqdm(f, desc=f"Parsing {path.name}"), start=1):
            parsed = parse_line(line)
            if parsed is None:
                continue
            parsed["line_no"] = line_no
            rows.append(parsed)
    return pd.DataFrame(rows)


def main() -> None:
    ensure_output_dirs()
    df = parse_file(DNS_RAW)
    out_path = PARSED_DIR / "dns.parquet"
    df.to_parquet(out_path, index=False)
    print(f"Parsed {len(df)} DNS events, saved to {out_path}")
    print("\nSample rows:")
    print(df.head())


if __name__ == "__main__":
    main()
