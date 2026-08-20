"""Parse Apache combined log format (intranet_server access.log*).

Format:

    10.143.2.91 - - [23/Jan/2022:06:36:13 +0000] "GET /path HTTP/1.1" 200 6203 "-" "Mozilla/5.0 ..."
"""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd
from tqdm import tqdm

from src.utils.paths import APACHE_ACCESS_RAW, PARSED_DIR, ensure_output_dirs
from src.utils.timeparse import parse_apache_ts

# Combined log format regex.
_APACHE_RE = re.compile(
    r'^(?P<client_ip>\S+)\s'
    r'(?P<identd>\S+)\s'
    r'(?P<user>\S+)\s'
    r'\[(?P<timestamp>[^\]]+)\]\s'
    r'"(?P<request>[^"]*)"\s'
    r'(?P<status>\d+)\s'
    r'(?P<size>\S+)\s'
    r'"(?P<referer>[^"]*)"\s'
    r'"(?P<user_agent>[^"]*)"'
)


def parse_line(line: str) -> dict | None:
    """Parse one apache access log line."""
    line = line.rstrip("\n").rstrip("\r")
    m = _APACHE_RE.match(line)
    if not m:
        return None

    try:
        timestamp = parse_apache_ts(m.group("timestamp"))
    except Exception:
        return None

    # Split the request line into method + path + http_version
    method = None
    path = None
    http_version = None
    request = m.group("request")
    req_parts = request.split(" ", 2)
    if len(req_parts) >= 1:
        method = req_parts[0]
    if len(req_parts) >= 2:
        path = req_parts[1]
    if len(req_parts) >= 3:
        http_version = req_parts[2]

    try:
        status = int(m.group("status"))
    except ValueError:
        status = None

    size_str = m.group("size")
    try:
        size = int(size_str) if size_str != "-" else 0
    except ValueError:
        size = None

    user = m.group("user")
    if user == "-":
        user = None

    return {
        "timestamp": timestamp,
        "client_ip": m.group("client_ip"),
        "user": user,
        "method": method,
        "path": path,
        "http_version": http_version,
        "status": status,
        "size": size,
        "referer": m.group("referer"),
        "user_agent": m.group("user_agent"),
    }


def parse_file(path: Path, source_file: str) -> pd.DataFrame:
    """Parse one Apache access log file."""
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(tqdm(f, desc=f"Parsing {path.name}"), start=1):
            parsed = parse_line(line)
            if parsed is None:
                continue
            parsed["line_no"] = line_no
            parsed["source_file"] = source_file
            rows.append(parsed)
    return pd.DataFrame(rows)


def main() -> None:
    ensure_output_dirs()
    frames = []
    for p in APACHE_ACCESS_RAW:
        if not p.exists():
            continue
        frames.append(parse_file(p, p.name))
    if not frames:
        print("No apache access files found")
        return
    df = pd.concat(frames, ignore_index=True)
    out_path = PARSED_DIR / "apache.parquet"
    df.to_parquet(out_path, index=False)
    print(f"Parsed {len(df)} apache events, saved to {out_path}")
    print("\nSample rows:")
    print(df.head())


if __name__ == "__main__":
    main()
