"""Parse the OpenVPN log (vpn/logs/openvpn.log).

Format of each line:

    2022-01-21 00:09:11 jhall/192.168.230.165:46011 TLS: soft reset ...

Not every line has the user/ip:port token. System messages omit it.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
from tqdm import tqdm

from src.utils.paths import VPN_RAW, PARSED_DIR, ensure_output_dirs
from src.utils.timeparse import parse_openvpn_ts


def parse_line(line: str) -> dict | None:
    """Turn one openvpn log line into a dictionary of fields.

    Returns None if the line is too short or the timestamp does not parse.
    """
    line = line.rstrip("\n").rstrip("\r")
    if len(line) < 20:
        return None

    # First 19 characters are always the timestamp "YYYY-MM-DD HH:MM:SS"
    ts_str = line[:19]
    try:
        timestamp = parse_openvpn_ts(ts_str)
    except Exception:
        return None

    rest = line[20:]

    user = None
    src_ip = None
    src_port = None
    event = rest

    # Try to split off the "user/ip:port" token
    parts = rest.split(" ", 1)
    if len(parts) == 2 and "/" in parts[0]:
        user_ip_port, event = parts
        try:
            u_part, ip_part = user_ip_port.split("/", 1)
            user = u_part
            if ":" in ip_part:
                ip, port = ip_part.rsplit(":", 1)
                src_ip = ip
                try:
                    src_port = int(port)
                except ValueError:
                    src_port = None
            else:
                src_ip = ip_part
        except ValueError:
            pass

    return {
        "timestamp": timestamp,
        "user": user,
        "src_ip": src_ip,
        "src_port": src_port,
        "event": event,
    }


def parse_file(path: Path) -> pd.DataFrame:
    """Read the log file, parse every line, and return a DataFrame."""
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
    df = parse_file(VPN_RAW)
    out_path = PARSED_DIR / "vpn.parquet"
    df.to_parquet(out_path, index=False)
    print(f"Parsed {len(df)} VPN events, saved to {out_path}")
    print("\nSample rows:")
    print(df.head())


if __name__ == "__main__":
    main()
