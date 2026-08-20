"""Parse Linux auth.log (intranet_server auth.log and auth.log.1).

Syslog format:

    Jan 23 06:25:05 intranet-server CRON[22883]: pam_unix(cron:session): ...
    ^^^^^^^^^^^^^^^ ^^^^^^^^^^^^^^^ ^^^^^^^^^^^^^ ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
      timestamp         hostname     process[pid]           message
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
from tqdm import tqdm

from src.utils.paths import AUTH_RAW, PARSED_DIR, ensure_output_dirs
from src.utils.timeparse import parse_syslog_ts


def parse_line(line: str) -> dict | None:
    """Turn one auth.log line into a dictionary of fields."""
    line = line.rstrip("\n").rstrip("\r")
    if len(line) < 20:
        return None

    # First three whitespace-separated tokens form the timestamp: "Mon DD HH:MM:SS"
    parts = line.split(None, 4)  # split on any whitespace, at most 4 splits
    if len(parts) < 4:
        return None

    ts_str = f"{parts[0]} {parts[1]} {parts[2]}"
    try:
        timestamp = parse_syslog_ts(ts_str)
    except Exception:
        return None

    hostname = parts[3]

    process = None
    pid = None
    message = ""

    if len(parts) >= 5:
        proc_pid_and_msg = parts[4]
        # process[pid]: message   or   process: message
        colon_pos = proc_pid_and_msg.find(":")
        if colon_pos > 0:
            proc_pid = proc_pid_and_msg[:colon_pos]
            message = proc_pid_and_msg[colon_pos + 1 :].strip()

            if "[" in proc_pid and proc_pid.endswith("]"):
                process = proc_pid.split("[", 1)[0]
                pid_str = proc_pid.split("[", 1)[1].rstrip("]")
                try:
                    pid = int(pid_str)
                except ValueError:
                    pid = None
            else:
                process = proc_pid
        else:
            message = proc_pid_and_msg

    # Try to extract "user" from common patterns in the message
    user = None
    for marker in ("for user ", "user="):
        if marker in message:
            after = message.split(marker, 1)[1]
            candidate = after.split()[0].strip(",;:")
            if candidate:
                user = candidate
            break

    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "process": process,
        "pid": pid,
        "user": user,
        "message": message,
    }


def parse_file(path: Path, source_file: str) -> pd.DataFrame:
    """Read one auth log file and parse every line."""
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
    for p in AUTH_RAW:
        if not p.exists():
            print(f"Skipping missing file {p}")
            continue
        frames.append(parse_file(p, p.name))
    if not frames:
        print("No auth files found")
        return
    df = pd.concat(frames, ignore_index=True)
    out_path = PARSED_DIR / "auth.parquet"
    df.to_parquet(out_path, index=False)
    print(f"Parsed {len(df)} auth events, saved to {out_path}")
    print("\nSample rows:")
    print(df.head())


if __name__ == "__main__":
    main()
