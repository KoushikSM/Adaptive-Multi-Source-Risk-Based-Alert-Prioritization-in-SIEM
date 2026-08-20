"""Parse Linux auditd logs (intranet_server + internal_share audit.log).

Each line has the shape:

    type=EVENT_TYPE msg=audit(1642723741.072:375): key=value key=value ...

Values can be quoted strings ("root") or bare tokens.
"""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd
from tqdm import tqdm

from src.utils.paths import (
    AUDIT_INTRANET_RAW,
    AUDIT_SHARE_RAW,
    PARSED_DIR,
    ensure_output_dirs,
)
from src.utils.timeparse import parse_audit_ts

_TYPE_RE = re.compile(r"^type=(\S+)")
_MSG_ID_RE = re.compile(r"msg=audit\(([\d.]+):(\d+)\)")

# key=value where value is either quoted or unquoted (stops at first space or ')
_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|([^\s]*))')


def parse_line(line: str) -> dict | None:
    """Parse one auditd line into a dict of common fields plus a raw kv dump."""
    line = line.rstrip("\n").rstrip("\r")

    m_type = _TYPE_RE.match(line)
    if not m_type:
        return None
    event_type = m_type.group(1)

    m_ts = _MSG_ID_RE.search(line)
    if not m_ts:
        return None
    try:
        timestamp = parse_audit_ts(f"audit({m_ts.group(1)}:{m_ts.group(2)})")
    except Exception:
        return None
    msg_id = int(m_ts.group(2))

    # Extract common key=value pairs
    kv = {}
    for k, quoted, bare in _KV_RE.findall(line):
        kv[k] = quoted if quoted else bare

    return {
        "timestamp": timestamp,
        "type": event_type,
        "msg_id": msg_id,
        "pid": _to_int(kv.get("pid")),
        "uid": _to_int(kv.get("uid")),
        "auid": _to_int(kv.get("auid")),
        "ses": _to_int(kv.get("ses")),
        "acct": kv.get("acct"),
        "exe": kv.get("exe"),
        "hostname": kv.get("hostname"),
        "addr": kv.get("addr"),
        "terminal": kv.get("terminal"),
        "res": kv.get("res"),
    }


def _to_int(v):
    if v is None or v == "":
        return None
    try:
        return int(v)
    except (ValueError, TypeError):
        return None


def parse_file(path: Path, host: str) -> pd.DataFrame:
    """Parse one audit.log and tag rows with the host name."""
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(tqdm(f, desc=f"Parsing {host}/audit.log"), start=1):
            parsed = parse_line(line)
            if parsed is None:
                continue
            parsed["line_no"] = line_no
            parsed["host"] = host
            rows.append(parsed)
    return pd.DataFrame(rows)


def main() -> None:
    ensure_output_dirs()
    frames = []
    for host, path in (
        ("intranet_server", AUDIT_INTRANET_RAW),
        ("internal_share", AUDIT_SHARE_RAW),
    ):
        if not path.exists():
            print(f"Skipping missing {path}")
            continue
        frames.append(parse_file(path, host))
    if not frames:
        print("No audit files found")
        return
    df = pd.concat(frames, ignore_index=True)
    out_path = PARSED_DIR / "audit.parquet"
    df.to_parquet(out_path, index=False)
    print(f"Parsed {len(df)} audit events, saved to {out_path}")
    print("\nSample rows:")
    print(df.head())


if __name__ == "__main__":
    main()
