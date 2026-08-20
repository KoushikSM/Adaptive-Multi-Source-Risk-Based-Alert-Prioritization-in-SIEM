"""Run every parser in sequence.

Usage:

    python -m src.parsers.run_all
"""

from __future__ import annotations

import time

from src.parsers import parse_vpn, parse_auth, parse_apache, parse_dns, parse_audit


def timed(name: str, fn) -> None:
    print(f"\n=== {name} ===")
    t0 = time.time()
    fn()
    dt = time.time() - t0
    print(f"[{name}] finished in {dt:.1f}s")


def main() -> None:
    timed("vpn", parse_vpn.main)
    timed("auth", parse_auth.main)
    timed("apache", parse_apache.main)
    timed("dns", parse_dns.main)
    timed("audit", parse_audit.main)
    print("\nAll parsers finished.")


if __name__ == "__main__":
    main()
