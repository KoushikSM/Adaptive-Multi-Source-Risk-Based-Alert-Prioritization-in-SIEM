"""Centralized path definitions for the project.

All other modules import paths from here. If the dataset ever moves,
change DATASET_ROOT and PROJECT_ROOT below and nothing else breaks.
"""

from __future__ import annotations

from pathlib import Path

# ---------------------------------------------------------------------------
# Root directories
# ---------------------------------------------------------------------------
DATASET_ROOT = Path(r"D:\Dataset_capstone")
PROJECT_ROOT = Path(r"D:\rba_project")

# ---------------------------------------------------------------------------
# Dataset subdirectories
# ---------------------------------------------------------------------------
GATHER_DIR = DATASET_ROOT / "gather"
LABELS_DIR = DATASET_ROOT / "labels"
RULES_DIR = DATASET_ROOT / "rules"  # NOT Sigma rules, do not use for Arm 1

# ---------------------------------------------------------------------------
# Project output directories
# ---------------------------------------------------------------------------
DATA_DIR = PROJECT_ROOT / "data"
PARSED_DIR = DATA_DIR / "parsed"
LABELED_DIR = DATA_DIR / "labels"
RESULTS_DIR = PROJECT_ROOT / "results"
CONFIGS_DIR = PROJECT_ROOT / "configs"

# ---------------------------------------------------------------------------
# Raw log paths (russellmitchell scenario, five labelled sources)
# ---------------------------------------------------------------------------
# DNS
DNS_RAW = GATHER_DIR / "inet-firewall" / "logs" / "dnsmasq.log"
DNS_LABELS = LABELS_DIR / "inet-firewall" / "logs" / "dnsmasq.log"

# VPN
VPN_RAW = GATHER_DIR / "vpn" / "logs" / "openvpn.log"
VPN_LABELS = LABELS_DIR / "vpn" / "logs" / "openvpn.log"

# Apache web (intranet_server) — labels exist for rotation .2 only
APACHE_ACCESS_RAW = [
    GATHER_DIR / "intranet_server" / "logs" / "apache2" / f"intranet.smith.russellmitchell.com-access.log{suffix}"
    for suffix in ("", ".1", ".2", ".3", ".4")
]
APACHE_ERROR_RAW = [
    GATHER_DIR / "intranet_server" / "logs" / "apache2" / f"intranet.smith.russellmitchell.com-error.log{suffix}"
    for suffix in ("", ".1", ".2", ".3", ".4")
]
APACHE_ACCESS_LABELS = LABELS_DIR / "intranet_server" / "logs" / "apache2" / "intranet.smith.russellmitchell.com-access.log.2"
APACHE_ERROR_LABELS = LABELS_DIR / "intranet_server" / "logs" / "apache2" / "intranet.smith.russellmitchell.com-error.log.2"

# Auth (intranet_server)
AUTH_RAW = [
    GATHER_DIR / "intranet_server" / "logs" / "auth.log",
    GATHER_DIR / "intranet_server" / "logs" / "auth.log.1",
]
AUTH_LABELS = LABELS_DIR / "intranet_server" / "logs" / "auth.log"

# Audit (intranet_server)
AUDIT_INTRANET_RAW = GATHER_DIR / "intranet_server" / "logs" / "audit" / "audit.log"
AUDIT_INTRANET_LABELS = LABELS_DIR / "intranet_server" / "logs" / "audit" / "audit.log"

# Audit (internal_share)
AUDIT_SHARE_RAW = GATHER_DIR / "internal_share" / "logs" / "audit" / "audit.log"
AUDIT_SHARE_LABELS = LABELS_DIR / "internal_share" / "logs" / "audit" / "audit.log"


def ensure_output_dirs() -> None:
    """Create output directories if missing. Safe to call repeatedly."""
    for d in (DATA_DIR, PARSED_DIR, LABELED_DIR, RESULTS_DIR):
        d.mkdir(parents=True, exist_ok=True)


if __name__ == "__main__":
    # Quick sanity check: print which raw files actually exist.
    ensure_output_dirs()
    paths_to_check = {
        "DNS raw": DNS_RAW,
        "DNS labels": DNS_LABELS,
        "VPN raw": VPN_RAW,
        "VPN labels": VPN_LABELS,
        "Apache access labels (.2)": APACHE_ACCESS_LABELS,
        "Apache error labels (.2)": APACHE_ERROR_LABELS,
        "Auth labels": AUTH_LABELS,
        "Audit intranet raw": AUDIT_INTRANET_RAW,
        "Audit intranet labels": AUDIT_INTRANET_LABELS,
        "Audit share raw": AUDIT_SHARE_RAW,
        "Audit share labels": AUDIT_SHARE_LABELS,
    }
    print(f"{'STATUS':<8} {'NAME':<32} PATH")
    print("-" * 100)
    for name, p in paths_to_check.items():
        status = "OK" if p.exists() else "MISSING"
        print(f"{status:<8} {name:<32} {p}")
    for label, files in [("Apache access raw", APACHE_ACCESS_RAW), ("Apache error raw", APACHE_ERROR_RAW), ("Auth raw", AUTH_RAW)]:
        for p in files:
            status = "OK" if p.exists() else "MISSING"
            print(f"{status:<8} {label:<32} {p}")
