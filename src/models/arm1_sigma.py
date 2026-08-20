"""Arm 1: rule-based ("Sigma-style") baseline detection.

Represents 'what a fresh SOC gets on day 1 with off-the-shelf detection rules.'
Each rule matches a generic suspicious pattern that any security analyst
would flag; no rule peeks at labels or knows the specific attacker.

Rules are grouped by source and defined as small functions returning
boolean masks over the labelled parquet DataFrames.
"""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd

from src.utils.paths import LABELED_DIR, RESULTS_DIR, ensure_output_dirs
from src.models.schema import ALERT_COLUMNS


# ---------------------------------------------------------------------------
# Helper: build alert rows from a matching subset of a source DataFrame
# ---------------------------------------------------------------------------
def _build_alerts(
    df_matches: pd.DataFrame,
    rule_name: str,
    severity: int,
    source: str,
    entity_col: str,
) -> pd.DataFrame:
    if df_matches.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)
    return pd.DataFrame(
        {
            "alert_time": df_matches["timestamp"].values,
            "entity": df_matches[entity_col].astype(str).values,
            "source": source,
            "rule_name": rule_name,
            "severity": severity,
            "line_no": df_matches["line_no"].values,
            "source_file": df_matches.get("source_file", pd.Series([""] * len(df_matches))).values,
        }
    )


# ---------------------------------------------------------------------------
# DNS rules
# ---------------------------------------------------------------------------
def dns_rules(df: pd.DataFrame) -> list[pd.DataFrame]:
    alerts = []
    if df.empty:
        return alerts

    # Only trigger on query events (not replies/forwards)
    q = df[df["event_type"] == "query"].copy()
    if q.empty:
        return alerts
    q["domain"] = q["domain"].astype(str)

    # Rule 1: long subdomain (>50 chars in first label) — classic DNS tunneling signal
    def first_label_len(domain: str) -> int:
        if not domain or domain == "None":
            return 0
        return len(domain.split(".", 1)[0])

    long_subdomain_mask = q["domain"].map(first_label_len) > 50
    alerts.append(_build_alerts(q[long_subdomain_mask], "dns_long_subdomain", severity=3, source="dns", entity_col="client_ip"))

    # Rule 2: very long full domain (>100 chars) — even stronger tunneling signal
    long_domain_mask = q["domain"].str.len() > 100
    alerts.append(_build_alerts(q[long_domain_mask], "dns_long_domain", severity=4, source="dns", entity_col="client_ip"))

    # Rule 3: uncommon TLDs commonly abused for C2
    suspicious_tlds = (".info", ".xyz", ".top", ".club", ".biz", ".online", ".site")
    tld_mask = q["domain"].str.endswith(suspicious_tlds)
    alerts.append(_build_alerts(q[tld_mask], "dns_suspicious_tld", severity=2, source="dns", entity_col="client_ip"))

    # Rule 4: high query rate from single client (>= 100 queries in a 1-minute window)
    q_sorted = q.sort_values("timestamp").set_index("timestamp")
    if not q_sorted.empty:
        rate = (
            q_sorted.groupby("client_ip")
            .rolling("1min")["line_no"]
            .count()
            .reset_index()
        )
        high_rate_line_nos = rate.loc[rate["line_no"] >= 100, "line_no"]
        # Match rows in q where line_no is in high_rate_line_nos would need index alignment;
        # cheaper: recompute per-client which rows fall in a high-rate minute.
        # Simpler approximation: flag every query from any client that ever exceeded the rate.
        offenders = set(rate.loc[rate["line_no"] >= 100].reset_index()["client_ip"].unique()) if False else set()
        # Rate rule disabled by default (approximation would be too noisy); kept as scaffolding.
        _ = offenders

    return [a for a in alerts if not a.empty]


# ---------------------------------------------------------------------------
# Apache web rules
# ---------------------------------------------------------------------------
_SUSPICIOUS_UA = re.compile(r"(?:sqlmap|nikto|nmap|curl|wget|dirbuster|hydra|masscan)", re.IGNORECASE)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:/\.\./|/etc/passwd|/wp-config|/xmlrpc\.php|/admin|/phpmyadmin|\.env|/\.git|shell\.php|cmd\.php)",
    re.IGNORECASE,
)


def apache_rules(df: pd.DataFrame) -> list[pd.DataFrame]:
    alerts = []
    if df.empty:
        return alerts

    df = df.copy()
    df["path"] = df["path"].astype(str)
    df["user_agent"] = df["user_agent"].astype(str)
    df["status"] = pd.to_numeric(df["status"], errors="coerce")

    # Rule 1: suspicious user agent
    ua_mask = df["user_agent"].str.contains(_SUSPICIOUS_UA, na=False)
    alerts.append(_build_alerts(df[ua_mask], "apache_suspicious_ua", severity=3, source="apache", entity_col="client_ip"))

    # Rule 2: sensitive path
    path_mask = df["path"].str.contains(_SENSITIVE_PATH_RE, na=False)
    alerts.append(_build_alerts(df[path_mask], "apache_sensitive_path", severity=4, source="apache", entity_col="client_ip"))

    # Rule 3: many 4xx responses per client (>=20 in a 5-minute window)
    err4xx = df[(df["status"] >= 400) & (df["status"] < 500)].copy()
    if not err4xx.empty:
        err4xx_sorted = err4xx.sort_values("timestamp").set_index("timestamp")
        rate = (
            err4xx_sorted.groupby("client_ip")
            .rolling("5min")["line_no"]
            .count()
            .reset_index()
        )
        offenders = set(rate.loc[rate["line_no"] >= 20, "client_ip"].unique())
        if offenders:
            offender_mask = err4xx["client_ip"].isin(offenders)
            alerts.append(_build_alerts(err4xx[offender_mask], "apache_burst_4xx", severity=2, source="apache", entity_col="client_ip"))

    # Rule 4: POST to script paths (webshell-y indicator)
    post_script = (df["method"] == "POST") & df["path"].str.contains(r"\.(?:php|jsp|asp|cgi)(?:\?|$)", na=False, regex=True)
    alerts.append(_build_alerts(df[post_script], "apache_post_script", severity=2, source="apache", entity_col="client_ip"))

    return [a for a in alerts if not a.empty]


# ---------------------------------------------------------------------------
# Auth rules
# ---------------------------------------------------------------------------
def auth_rules(df: pd.DataFrame) -> list[pd.DataFrame]:
    alerts = []
    if df.empty:
        return alerts

    df = df.copy()
    df["message"] = df["message"].astype(str)

    # Rule 1: failed authentication
    failed = df["message"].str.contains(r"(?:authentication failure|failed password|Failed password)", regex=True, na=False)
    alerts.append(_build_alerts(df[failed], "auth_failed", severity=3, source="auth", entity_col="user"))

    # Rule 2: successful su to another user
    su_ok = df["message"].str.contains(r"session opened.*by.*\(uid=", regex=True, na=False) & (df["process"] == "su")
    alerts.append(_build_alerts(df[su_ok], "auth_su_success", severity=4, source="auth", entity_col="user"))

    # Rule 3: sudo command executed
    sudo = df["process"] == "sudo"
    alerts.append(_build_alerts(df[sudo], "auth_sudo", severity=2, source="auth", entity_col="user"))

    return [a for a in alerts if not a.empty]


# ---------------------------------------------------------------------------
# VPN rules
# ---------------------------------------------------------------------------
def vpn_rules(df: pd.DataFrame) -> list[pd.DataFrame]:
    alerts = []
    if df.empty:
        return alerts

    df = df.copy()

    # Rule 1: first-ever connection from an IP (novel source IP)
    ip_first_seen = df.groupby("src_ip")["timestamp"].transform("min")
    novel = (df["timestamp"] == ip_first_seen) & df["src_ip"].notna()
    # Restrict to actual connection events
    conn_mask = df["event"].astype(str).str.contains(r"(?:TLS: soft reset|Initialization Sequence Completed)", regex=True, na=False)
    novel_ip = df[novel & conn_mask]
    alerts.append(_build_alerts(novel_ip, "vpn_novel_ip", severity=2, source="vpn", entity_col="user"))

    # Rule 2: TLS handshake failure or auth failure text
    auth_fail = df["event"].astype(str).str.contains(r"(?:AUTH_FAILED|TLS Error|tls-error)", regex=True, na=False)
    alerts.append(_build_alerts(df[auth_fail], "vpn_auth_fail", severity=3, source="vpn", entity_col="user"))

    return [a for a in alerts if not a.empty]


# ---------------------------------------------------------------------------
# Audit rules
# ---------------------------------------------------------------------------
def audit_rules(df: pd.DataFrame) -> list[pd.DataFrame]:
    alerts = []
    if df.empty:
        return alerts

    df = df.copy()

    # Rule 1: USER_ACCT with res=failed
    fail_acct = (df["type"] == "USER_ACCT") & (df["res"].astype(str).str.contains("fail", case=False, na=False))
    alerts.append(_build_alerts(df[fail_acct], "audit_user_acct_fail", severity=3, source="audit", entity_col="acct"))

    # Rule 2: privilege change (setuid / setgid family)
    priv = df["type"].isin(["USER_ROLE_CHANGE", "USER_CHAUTHTOK", "ADD_USER", "USER_MGMT"])
    alerts.append(_build_alerts(df[priv], "audit_priv_change", severity=4, source="audit", entity_col="acct"))

    # Rule 3: root sessions from non-console terminals
    root_remote = (df["uid"] == 0) & (df["terminal"].astype(str) != "cron") & (df["type"] == "USER_START")
    alerts.append(_build_alerts(df[root_remote], "audit_root_login", severity=3, source="audit", entity_col="acct"))

    return [a for a in alerts if not a.empty]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    ensure_output_dirs()

    print("Loading labelled parquets...")
    dns = pd.read_parquet(LABELED_DIR / "dns.parquet")
    apache = pd.read_parquet(LABELED_DIR / "apache.parquet")
    auth = pd.read_parquet(LABELED_DIR / "auth.parquet")
    vpn = pd.read_parquet(LABELED_DIR / "vpn.parquet")
    audit = pd.read_parquet(LABELED_DIR / "audit.parquet")

    all_alerts: list[pd.DataFrame] = []
    all_alerts += dns_rules(dns)
    all_alerts += apache_rules(apache)
    all_alerts += auth_rules(auth)
    all_alerts += vpn_rules(vpn)
    all_alerts += audit_rules(audit)

    if not all_alerts:
        print("No alerts fired.")
        return

    alerts = pd.concat(all_alerts, ignore_index=True)
    alerts = alerts.dropna(subset=["alert_time"]).reset_index(drop=True)

    out_path = RESULTS_DIR / "arm1_alerts.parquet"
    alerts.to_parquet(out_path, index=False)

    # Summary by rule
    print(f"\nArm 1 produced {len(alerts)} total alerts, saved to {out_path}\n")
    per_rule = alerts.groupby("rule_name").size().sort_values(ascending=False)
    print("Alerts per rule:")
    for rule, n in per_rule.items():
        print(f"  {rule:<30} {n}")

    # Alerts per day
    alerts_day = alerts.copy()
    alerts_day["date"] = pd.to_datetime(alerts_day["alert_time"], utc=True).dt.date
    per_day = alerts_day.groupby("date").size()
    print("\nAlerts per day:")
    for date, n in per_day.items():
        print(f"  {date}  {n}")


if __name__ == "__main__":
    main()
