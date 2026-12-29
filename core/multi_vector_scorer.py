"""
multi_vector_scorer.py
----------------------
Composite risk scoring across the 5 scan vectors stored in
results/scan_results.db.

Scoring philosophy (CVSS-inspired, see METHODOLOGY.md):
  * Each vector contributes a 0-100 risk score (higher = more risk).
  * Vector risks are combined into a weighted composite (0-100).
  * Industry-standard severity weights are applied per vector
    (e.g. missing CSP weighs more than missing Referrer-Policy).
  * A domain that returned no HTTP response cannot be assessed. It gets the
    tier "Not assessed" and no scores, instead of counting as maximum risk.

Outputs:
    results/multi_vector_scored.csv   - one row per domain with all scores (kept local)
    results/scores_anonymised.csv     - the same scores without domain or rank
    results/multi_vector_summary.json - aggregate stats across the run

Usage:
    python core/multi_vector_scorer.py
    python core/multi_vector_scorer.py --db results/scan_results.db
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from typing import Any, Dict, List

import pandas as pd


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(PROJECT_ROOT, "results", "scan_results.db")
DEFAULT_CSV_OUT = os.path.join(PROJECT_ROOT, "results", "multi_vector_scored.csv")
DEFAULT_ANON_OUT = os.path.join(PROJECT_ROOT, "results", "scores_anonymised.csv")
DEFAULT_SUMMARY_OUT = os.path.join(PROJECT_ROOT, "results", "multi_vector_summary.json")


# ─── Per-vector scoring weights ──────────────────────────────────────────────
#
# All vector_score functions return a number in [0, 100] where higher = more
# risk. The composite is a weighted sum of the five vector scores divided by
# the sum of weights, yielding a final composite in [0, 100].

VECTOR_WEIGHTS = {
    "headers":  0.30,   # XSS, MITM, clickjacking — high direct exploit value
    "ssl":      0.25,   # MITM, expired certs, weak ciphers
    "dns":      0.20,   # email spoofing, DNS hijacking
    "deps":     0.15,   # supply-chain risk
    "attack":   0.10,   # informational (passive recon doesn't *cause* harm)
}
assert abs(sum(VECTOR_WEIGHTS.values()) - 1.0) < 1e-9


# Header severity
HEADER_SEVERITY = {
    # Critical
    "Content-Security-Policy":      ("Critical", 2.0),
    "Strict-Transport-Security":    ("Critical", 2.0),
    # High
    "X-Frame-Options":              ("High", 1.5),
    "X-Content-Type-Options":       ("High", 1.5),
    "Permissions-Policy":           ("High", 1.5),
    # Medium
    "Referrer-Policy":              ("Medium", 1.0),
    "Cache-Control":                ("Medium", 1.0),
    "Cross-Origin-Resource-Policy": ("Medium", 1.0),
    "Cross-Origin-Embedder-Policy": ("Medium", 1.0),
    "Cross-Origin-Opener-Policy":   ("Medium", 1.0),
}
HEADER_MAX_SCORE = sum(weight for _, weight in HEADER_SEVERITY.values())  # 14.5

NOT_ASSESSED = "Not assessed"

# scan_ssl.py writes "Strict verification failed: <reason>". When the reason
# starts with "handshake failed", the second connection broke (a timeout or a
# reset), which says nothing about the certificate, so it is not penalised.
STRICT_FAILURE_PREFIX = "strict verification failed: "
STRICT_CONNECTION_ERROR = STRICT_FAILURE_PREFIX + "handshake failed"


def _safe_load(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (list, dict)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


# ─── Vector scoring functions ────────────────────────────────────────────────

def score_headers(row: Dict[str, Any]) -> float:
    """Return 0-100 risk based on missing weighted security headers."""
    if row.get("error"):
        return 100.0  # site unreachable -> assume worst case
    found = _safe_load(row.get("headers_found"), {})
    if not isinstance(found, dict):
        found = {}
    risk_points = 0.0
    for header, (_severity, weight) in HEADER_SEVERITY.items():
        if header not in found:
            risk_points += weight
    return round((risk_points / HEADER_MAX_SCORE) * 100, 2)


def score_dns(row: Dict[str, Any]) -> float:
    """0-100 risk from email-auth + DNSSEC posture.
    Each missing control adds risk: SPF=25, DMARC=30, DKIM=20, DNSSEC=25
    (sum=100). DMARC weighted highest because it's the policy enforcement layer.
    """
    if row.get("error"):
        return 100.0
    risk = 0
    if not row.get("spf_configured"):
        risk += 25
    if not row.get("dmarc_configured"):
        risk += 30
    elif row.get("dmarc_policy") == "none":
        risk += 15  # has DMARC but not enforcing
    if not row.get("dkim_configured"):
        risk += 20
    if not row.get("dnssec_enabled"):
        risk += 25
    return float(min(100, risk))


def score_ssl(row: Dict[str, Any]) -> float:
    """0-100 risk from cert + protocol + cipher posture.

    Components:
      * Cert expired:       +60
      * Cert expiring <30d: +20
      * Self-signed:        +40
      * Weak TLS supported: +15 each (capped at +30)
      * Weak cipher used:   +25
      * Certificate fails strict verification: +25, on top of the above
        (expired, self-signed, wrong hostname, untrusted issuer, weak key)
    """
    if row.get("error"):
        return 100.0
    cert = _safe_load(row.get("certificate"), {}) or {}
    weaknesses = [w.lower() for w in _safe_load(row.get("weaknesses"), []) or []]

    risk = 0
    if cert.get("is_expired"):
        risk += 60
    elif cert.get("days_until_expiry") is not None and cert["days_until_expiry"] < 30:
        risk += 20
    if cert.get("is_self_signed"):
        risk += 40
    risk += min(30, sum(15 for w in weaknesses if "weak tls" in w))
    if any("weak cipher" in w for w in weaknesses):
        risk += 25
    if any(
        w.startswith(STRICT_FAILURE_PREFIX)
        and not w.startswith(STRICT_CONNECTION_ERROR)
        for w in weaknesses
    ):
        risk += 25
    return float(min(100, risk))


def score_deps(row: Dict[str, Any]) -> float:
    """0-100 risk from supply-chain exposure.

    Components:
      * Many third-party origins:        scaled (cap at +30)
      * Tracking providers present:      +5 each (cap +25)
      * Missing SRI on external scripts: scaled (cap +30)
      * Known JS libraries detected:     +5 each (cap +15)
    """
    if row.get("error"):
        return 50.0  # unreachable HTML; partial penalty (not as harmful as missing TLS)
    origins = row.get("external_origin_count") or 0
    trackers = _safe_load(row.get("tracking_domains"), []) or []
    missing_sri = row.get("missing_sri_count") or 0
    libs = _safe_load(row.get("js_libraries"), []) or []

    risk = 0
    risk += min(30, origins * 1.5)
    risk += min(25, len(trackers) * 5)
    risk += min(30, missing_sri * 3)
    risk += min(15, len(libs) * 5)
    return float(min(100, round(risk, 2)))


def score_attack_surface(row: Dict[str, Any]) -> float:
    """0-100 'exposure' score (informational, lowest weight).

    Components:
      * Many subdomains in CT logs:  scaled (cap +50)
      * No security.txt published:   +20
      * No robots.txt published:     +10
      * CMS detected (auto-targeted): +20
    """
    if row.get("error"):
        return 50.0
    subs = row.get("subdomain_count") or 0
    cms = _safe_load(row.get("cms_detected"), []) or []
    risk = 0
    risk += min(50, subs / 2)
    if not row.get("security_txt_present"):
        risk += 20
    if not row.get("robots_txt_present"):
        risk += 10
    if cms:
        risk += 20
    return float(min(100, round(risk, 2)))


# ─── Per-domain composite ────────────────────────────────────────────────────

def composite_score(per_vector: Dict[str, float]) -> float:
    return round(
        sum(per_vector[v] * VECTOR_WEIGHTS[v] for v in VECTOR_WEIGHTS),
        2,
    )


def assign_tier(composite: float) -> str:
    if composite < 20:
        return "Elite"
    if composite < 40:
        return "Proactive"
    if composite < 60:
        return "Basic"
    if composite < 80:
        return "At Risk"
    return "Critical"


def is_assessed(headers_row: Dict[str, Any]) -> bool:
    """True if the domain returned an HTTP response, whatever its status code."""
    return not headers_row.get("error")


# ─── Main pipeline ───────────────────────────────────────────────────────────

SCORED_COLUMNS = [
    "rank", "domain", "score_headers", "score_dns", "score_ssl", "score_deps",
    "score_attack", "composite_risk", "security_gpa", "tier",
]


def score_database(db_path: str) -> pd.DataFrame:
    if not os.path.exists(db_path):
        raise FileNotFoundError(db_path)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    progress = conn.execute(
        "SELECT domain, rank, status FROM scan_progress WHERE status = 'completed'"
    ).fetchall()
    if not progress:
        conn.close()
        raise RuntimeError("No completed scans in database. Run scanner_engine first.")

    domains = [r["domain"] for r in progress]
    rank_lookup = {r["domain"]: r["rank"] for r in progress}

    def _fetch_table(table: str) -> Dict[str, Dict[str, Any]]:
        rows = conn.execute(f"SELECT * FROM {table}").fetchall()
        return {r["domain"]: dict(r) for r in rows}

    headers = _fetch_table("headers_scans")
    dns = _fetch_table("dns_scans")
    ssl = _fetch_table("ssl_scans")
    attack = _fetch_table("attack_surface_scans")
    deps = _fetch_table("dependencies_scans")

    records: List[Dict[str, Any]] = []
    for domain in domains:
        headers_row = headers.get(domain, {"error": "no headers row"})
        if not is_assessed(headers_row):
            records.append({
                "rank": rank_lookup.get(domain), "domain": domain, "tier": NOT_ASSESSED,
            })
            continue
        per_vector = {
            "headers": score_headers(headers_row),
            "dns":     score_dns(dns.get(domain, {"error": "no dns row"})),
            "ssl":     score_ssl(ssl.get(domain, {"error": "no ssl row"})),
            "deps":    score_deps(deps.get(domain, {"error": "no deps row"})),
            "attack":  score_attack_surface(attack.get(domain, {"error": "no attack row"})),
        }
        comp = composite_score(per_vector)
        records.append({
            "rank":               rank_lookup.get(domain),
            "domain":             domain,
            "score_headers":      per_vector["headers"],
            "score_dns":          per_vector["dns"],
            "score_ssl":          per_vector["ssl"],
            "score_deps":         per_vector["deps"],
            "score_attack":       per_vector["attack"],
            "composite_risk":     comp,
            "security_gpa":       round(100 - comp, 2),  # inverse for "GPA" framing
            "tier":               assign_tier(comp),
        })

    conn.close()
    df = pd.DataFrame.from_records(records, columns=SCORED_COLUMNS)
    # Highest risk first, domains without a score last, ties in rank order.
    df = df.sort_values(by=["composite_risk", "rank"], ascending=[False, True])
    return df


def anonymise(df: pd.DataFrame) -> pd.DataFrame:
    """Drop everything that identifies a site. Rank goes too: it maps to a domain.

    Rows are sorted by their scores so their order does not leak the rank either.
    """
    df = df.drop(columns=["domain", "rank"])
    return df.sort_values(by=[c for c in df.columns if c != "tier"], ascending=False)


def summarize(df: pd.DataFrame) -> Dict[str, Any]:
    n_domains = int(len(df))
    df = df[df["tier"] != NOT_ASSESSED]
    return {
        "n_domains": n_domains,
        "n_assessed": int(len(df)),
        "n_not_assessed": n_domains - int(len(df)),
        "vector_weights": VECTOR_WEIGHTS,
        "composite_risk": {
            "mean":   float(df["composite_risk"].mean()),
            "median": float(df["composite_risk"].median()),
            "std":    float(df["composite_risk"].std(ddof=1)) if len(df) > 1 else 0.0,
            "min":    float(df["composite_risk"].min()),
            "max":    float(df["composite_risk"].max()),
            "q25":    float(df["composite_risk"].quantile(0.25)),
            "q75":    float(df["composite_risk"].quantile(0.75)),
        },
        "tier_distribution": df["tier"].value_counts().to_dict(),
        "per_vector_means": {
            v: float(df[f"score_{v}"].mean()) for v in VECTOR_WEIGHTS
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Composite multi-vector risk scoring")
    parser.add_argument("--db", default=DEFAULT_DB)
    parser.add_argument("--csv-out", default=DEFAULT_CSV_OUT)
    parser.add_argument("--anon-out", default=DEFAULT_ANON_OUT)
    parser.add_argument("--summary-out", default=DEFAULT_SUMMARY_OUT)
    args = parser.parse_args()

    try:
        df = score_database(args.db)
    except (FileNotFoundError, RuntimeError) as e:
        print(f"[X] {e}")
        sys.exit(2)

    os.makedirs(os.path.dirname(args.csv_out), exist_ok=True)
    df.to_csv(args.csv_out, index=False)
    anonymise(df).to_csv(args.anon_out, index=False)
    summary = summarize(df)
    with open(args.summary_out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"[OK] Scored {summary['n_assessed']} domain(s); "
          f"{summary['n_not_assessed']} not assessed (no HTTP response)")
    print(f"[OK] Per-domain CSV : {args.csv_out}")
    print(f"[OK] Run summary    : {args.summary_out}\n")
    print("    Tier distribution:")
    for tier, count in summary["tier_distribution"].items():
        print(f"      {tier:<12} {count:>6}")
    print(f"\n    Mean composite risk: {summary['composite_risk']['mean']:.2f}")
    print(f"    Median composite risk: {summary['composite_risk']['median']:.2f}")


if __name__ == "__main__":
    main()
