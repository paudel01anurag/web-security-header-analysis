"""
scoring.py
----------
Reads scan results from SQLite, computes a risk score for each domain,
and writes a scored CSV ready for analysis.

Risk score = sum of weights for every missing security header.
Higher score = more missing headers = higher attack surface exposure.
"""

import sqlite3
import json
import pandas as pd

DB_PATH    = "results/scan_results.db"
OUTPUT_CSV = "results/scored_domains.csv"

# Header weights — based on severity of attack surface exposed if missing
HEADER_WEIGHTS = {
    "content-security-policy":       3,
    "strict-transport-security":     3,
    "cross-origin-resource-policy":  3,
    "cross-origin-embedder-policy":  3,
    "cross-origin-opener-policy":    3,
    "x-frame-options":               2,
    "x-content-type-options":        2,
    "cache-control":                 2,
    "referrer-policy":               1,
    "permissions-policy":            1,
}

MAX_SCORE = sum(HEADER_WEIGHTS.values())  # 23

# Attack surface flags — which headers must ALL be missing to flag an attack
ATTACK_FLAGS = {
    "xs_leak_exposed":          ["cross-origin-resource-policy",
                                 "cross-origin-embedder-policy",
                                 "cross-origin-opener-policy"],
    "parser_differential":      ["content-security-policy",
                                 "x-content-type-options"],
    "cache_poisoning":          ["cache-control"],
    "mitm_downgrade":           ["strict-transport-security"],
    "clickjacking":             ["x-frame-options"],
}

RISK_TIERS = [
    (0,  5,  "Low"),
    (6,  11, "Medium"),
    (12, 17, "High"),
    (18, 23, "Critical"),
]


def get_risk_tier(score: int) -> str:
    for low, high, label in RISK_TIERS:
        if low <= score <= high:
            return label
    return "Unknown"


def score_row(headers_json: str) -> dict:
    """Compute risk score and attack flags from a JSON headers string."""
    if not headers_json:
        # Domain was unreachable — maximum score
        return {
            "risk_score": MAX_SCORE,
            "risk_tier":  "Critical",
            **{flag: True for flag in ATTACK_FLAGS},
        }

    headers = json.loads(headers_json)
    score   = 0
    missing = []

    for header, weight in HEADER_WEIGHTS.items():
        if not headers.get(header):
            score += weight
            missing.append(header)

    flags = {}
    for flag, required_missing in ATTACK_FLAGS.items():
        flags[flag] = all(h in missing for h in required_missing)

    return {
        "risk_score":      score,
        "risk_tier":       get_risk_tier(score),
        "missing_headers": ", ".join(missing),
        **flags,
    }


def main():
    print(f"[→] Loading scan results from {DB_PATH}...")
    conn = sqlite3.connect(DB_PATH)
    df   = pd.read_sql(
        "SELECT domain, status_code, headers, error FROM scans", conn
    )
    conn.close()
    print(f"[✓] Loaded {len(df):,} rows.")

    print("[→] Computing risk scores...")
    scored = df["headers"].apply(score_row).apply(pd.Series)
    result = pd.concat([df.drop(columns=["headers"]), scored], axis=1)

    result.to_csv(OUTPUT_CSV, index=False)
    print(f"[✓] Scored results saved to {OUTPUT_CSV}")

    # Quick summary
    print("\n── Risk tier distribution ──────────────────")
    print(result["risk_tier"].value_counts().to_string())
    print(f"\n── Average risk score: {result['risk_score'].mean():.2f} / {MAX_SCORE}")
    print(f"── Domains with score 18–23 (Critical): "
          f"{(result['risk_score'] >= 18).sum():,}")


if __name__ == "__main__":
    main()
