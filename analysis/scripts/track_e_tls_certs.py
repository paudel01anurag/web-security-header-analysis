"""
Track E — TLS & certificate health.
====================================

Where TLS modernization succeeded and where it stalled:

  E1  TLS protocol negotiated (mirrors A4 but split by responsiveness so we
      can speak to "of those who responded with TLS, here is the breakdown")
  E2  Certificate-authority market share (top 15 issuers)
  E3  Certificate expiry urgency buckets — operational neglect indicator

Outputs three figures + companion CSVs.
"""

from __future__ import annotations

import json
import sys
from collections import Counter

import matplotlib.pyplot as plt
import pandas as pd

sys.path.insert(0, "/mnt/d/ProjectFiles/analysis/scripts")
from _common import PALETTE, connect_db, save_figure


# ─── E1: TLS adoption among responsive sites ─────────────────────────────────
def fig_e1_tls_among_responsive(conn) -> None:
    rows = list(conn.execute(
        "SELECT protocol_negotiated, COUNT(*) FROM ssl_scans "
        "WHERE protocol_negotiated IS NOT NULL AND protocol_negotiated != '' "
        "GROUP BY protocol_negotiated ORDER BY COUNT(*) DESC"
    ))
    table = pd.DataFrame(rows, columns=["protocol", "count"])
    total_resp = table["count"].sum()
    table["pct_of_responsive"] = (100.0 * table["count"] / total_resp).round(2)

    fig, ax = plt.subplots(figsize=(8, 4.5))
    color_map = {
        "TLSv1.3": PALETTE["elite"],
        "TLSv1.2": PALETTE["proactive"],
        "TLSv1.1": PALETTE["at_risk"],
        "TLSv1":   PALETTE["critical"],
        "SSLv3":   PALETTE["critical"],
    }
    colors = [color_map.get(p, PALETTE["muted"]) for p in table["protocol"]]
    bars = ax.barh(table["protocol"][::-1], table["count"][::-1],
                   color=colors[::-1], edgecolor="white")
    for i, (n, p) in enumerate(zip(table["count"][::-1], table["pct_of_responsive"][::-1])):
        ax.text(n + total_resp * 0.01, i, f"{n:,}  ({p}%)", va="center", fontsize=10)
    ax.set_xlabel(f"Number of domains (n = {total_resp:,} that completed a TLS handshake)")
    ax.set_xlim(0, total_resp * 1.18)
    ax.set_title("TLS protocol adoption among responsive sites", pad=14)
    save_figure(fig, "e1_tls_among_responsive", data=table)


# ─── E2: Certificate authority market share ─────────────────────────────────
def fig_e2_ca_market_share(conn) -> None:
    counter: Counter[str] = Counter()
    parsed = 0
    for (cert,) in conn.execute("SELECT certificate FROM ssl_scans WHERE certificate IS NOT NULL"):
        if not cert: continue
        try:
            d = json.loads(cert)
        except Exception:
            continue
        org = (d.get("issuer_org") or d.get("issuer_cn") or "").strip()
        if not org:
            continue
        parsed += 1
        counter[org] += 1

    if not counter:
        print("  [skip] no CA data"); return

    top = counter.most_common(15)
    other = sum(counter.values()) - sum(c for _, c in top)
    if other > 0:
        top.append(("(All other CAs)", other))

    table = pd.DataFrame(top, columns=["issuer_org", "cert_count"])
    table["pct"] = (100.0 * table["cert_count"] / parsed).round(2)

    fig, ax = plt.subplots(figsize=(10, 7))
    colors = [PALETTE["primary"]] * len(table)
    if "Let's Encrypt" in [c[0] for c in top]:
        idx = [c[0] for c in top].index("Let's Encrypt")
        colors[idx] = PALETTE["accent"]
    bars = ax.barh(table["issuer_org"][::-1], table["cert_count"][::-1],
                   color=colors[::-1], edgecolor="white")
    max_v = table["cert_count"].max()
    for i, (n, p) in enumerate(zip(table["cert_count"][::-1], table["pct"][::-1])):
        ax.text(n + max_v * 0.01, i, f"{n:,}  ({p}%)", va="center", fontsize=9.5)

    ax.set_xlabel(f"Number of certificates (of {parsed:,} parsed)")
    ax.set_xlim(0, max_v * 1.18)
    ax.set_title("Certificate Authority market share (top 15)", pad=14)
    save_figure(fig, "e2_ca_market_share", data=table)


# ─── E3: Certificate expiry urgency ─────────────────────────────────────────
def fig_e3_cert_expiry(conn) -> None:
    buckets = {"Expired": 0, "<7 days": 0, "7-30 days": 0,
               "30-90 days": 0, ">90 days": 0}
    no_cert = 0
    for (cert,) in conn.execute("SELECT certificate FROM ssl_scans"):
        if not cert:
            no_cert += 1; continue
        try:
            c = json.loads(cert)
        except Exception:
            no_cert += 1; continue
        if c.get("is_expired"):
            buckets["Expired"] += 1; continue
        d = c.get("days_until_expiry")
        if d is None:
            no_cert += 1; continue
        if d < 7:    buckets["<7 days"]    += 1
        elif d < 30: buckets["7-30 days"]  += 1
        elif d < 90: buckets["30-90 days"] += 1
        else:        buckets[">90 days"]   += 1

    table = pd.DataFrame(
        {"bucket": list(buckets.keys()) + ["No cert / TLS failed"],
         "count":  list(buckets.values()) + [no_cert]}
    )
    total = table["count"].sum()
    table["pct"] = (100.0 * table["count"] / total).round(2)

    color_map = {
        "Expired":     PALETTE["critical"],
        "<7 days":     PALETTE["critical"],
        "7-30 days":   PALETTE["at_risk"],
        "30-90 days":  PALETTE["proactive"],
        ">90 days":    PALETTE["elite"],
        "No cert / TLS failed": PALETTE["muted"],
    }
    colors = [color_map.get(b, PALETTE["muted"]) for b in table["bucket"]]

    fig, ax = plt.subplots(figsize=(10, 5.5))
    bars = ax.bar(table["bucket"], table["count"],
                  color=colors, edgecolor="white", width=0.6)
    max_v = table["count"].max()
    for bar, n, p in zip(bars, table["count"], table["pct"]):
        ax.text(bar.get_x() + bar.get_width()/2, n + max_v * 0.01,
                f"{n:,}\n({p}%)", ha="center", fontsize=9.5)

    ax.set_ylabel("Number of domains")
    ax.set_ylim(0, max_v * 1.18)
    ax.set_title(f"Certificate expiry urgency (n = {total:,})", pad=14)
    plt.setp(ax.get_xticklabels(), rotation=15, ha="right")
    save_figure(fig, "e3_cert_expiry", data=table)


def main():
    print("Track E — TLS & certificate health")
    print("----------------------------------")
    conn = connect_db()
    fig_e1_tls_among_responsive(conn)
    fig_e2_ca_market_share(conn)
    fig_e3_cert_expiry(conn)
    conn.close()
    print("Done.")


if __name__ == "__main__":
    main()
