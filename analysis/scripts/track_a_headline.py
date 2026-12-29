"""
Track A — Headline figures for the dissertation.
=================================================

Produces the must-have figures that frame the entire results chapter:

  A1  Security tier distribution (donut)
  A2  Composite risk-score histogram
  A3  Per-vector adoption rates (bar chart, 10 security headers + 4 email-auth)
  A4  TLS protocol adoption (horizontal bar)
  A5  Web-server / CDN concentration (top-15 horizontal bar)

Each figure is written as PNG + PDF + companion CSV.
"""

from __future__ import annotations

import json

import matplotlib.pyplot as plt
import pandas as pd

from _common import (
    NOT_ASSESSED, PALETTE, TIER_COLORS, TIER_ORDER,
    connect_db, count_not_assessed, load_scored, save_figure,
)

# Rates are measured over domains that returned an HTTP response.
RESPONDED = (
    "domain IN (SELECT domain FROM headers_scans WHERE COALESCE(error, '') = '')"
)


# ─── A1: Security tier distribution ──────────────────────────────────────────
def fig_a1_tier_distribution(df: pd.DataFrame) -> None:
    counts = df["tier"].value_counts().reindex(TIER_ORDER)
    total = counts.sum()

    fig, ax = plt.subplots(figsize=(8, 6))
    wedges, _, autotexts = ax.pie(
        counts.values,
        colors=TIER_COLORS,
        labels=None,
        autopct=lambda p: f"{p:.1f}%" if p >= 5 else "",
        pctdistance=0.78,
        startangle=90,
        wedgeprops=dict(width=0.42, edgecolor="white", linewidth=2),
    )
    for t in autotexts:
        t.set_color("white"); t.set_fontweight("bold"); t.set_fontsize(11)

    not_assessed = count_not_assessed()
    ax.set_title(f"Security tier distribution (n = {total:,} that responded)", pad=20)
    ax.text(0.5, -0.02, f"{not_assessed:,} more domains gave no HTTP response and were not assessed",
            transform=ax.transAxes, ha="center", fontsize=10)
    legend_labels = [f"{tier}  ({n:,}, {100.0 * n / total:.1f}%)" for tier, n in zip(TIER_ORDER, counts.values)]
    ax.legend(wedges, legend_labels, loc="center left",
              bbox_to_anchor=(1.0, 0.5), frameon=False, fontsize=11)
    ax.set_aspect("equal")

    table = pd.DataFrame({
        "tier": TIER_ORDER + [NOT_ASSESSED],
        "count": list(counts.values) + [not_assessed],
        "pct_of_assessed": [round(100.0 * n / total, 2) for n in counts.values] + [None],
    })
    save_figure(fig, "a1_tier_distribution", data=table)


# ─── A2: Composite risk histogram ────────────────────────────────────────────
def fig_a2_risk_histogram(df: pd.DataFrame) -> None:
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.hist(df["composite_risk"], bins=40,
            color=PALETTE["primary"], edgecolor="white", linewidth=0.6)

    mean_v = df["composite_risk"].mean()
    median_v = df["composite_risk"].median()
    ax.axvline(mean_v,   color=PALETTE["critical"], linestyle="--", linewidth=1.5,
               label=f"Mean   = {mean_v:.1f}")
    ax.axvline(median_v, color=PALETTE["accent"],   linestyle="--", linewidth=1.5,
               label=f"Median = {median_v:.1f}")

    ax.set_xlabel("Composite risk score (0 = best, 100 = worst)")
    ax.set_ylabel("Number of domains")
    ax.set_title(f"Composite risk-score distribution (n = {len(df):,})", pad=14)
    ax.legend(loc="upper right")

    table = pd.DataFrame({
        "metric": ["min", "p25", "median", "mean", "p75", "p95", "max"],
        "value":  [
            df["composite_risk"].min(),
            df["composite_risk"].quantile(0.25),
            median_v, mean_v,
            df["composite_risk"].quantile(0.75),
            df["composite_risk"].quantile(0.95),
            df["composite_risk"].max(),
        ],
    })
    save_figure(fig, "a2_composite_risk_histogram", data=table)


# ─── A3: Per-vector adoption rates ───────────────────────────────────────────
def fig_a3_adoption_rates(conn) -> None:
    cur = conn.cursor()

    headers_total = cur.execute(f"SELECT COUNT(*) FROM headers_scans WHERE {RESPONDED}").fetchone()[0]
    header_keys = [
        "Strict-Transport-Security", "Content-Security-Policy",
        "X-Frame-Options", "X-Content-Type-Options",
        "Referrer-Policy", "Permissions-Policy",
        "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
        "Cross-Origin-Embedder-Policy", "Cache-Control",
    ]
    header_counts = {k: 0 for k in header_keys}
    for (hf,) in conn.execute(f"SELECT headers_found FROM headers_scans WHERE headers_found IS NOT NULL AND {RESPONDED}"):
        try:
            d = json.loads(hf)
            for k in header_keys:
                if k in d:
                    header_counts[k] += 1
        except Exception:
            continue

    dns_row = cur.execute(
        "SELECT SUM(spf_configured), SUM(dmarc_configured), SUM(dkim_configured), "
        f"SUM(dnssec_enabled), COUNT(*) FROM dns_scans WHERE {RESPONDED}"
    ).fetchone()
    spf, dmarc, dkim, dnssec, dns_total = dns_row

    rows = []
    for k in header_keys:
        rows.append({"control": k, "category": "HTTP header",
                     "present": header_counts[k], "pct": 100.0 * header_counts[k] / headers_total})
    for k, v in [("SPF", spf), ("DMARC", dmarc), ("DKIM", dkim), ("DNSSEC", dnssec)]:
        rows.append({"control": k, "category": "DNS/email auth",
                     "present": v, "pct": 100.0 * v / dns_total})
    table = pd.DataFrame(rows).sort_values("pct", ascending=True).reset_index(drop=True)

    fig, ax = plt.subplots(figsize=(9, 7))
    colors = [PALETTE["primary"] if c == "HTTP header" else PALETTE["accent"]
              for c in table["category"]]
    ax.barh(table["control"], table["pct"], color=colors, edgecolor="white")

    for i, (pct, n) in enumerate(zip(table["pct"], table["present"])):
        ax.text(pct + 0.7, i, f"{pct:.1f}%  ({n:,})",
                va="center", ha="left", fontsize=9.5)

    ax.set_xlabel("Adoption rate (% of domains that responded)")
    ax.set_xlim(0, max(table["pct"].max() + 12, 70))
    ax.set_title(f"Adoption of security controls across {dns_total:,} responding domains", pad=14)

    handles = [
        plt.Rectangle((0,0), 1, 1, color=PALETTE["primary"]),
        plt.Rectangle((0,0), 1, 1, color=PALETTE["accent"]),
    ]
    ax.legend(handles, ["HTTP security header", "DNS / email authentication"],
              loc="lower right")

    save_figure(fig, "a3_adoption_rates", data=table)


# ─── A4: TLS protocol adoption ───────────────────────────────────────────────
def fig_a4_tls_adoption(conn) -> None:
    rows = list(conn.execute(
        "SELECT CASE WHEN protocol_negotiated IS NULL OR protocol_negotiated = '' "
        "THEN 'No TLS / failed' ELSE protocol_negotiated END AS proto, "
        f"COUNT(*) FROM ssl_scans WHERE {RESPONDED} GROUP BY proto ORDER BY COUNT(*) DESC"
    ))
    table = pd.DataFrame(rows, columns=["protocol", "count"])
    total = table["count"].sum()
    table["pct"] = (100.0 * table["count"] / total).round(2)

    color_map = {
        "TLSv1.3": PALETTE["elite"],
        "TLSv1.2": PALETTE["proactive"],
        "TLSv1.1": PALETTE["at_risk"],
        "TLSv1":   PALETTE["critical"],
        "SSLv3":   PALETTE["critical"],
        "No TLS / failed": PALETTE["muted"],
    }
    colors = [color_map.get(p, PALETTE["muted"]) for p in table["protocol"]]

    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.barh(table["protocol"][::-1], table["count"][::-1],
                   color=colors[::-1], edgecolor="white")
    for i, (n, p) in enumerate(zip(table["count"][::-1], table["pct"][::-1])):
        ax.text(n + total * 0.01, i, f"{n:,}  ({p}%)", va="center", fontsize=10)

    ax.set_xlabel("Number of domains that responded (the scanner offered TLS 1.2 and 1.3 only)")
    ax.set_xlim(0, table["count"].max() * 1.18)
    ax.set_title(f"TLS protocol negotiated on first handshake (n = {total:,})", pad=14)
    save_figure(fig, "a4_tls_adoption", data=table)


# ─── A5: Web-server / CDN concentration ──────────────────────────────────────
def fig_a5_web_server(conn) -> None:
    rows = list(conn.execute(
        "SELECT web_server, COUNT(*) FROM attack_surface_scans "
        "WHERE web_server != '' AND web_server IS NOT NULL "
        "GROUP BY web_server ORDER BY COUNT(*) DESC LIMIT 15"
    ))
    table = pd.DataFrame(rows, columns=["web_server", "count"])

    total_identified = conn.execute(
        "SELECT COUNT(*) FROM attack_surface_scans "
        "WHERE web_server != '' AND web_server IS NOT NULL"
    ).fetchone()[0]
    table["pct"] = (100.0 * table["count"] / total_identified).round(2)

    fig, ax = plt.subplots(figsize=(9, 7))
    bars = ax.barh(table["web_server"][::-1], table["count"][::-1],
                   color=PALETTE["primary"], edgecolor="white")
    bars[-1].set_color(PALETTE["accent"])

    for i, (n, p) in enumerate(zip(table["count"][::-1], table["pct"][::-1])):
        ax.text(n + total_identified * 0.005, i, f"{n:,}  ({p}%)",
                va="center", fontsize=9.5)

    ax.set_xlabel(f"Number of domains (of {total_identified:,} with identifiable server)")
    ax.set_xlim(0, table["count"].max() * 1.18)
    ax.set_title("Top 15 web servers / CDNs by domain count", pad=14)
    save_figure(fig, "a5_web_server_top15", data=table)


def main():
    print("Track A — headline figures")
    print("--------------------------")
    df_scored = load_scored()
    conn = connect_db()
    fig_a1_tier_distribution(df_scored)
    fig_a2_risk_histogram(df_scored)
    fig_a3_adoption_rates(conn)
    fig_a4_tls_adoption(conn)
    fig_a5_web_server(conn)
    conn.close()
    print("Done.")


if __name__ == "__main__":
    main()
