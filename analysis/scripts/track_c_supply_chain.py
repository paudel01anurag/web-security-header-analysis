"""
Track C — Supply-chain & dependency risk.
=========================================

The strongest novel finding in the dataset:

  C1  SRI coverage distribution (full / partial / zero) — measures how many
      external scripts are protected by Subresource Integrity hashes.
  C2  CDN concentration & systemic blast radius — top CDNs ranked by the
      number of dependent sites they would take down if compromised.
  C3  Top-20 tracking domains across the 100k corpus — privacy footprint.
  C4  Top-20 JavaScript libraries detected — supply-chain attack surface.

Outputs four figures + companion CSVs.
"""

from __future__ import annotations

import json
import sys
from collections import Counter

import matplotlib.pyplot as plt
import pandas as pd

sys.path.insert(0, "/mnt/d/ProjectFiles/analysis/scripts")
from _common import PALETTE, connect_db, save_figure


# ─── C1: SRI coverage distribution ──────────────────────────────────────────
def fig_c1_sri_coverage(conn) -> None:
    row = conn.execute(
        """
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN external_scripts_total = 0 THEN 1 ELSE 0 END) AS no_scripts,
          SUM(CASE WHEN external_scripts_total > 0
                    AND missing_sri_count = 0                THEN 1 ELSE 0 END) AS full_sri,
          SUM(CASE WHEN external_scripts_total > 0
                    AND missing_sri_count > 0
                    AND missing_sri_count < external_scripts_total THEN 1 ELSE 0 END) AS partial_sri,
          SUM(CASE WHEN external_scripts_total > 0
                    AND missing_sri_count = external_scripts_total THEN 1 ELSE 0 END) AS zero_sri
        FROM dependencies_scans
        """
    ).fetchone()
    total, no_scripts, full_sri, partial_sri, zero_sri = row
    using_external = total - no_scripts

    fig, axes = plt.subplots(1, 2, figsize=(13, 5.5),
                             gridspec_kw={"width_ratios": [1, 1.2]})

    ax = axes[0]
    cats   = ["No external\nscripts", "Loads external\nscripts"]
    values = [no_scripts, using_external]
    colors = [PALETTE["muted"], PALETTE["primary"]]
    ax.bar(cats, values, color=colors, edgecolor="white", width=0.6)
    for i, (c, v) in enumerate(zip(cats, values)):
        ax.text(i, v + total * 0.005, f"{v:,}\n({100*v/total:.1f}%)",
                ha="center", fontsize=10)
    ax.set_ylabel("Number of domains")
    ax.set_title(f"How many of the {total:,} sites load external scripts?", pad=12)
    ax.set_ylim(0, max(values) * 1.18)

    ax = axes[1]
    cats   = ["Full SRI\n(every script hashed)", "Partial SRI\n(some hashed)", "Zero SRI\n(no hashes at all)"]
    values = [full_sri, partial_sri, zero_sri]
    colors = [PALETTE["elite"], PALETTE["at_risk"], PALETTE["critical"]]
    bars = ax.bar(cats, values, color=colors, edgecolor="white", width=0.6)
    for i, (c, v) in enumerate(zip(cats, values)):
        pct_of_external = 100.0 * v / using_external
        ax.text(i, v + using_external * 0.01,
                f"{v:,}\n({pct_of_external:.1f}%)", ha="center", fontsize=10)
    ax.set_ylabel(f"Number of domains (of {using_external:,} that load external scripts)")
    ax.set_title("Subresource Integrity (SRI) coverage among them", pad=12)
    ax.set_ylim(0, using_external * 1.05)

    fig.suptitle("Supply-chain blind spot: external scripts vs SRI protection",
                 fontsize=14, fontweight="bold", y=1.02)

    table = pd.DataFrame({
        "category": ["total_scanned", "no_external_scripts",
                     "uses_external_scripts", "full_sri", "partial_sri", "zero_sri"],
        "count":    [total, no_scripts, using_external, full_sri, partial_sri, zero_sri],
    })
    save_figure(fig, "c1_sri_coverage", data=table)


# ─── C2: CDN concentration / blast radius ────────────────────────────────────
def fig_c2_cdn_blast_radius(conn) -> None:
    counter: Counter[str] = Counter()
    for (cdns,) in conn.execute("SELECT cdns_used FROM dependencies_scans WHERE cdns_used IS NOT NULL"):
        try:
            for c in json.loads(cdns):
                if c:
                    counter[str(c).strip().lower()] += 1
        except Exception:
            continue

    if not counter:
        print("  [skip] no CDN data available"); return

    top = counter.most_common(15)
    table = pd.DataFrame(top, columns=["cdn_host", "site_count"])

    fig, ax = plt.subplots(figsize=(10, 7))
    bars = ax.barh(table["cdn_host"][::-1], table["site_count"][::-1],
                   color=PALETTE["primary"], edgecolor="white")
    if len(bars) >= 1:
        bars[-1].set_color(PALETTE["critical"])

    max_v = table["site_count"].max()
    for i, n in enumerate(table["site_count"][::-1]):
        ax.text(n + max_v * 0.01, i, f"{n:,}", va="center", fontsize=10)

    ax.set_xlabel("Number of dependent sites (potential blast radius)")
    ax.set_xlim(0, max_v * 1.18)
    ax.set_title("Top 15 CDNs by number of dependent sites", pad=14)

    save_figure(fig, "c2_cdn_blast_radius", data=table)


# ─── C3: Top tracking domains ────────────────────────────────────────────────
def fig_c3_top_trackers(conn) -> None:
    counter: Counter[str] = Counter()
    sites_with_any_tracker = 0
    for (trk,) in conn.execute("SELECT tracking_domains FROM dependencies_scans WHERE tracking_domains IS NOT NULL"):
        try:
            arr = json.loads(trk)
        except Exception:
            continue
        if not arr: continue
        sites_with_any_tracker += 1
        for h in arr:
            if h:
                counter[str(h).strip().lower()] += 1

    if not counter:
        print("  [skip] no tracker data available"); return

    top = counter.most_common(20)
    table = pd.DataFrame(top, columns=["tracker_host", "site_count"])

    fig, ax = plt.subplots(figsize=(10, 8))
    bars = ax.barh(table["tracker_host"][::-1], table["site_count"][::-1],
                   color=PALETTE["accent"], edgecolor="white")
    max_v = table["site_count"].max()
    for i, n in enumerate(table["site_count"][::-1]):
        ax.text(n + max_v * 0.01, i, f"{n:,}", va="center", fontsize=9.5)

    ax.set_xlabel("Number of sites loading this tracker")
    ax.set_xlim(0, max_v * 1.18)
    ax.set_title(
        f"Top 20 tracking domains across {sites_with_any_tracker:,} sites",
        pad=14,
    )
    save_figure(fig, "c3_top_trackers", data=table)


# ─── C4: Top JavaScript libraries ────────────────────────────────────────────
def fig_c4_top_js_libraries(conn) -> None:
    counter: Counter[str] = Counter()
    for (libs,) in conn.execute("SELECT js_libraries FROM dependencies_scans WHERE js_libraries IS NOT NULL"):
        try:
            arr = json.loads(libs)
        except Exception:
            continue
        for l in arr or []:
            if not l:
                continue
            if isinstance(l, dict):
                name = l.get("name") or l.get("library") or l.get("lib")
            else:
                name = str(l)
            if name:
                counter[name.strip()] += 1

    if not counter:
        print("  [skip] no JS-library data available"); return

    top = counter.most_common(20)
    table = pd.DataFrame(top, columns=["library", "site_count"])

    fig, ax = plt.subplots(figsize=(10, 8))
    bars = ax.barh(table["library"][::-1], table["site_count"][::-1],
                   color=PALETTE["primary"], edgecolor="white")
    max_v = table["site_count"].max()
    for i, n in enumerate(table["site_count"][::-1]):
        ax.text(n + max_v * 0.01, i, f"{n:,}", va="center", fontsize=10)

    ax.set_xlabel("Number of sites loading this library")
    ax.set_xlim(0, max_v * 1.18)
    ax.set_title("Top 20 JavaScript libraries detected", pad=14)
    save_figure(fig, "c4_top_js_libraries", data=table)


def main():
    print("Track C — supply-chain & dependency risk")
    print("----------------------------------------")
    conn = connect_db()
    fig_c1_sri_coverage(conn)
    fig_c2_cdn_blast_radius(conn)
    fig_c3_top_trackers(conn)
    fig_c4_top_js_libraries(conn)
    conn.close()
    print("Done.")


if __name__ == "__main__":
    main()
