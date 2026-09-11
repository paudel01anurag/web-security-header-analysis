"""
Track B — Cross-vector correlation analysis.
============================================

Quantitatively defends the multi-vector framework by showing that:

  B1  vector scores are weakly-to-moderately correlated (single-tool audits
      cannot stand in for the composite assessment),
  B2  the spread between a domain's BEST single-vector score and its
      composite risk is large for many sites — proving "single-vector
      blindness" is real and measurable,
  B3  the framework surfaces sites that any one vector misses.

Outputs three figures + companion CSVs.
"""

from __future__ import annotations

import sys

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

sys.path.insert(0, "/mnt/d/ProjectFiles/analysis/scripts")
from _common import PALETTE, load_scored, save_figure


VECTOR_COLS = ["score_headers", "score_dns", "score_ssl", "score_deps", "score_attack"]
VECTOR_LABELS = {
    "score_headers": "Headers",
    "score_dns":     "DNS",
    "score_ssl":     "SSL/TLS",
    "score_deps":    "Deps",
    "score_attack":  "Attack Surface",
}


# ─── B1: Pearson correlation matrix heatmap ──────────────────────────────────
def fig_b1_correlation_matrix(df: pd.DataFrame) -> None:
    pearson  = df[VECTOR_COLS].corr(method="pearson")
    spearman = df[VECTOR_COLS].corr(method="spearman")

    labels = [VECTOR_LABELS[c] for c in VECTOR_COLS]

    fig, axes = plt.subplots(1, 2, figsize=(14, 6.2), constrained_layout=True)
    for ax, mat, name in [(axes[0], pearson, "Pearson"),
                          (axes[1], spearman, "Spearman")]:
        im = ax.imshow(mat.values, cmap="RdBu_r", vmin=-1, vmax=1, aspect="auto")
        ax.set_xticks(range(len(labels)))
        ax.set_yticks(range(len(labels)))
        ax.set_xticklabels(labels, rotation=30, ha="right")
        ax.set_yticklabels(labels)
        ax.set_title(f"{name} correlation between vector risk scores", pad=12)
        ax.grid(False)
        for i in range(len(labels)):
            for j in range(len(labels)):
                v = mat.values[i, j]
                color = "white" if abs(v) > 0.55 else "black"
                ax.text(j, i, f"{v:.2f}", ha="center", va="center",
                        color=color, fontsize=10)
        fig.colorbar(im, ax=ax, fraction=0.05, pad=0.08, label="r")

    fig.suptitle(f"Cross-vector correlation matrix (n = {len(df):,})",
                 fontsize=14, fontweight="bold")

    table = pearson.round(3).reset_index().rename(columns={"index": "vector"})
    save_figure(fig, "b1_correlation_matrix", data=table)


# ─── B2: Single-vector blindness: composite vs best individual vector ───────
def fig_b2_single_vector_blindness(df: pd.DataFrame) -> None:
    df = df.copy()
    df["best_single_vector_score"] = df[VECTOR_COLS].min(axis=1)  # lowest = least risky vector
    df["blindness_gap"] = df["composite_risk"] - df["best_single_vector_score"]

    fig, axes = plt.subplots(1, 2, figsize=(13, 5))

    ax = axes[0]
    ax.scatter(df["best_single_vector_score"], df["composite_risk"],
               s=4, alpha=0.06, color=PALETTE["primary"])
    lim = [0, 100]
    ax.plot(lim, lim, color=PALETTE["critical"], linestyle="--", linewidth=1.2,
            label="y = x  (single-vector audit equals composite)")
    ax.set_xlim(lim); ax.set_ylim(lim)
    ax.set_xlabel("Best single-vector score (lowest risk among 5 vectors)")
    ax.set_ylabel("Composite risk score")
    ax.set_title("Composite vs best single-vector audit", pad=12)
    ax.legend(loc="upper left")

    ax = axes[1]
    bins = np.arange(0, 101, 5)
    ax.hist(df["blindness_gap"].clip(lower=0), bins=bins,
            color=PALETTE["accent"], edgecolor="white")
    median_gap = df["blindness_gap"].clip(lower=0).median()
    p95 = df["blindness_gap"].clip(lower=0).quantile(0.95)
    ax.axvline(median_gap, color="black", linestyle="--", linewidth=1,
               label=f"Median gap = {median_gap:.1f}")
    ax.axvline(p95, color=PALETTE["critical"], linestyle="--", linewidth=1,
               label=f"95th pct = {p95:.1f}")
    ax.set_xlabel("Blindness gap  (composite_risk − best_single_vector)")
    ax.set_ylabel("Number of domains")
    ax.set_title("Distribution of single-vector blindness", pad=12)
    ax.legend(loc="upper right")

    fig.suptitle(
        "Why a multi-vector composite reveals risks single-tool audits miss",
        fontsize=14, fontweight="bold", y=1.02,
    )

    table = pd.DataFrame({
        "metric": ["mean_gap", "median_gap", "p75_gap", "p95_gap", "max_gap",
                   "sites_gap_gt_20", "sites_gap_gt_40"],
        "value":  [
            df["blindness_gap"].clip(lower=0).mean(),
            median_gap,
            df["blindness_gap"].clip(lower=0).quantile(0.75),
            p95,
            df["blindness_gap"].clip(lower=0).max(),
            int((df["blindness_gap"] > 20).sum()),
            int((df["blindness_gap"] > 40).sum()),
        ],
    })
    save_figure(fig, "b2_single_vector_blindness", data=table)


# ─── B3: Per-vector score distributions ─────────────────────────────────────
def fig_b3_vector_distributions(df: pd.DataFrame) -> None:
    fig, ax = plt.subplots(figsize=(10, 5.5))
    data = [df[c].dropna().values for c in VECTOR_COLS]
    labels = [VECTOR_LABELS[c] for c in VECTOR_COLS]

    bp = ax.boxplot(
        data, tick_labels=labels, patch_artist=True, showfliers=False,
        medianprops=dict(color="black", linewidth=1.4),
        boxprops=dict(linewidth=0.8),
        whiskerprops=dict(linewidth=0.8),
        capprops=dict(linewidth=0.8),
    )
    fill_colors = [PALETTE["primary"], PALETTE["accent"], PALETTE["elite"],
                   PALETTE["at_risk"], PALETTE["critical"]]
    for patch, c in zip(bp["boxes"], fill_colors):
        patch.set_facecolor(c); patch.set_alpha(0.55)

    means = [np.mean(d) for d in data]
    ax.scatter(range(1, len(data) + 1), means, marker="D",
               color="black", s=30, zorder=3, label="Mean")

    ax.set_ylabel("Vector risk score (0 = best, 100 = worst)")
    ax.set_ylim(-2, 102)
    ax.set_title(f"Per-vector risk score distribution (n = {len(df):,})", pad=14)
    ax.legend(loc="upper right")

    summary = pd.DataFrame({
        "vector": labels,
        "mean":   [round(np.mean(d), 2)        for d in data],
        "median": [round(float(np.median(d)), 2) for d in data],
        "p25":    [round(float(np.quantile(d, 0.25)), 2) for d in data],
        "p75":    [round(float(np.quantile(d, 0.75)), 2) for d in data],
        "std":    [round(np.std(d), 2)          for d in data],
    })
    save_figure(fig, "b3_vector_distributions", data=summary)


def main():
    print("Track B — cross-vector correlation analysis")
    print("-------------------------------------------")
    df = load_scored()
    fig_b1_correlation_matrix(df)
    fig_b2_single_vector_blindness(df)
    fig_b3_vector_distributions(df)
    print("Done.")


if __name__ == "__main__":
    main()
