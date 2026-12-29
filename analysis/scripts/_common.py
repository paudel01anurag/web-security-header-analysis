"""
analysis._common
----------------
Shared helpers for the dissertation analysis scripts:

  * Project paths (DB, scored CSV, figures, tables).
  * matplotlib publication-quality defaults (300 DPI, sans-serif, large legend).
  * `save_figure(fig, name)` — writes both PNG and PDF + companion CSV.
  * `connect_db()` / `load_scored()` — single source of truth for data IO.

Every figure script imports from here so plot styling is uniform across the
whole results chapter and figures are reproducible from a clean checkout.
"""

from __future__ import annotations

import os
import sqlite3
from typing import Optional

import matplotlib as mpl
import matplotlib.pyplot as plt
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB_PATH      = os.path.join(PROJECT_ROOT, "results", "scan_results.db")
SCORED_CSV   = os.path.join(PROJECT_ROOT, "results", "scores_anonymised.csv")
FIG_DIR      = os.path.join(PROJECT_ROOT, "analysis", "figures")
TBL_DIR      = os.path.join(PROJECT_ROOT, "analysis", "tables")

os.makedirs(FIG_DIR, exist_ok=True)
os.makedirs(TBL_DIR, exist_ok=True)


# ─── Plot styling: dissertation defaults ─────────────────────────────────────
# Single-source style so every figure looks consistent in the bound thesis.
mpl.rcParams.update({
    "figure.dpi":          120,
    "savefig.dpi":         300,
    "savefig.bbox":        "tight",
    "savefig.pad_inches":  0.15,
    "figure.facecolor":    "white",
    "axes.facecolor":      "white",
    "font.family":         "DejaVu Sans",
    "font.size":           11,
    "axes.titlesize":      13,
    "axes.titleweight":    "bold",
    "axes.labelsize":      11,
    "axes.spines.top":     False,
    "axes.spines.right":   False,
    "xtick.labelsize":     10,
    "ytick.labelsize":     10,
    "legend.fontsize":     10,
    "legend.frameon":      False,
    "axes.grid":           True,
    "grid.alpha":          0.25,
    "grid.linestyle":      "--",
})

# A muted, colorblind-safe palette consistent across all figures.
PALETTE = {
    "elite":      "#2A7F62",  # deep green
    "proactive":  "#5BA37A",  # soft green
    "basic":      "#9CA3AF",  # neutral gray
    "at_risk":    "#E1A95F",  # warm amber
    "critical":   "#C0504D",  # dark red
    "primary":    "#3B6FB6",  # steady blue (most bars)
    "accent":     "#7B5EA7",  # deep purple (highlight)
    "muted":      "#B7B7B7",  # subdued gray (long-tail)
}

NOT_ASSESSED = "Not assessed"
TIER_ORDER = ["Elite", "Proactive", "Basic", "At Risk", "Critical"]
TIER_COLORS = [
    PALETTE["elite"], PALETTE["proactive"], PALETTE["basic"],
    PALETTE["at_risk"], PALETTE["critical"],
]


def connect_db() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)


def load_scored() -> pd.DataFrame:
    """Scored domains only. Domains that returned no HTTP response are left out."""
    df = pd.read_csv(SCORED_CSV)
    df = df[df["tier"] != NOT_ASSESSED].copy()
    # Stable categorical order for tier-based plots.
    df["tier"] = pd.Categorical(df["tier"], categories=TIER_ORDER, ordered=True)
    return df


def count_not_assessed() -> int:
    return int((pd.read_csv(SCORED_CSV, usecols=["tier"])["tier"] == NOT_ASSESSED).sum())


def save_figure(fig: plt.Figure, name: str, data: Optional[pd.DataFrame] = None) -> None:
    """
    Save the figure as both PNG (dissertation submission) and PDF (vector,
    print-grade) under analysis/figures/. If `data` is supplied, also write a
    companion CSV under analysis/tables/ so every figure is traceable to the
    exact numbers behind it.
    """
    png = os.path.join(FIG_DIR, f"{name}.png")
    pdf = os.path.join(FIG_DIR, f"{name}.pdf")
    fig.savefig(png)
    fig.savefig(pdf)
    plt.close(fig)
    if data is not None:
        csv = os.path.join(TBL_DIR, f"{name}.csv")
        data.to_csv(csv, index=False)
        print(f"  [OK] {name}.png + .pdf + companion CSV")
    else:
        print(f"  [OK] {name}.png + .pdf")


def fmt_pct(x: float, total: float) -> str:
    return f"{100.0 * x / total:.1f}%" if total else "0.0%"
