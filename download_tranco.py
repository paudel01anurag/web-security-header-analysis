"""
download_tranco.py
------------------
Downloads the Tranco top-1M domain list and slices ranks 500,000 to 600,000.
Output: data/tranco_500k_600k.csv
"""

import os
import zipfile
import urllib.request
import pandas as pd

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
ZIP_PATH   = "data/tranco_top1m.zip"
CSV_PATH   = "data/top-1m.csv"
OUTPUT     = "data/tranco_500k_600k.csv"

RANK_START = 500_000
RANK_END   = 600_000


def download():
    os.makedirs("data", exist_ok=True)

    if os.path.exists(OUTPUT):
        print(f"[✓] Sliced list already exists at {OUTPUT}. Skipping download.")
        return

    print("[→] Downloading Tranco top-1M list (~10MB)...")
    urllib.request.urlretrieve(TRANCO_URL, ZIP_PATH)
    print("[✓] Download complete.")

    print("[→] Extracting zip...")
    with zipfile.ZipFile(ZIP_PATH, "r") as z:
        z.extractall("data/")
    print("[✓] Extracted.")

    print(f"[→] Slicing ranks {RANK_START:,} to {RANK_END:,}...")
    df = pd.read_csv(CSV_PATH, header=None, names=["rank", "domain"])
    sliced = df[(df["rank"] >= RANK_START) & (df["rank"] <= RANK_END)]
    sliced.to_csv(OUTPUT, index=False)

    print(f"[✓] Saved {len(sliced):,} domains to {OUTPUT}")

    # Clean up large files
    os.remove(ZIP_PATH)
    os.remove(CSV_PATH)
    print("[✓] Cleaned up temporary files.")


if __name__ == "__main__":
    download()
