import os
import zipfile
import urllib.request
import pandas as pd

# --- Configuration for your Master's Project ---
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
DATA_DIR = "data"
ZIP_PATH = os.path.join(DATA_DIR, "tranco_top1m.zip")
OUTPUT_CSV = os.path.join(DATA_DIR, "tranco_500k_600k.csv")

# Target range: Mid-tier domains 
RANK_START = 500_000
RANK_END = 600_000

def download_and_slice():
    # 1. Ensure the data directory exists
    if not os.path.exists(DATA_DIR):
        os.makedirs(DATA_DIR)
        print(f"[✓] Created directory: {DATA_DIR}")

    # 2. Download the full 1M list zip
    print(f"[→] Downloading Tranco top-1M list (~10MB)...")
    urllib.request.urlretrieve(TRANCO_URL, ZIP_PATH)
    print("[✓] Download complete.")

    # 3. Extract the zip file safely
    print("[→] Extracting zip...")
    with zipfile.ZipFile(ZIP_PATH, "r") as z:
        # Get the first filename inside the zip (usually 'top-1m.csv')
        internal_filename = z.namelist()[0]
        z.extractall(DATA_DIR)
        extracted_path = os.path.join(DATA_DIR, internal_filename)
    print(f"[✓] Extracted to: {extracted_path}")

    # 4. Read the full list and slice the specific 100k range
    print(f"[→] Slicing ranks {RANK_START:,} to {RANK_END:,}...")
    
    # Tranco CSVs are rank,domain (no headers)
    df = pd.read_csv(extracted_path, header=None, names=["rank", "domain"])
    
    # Filter for your research segment
    sliced_df = df[(df["rank"] >= RANK_START) & (df["rank"] <= RANK_END)]
    
    # 5. Save the final research dataset
    sliced_df.to_csv(OUTPUT_CSV, index=False)
    print(f"[★] SUCCESS: Saved {len(sliced_df):,} domains to {OUTPUT_CSV}")

    # 6. Cleanup large temporary files to save space in WSL
    os.remove(ZIP_PATH)
    os.remove(extracted_path)
    print("[✓] Cleaned up temporary files.")

if __name__ == "__main__":
    try:
        download_and_slice()
    except Exception as e:
        print(f"[X] ERROR: {e}")