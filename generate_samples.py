import pandas as pd
import json
import os

# --- CONFIGURATION ---
# Path to your pilot results
INPUT_FILE = 'pilot/pilot_results.csv' 
OUTPUT_FOLDER = 'output'
SAMPLE_SIZE = 35 # Right in the middle of 20-40

def run_export():
    # 1. Load the data
    if not os.path.exists(INPUT_FILE):
        print(f"❌ Error: Cannot find {INPUT_FILE}. Check your folder path!")
        return

    df = pd.read_csv(INPUT_FILE)
    df = df.fillna("") 

    # 2. Filter for live sites (Status 200)
    # Note: Using .astype(str) ensures we match '200' correctly even if read as int
    live_sites = df[df['status'].astype(str) == '200']

    # 3. Take the random sample
    sample = live_sites.sample(n=min(SAMPLE_SIZE, len(live_sites)))

    # 4. Create output directory at root
    os.makedirs(OUTPUT_FOLDER, exist_ok=True)

    # 5. Generate individual JSON files
    for _, row in sample.iterrows():
        rank = int(row['rank'])
        # Convert row to dictionary for JSON compatibility
        data = row.to_dict()
        
        file_path = os.path.join(OUTPUT_FOLDER, f"{rank}.json")
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=4)

    print(f"✅ Successfully created {len(sample)} files in /{OUTPUT_FOLDER}/")

if __name__ == "__main__":
    run_export()