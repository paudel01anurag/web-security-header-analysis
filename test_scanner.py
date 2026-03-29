import aiohttp
import asyncio
import pandas as pd
from tqdm import tqdm
import os

# The 10 Research Headers (The "Security Decathlon")
SECURITY_HEADERS = [
    'Content-Security-Policy', 'Strict-Transport-Security', 
    'X-Frame-Options', 'X-Content-Type-Options', 
    'Referrer-Policy', 'Permissions-Policy', 
    'Cross-Origin-Resource-Policy', 'Cross-Origin-Embedder-Policy', 
    'Cross-Origin-Opener-Policy', 'Cache-Control'
]

async def scan_one(session, rank, domain):
    url = f"https://{domain}"
    try:
        # 10s timeout keeps the pilot run moving fast
        async with session.get(url, timeout=10, ssl=False) as response:
            h = response.headers
            res = {"rank": rank, "domain": domain, "status": response.status}
            # Check for the 10 headers
            for header in SECURITY_HEADERS:
                # Store "Present" or "Missing" for your scoring model
                res[header] = "Present" if header in h else "Missing"
            return res
    except Exception:
        return {"rank": rank, "domain": domain, "status": "Offline", "error": "Connection Failed"}

async def main():
    # Loading the Tranco slice 
    input_path = "data/tranco_500k_600k.csv"
    if not os.path.exists(input_path):
        print(f"Error: {input_path} not found. Did you run download_tranco.py?")
        return

    df = pd.read_csv(input_path)
    # Take the first 100 for this Pilot Study
    test_list = df.head(100).to_dict('records')
    
    print(f"--- Starting Pilot Scan: 100 Mid-Tier Domains ---")
    print(f"Targeting ranks {test_list[0]['rank']} to {test_list[-1]['rank']}")
    
    results = []
    # Concurrency limit of 25 to keep your WSL stable
    conn = aiohttp.TCPConnector(limit=25) 
    
    async with aiohttp.ClientSession(connector=conn) as session:
        tasks = [scan_one(session, r['rank'], r['domain']) for r in test_list]
        
        # The Progress Bar (tqdm)
        for task in tqdm(asyncio.as_completed(tasks), total=len(tasks), desc="Scanning"):
            results.append(await task)

    # Save to the results folder
    os.makedirs("results", exist_ok=True)
    output_path = "results/pilot_results.csv"
    pd.DataFrame(results).to_csv(output_path, index=False)
    
    print(f"\n[★] Pilot Scan Complete!")
    print(f"[i] View the 'Security Report Card' at: {output_path}")

if __name__ == "__main__":
    asyncio.run(main())