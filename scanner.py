"""
scanner.py
----------
Asynchronously scans domains for HTTP security response headers.
Stores results in a SQLite database.

Usage:
    python src/scanner.py --input data/tranco_500k_600k.csv
    python src/scanner.py --input data/tranco_500k_600k.csv --limit 100
"""

import asyncio
import aiohttp
import sqlite3
import json
import argparse
import time
import pandas as pd
from tqdm import tqdm

# ── Configuration ──────────────────────────────────────────────────────────────

DB_PATH        = "results/scan_results.db"
CONCURRENCY    = 200    # simultaneous requests
TIMEOUT_SECS   = 10     # per-domain timeout
HEADERS_WANTED = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cache-control",
]

# ── Database setup ─────────────────────────────────────────────────────────────

def init_db(db_path: str):
    import os
    os.makedirs("results", exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            domain      TEXT NOT NULL,
            status_code INTEGER,
            final_url   TEXT,
            headers     TEXT,
            error       TEXT,
            scanned_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    return conn


def save_batch(conn: sqlite3.Connection, batch: list):
    conn.executemany(
        "INSERT INTO scans (domain, status_code, final_url, headers, error) VALUES (?,?,?,?,?)",
        [(r["domain"], r.get("status"), r.get("final_url"),
          json.dumps(r.get("headers")), r.get("error")) for r in batch]
    )
    conn.commit()

# ── Scanner ────────────────────────────────────────────────────────────────────

async def scan_domain(session: aiohttp.ClientSession, domain: str) -> dict:
    """
    Attempt HTTPS then HTTP connection to a domain.
    Returns a dict with domain, status code, headers found, and any error.
    """
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=TIMEOUT_SECS),
                allow_redirects=True,
                ssl=False,                          # don't fail on bad certs
                headers={"User-Agent": "Mozilla/5.0 (research-scanner/1.0)"}
            ) as resp:
                found = {h: resp.headers.get(h) for h in HEADERS_WANTED}
                return {
                    "domain":    domain,
                    "status":    resp.status,
                    "final_url": str(resp.url),
                    "headers":   found,
                    "error":     None,
                }
        except Exception as e:
            last_error = str(e)

    return {"domain": domain, "status": None, "final_url": None,
            "headers": None, "error": last_error}


async def run_scan(domains: list, db_path: str):
    conn      = init_db(db_path)
    semaphore = asyncio.Semaphore(CONCURRENCY)
    batch     = []
    BATCH_SIZE = 500

    async def bounded_scan(domain):
        async with semaphore:
            return await scan_domain(session, domain)

    connector = aiohttp.TCPConnector(limit=CONCURRENCY, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [bounded_scan(d) for d in domains]
        for coro in tqdm(asyncio.as_completed(tasks),
                         total=len(tasks), desc="Scanning"):
            result = await coro
            batch.append(result)
            if len(batch) >= BATCH_SIZE:
                save_batch(conn, batch)
                batch.clear()

        if batch:
            save_batch(conn, batch)

    conn.close()
    print(f"\n[✓] Scan complete. Results stored in {db_path}")

# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="HTTP security header scanner")
    parser.add_argument("--input",  required=True, help="Path to CSV with domain list")
    parser.add_argument("--limit",  type=int,      help="Scan only the first N domains")
    parser.add_argument("--db",     default=DB_PATH, help="SQLite output path")
    args = parser.parse_args()

    df      = pd.read_csv(args.input)
    domains = df["domain"].tolist()
    if args.limit:
        domains = domains[:args.limit]
        print(f"[→] Scanning first {args.limit:,} domains (test mode)")
    else:
        print(f"[→] Scanning all {len(domains):,} domains")

    start = time.time()
    asyncio.run(run_scan(domains, args.db))
    elapsed = time.time() - start
    print(f"[✓] Total time: {elapsed/60:.1f} minutes")


if __name__ == "__main__":
    main()
