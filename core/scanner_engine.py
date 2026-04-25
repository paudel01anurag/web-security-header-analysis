"""
scanner_engine.py
-----------------
Multi-vector security scanning orchestration engine.
Coordinates scanning of: Headers, DNS, SSL/TLS, Attack Surface, and Dependencies.
Stores results in separate SQLite tables per vector.

Usage:
    python core/scanner_engine.py --input data/tranco_500k_600k.csv
    python core/scanner_engine.py --input data/tranco_500k_600k.csv --limit 100
"""

import sqlite3
import json
import argparse
import time
import pandas as pd
import os
import sys
from tqdm import tqdm

# Get project root and add modules to import path
PROJECT_ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, PROJECT_ROOT)

from core.modules.scan_headers import scan_headers_batch
from core.modules.scan_dns import scan_dns_batch
from core.modules.scan_ssl import scan_ssl_batch
from core.modules.scan_attack_surf import scan_attack_surface_batch
from core.modules.scan_deps import scan_dependencies_batch

# ── Configuration ──────────────────────────────────────────────────────────────

DB_PATH = os.path.join(PROJECT_ROOT, "results", "scan_results.db")

# ── Database setup ─────────────────────────────────────────────────────────────

def init_db(db_path: str):
    """Initialize database with separate tables for each scanning vector."""
    results_dir = os.path.dirname(db_path)
    os.makedirs(results_dir, exist_ok=True)
    
    conn = sqlite3.connect(db_path)
    
    # Headers scan table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS headers_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            domain          TEXT NOT NULL UNIQUE,
            status          INTEGER,
            final_url       TEXT,
            headers_found   TEXT,
            headers_missing TEXT,
            error           TEXT,
            scanned_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # DNS scan table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dns_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            domain          TEXT NOT NULL UNIQUE,
            dns_records     TEXT,
            spf_configured  BOOLEAN,
            dkim_configured BOOLEAN,
            dmarc_configured BOOLEAN,
            dnssec_enabled  BOOLEAN,
            findings        TEXT,
            error           TEXT,
            scanned_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # SSL scan table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ssl_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            domain          TEXT NOT NULL UNIQUE,
            certificate     TEXT,
            tls_versions    TEXT,
            weaknesses      TEXT,
            findings        TEXT,
            error           TEXT,
            scanned_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Attack surface scan table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attack_surface_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            domain          TEXT NOT NULL UNIQUE,
            open_ports      TEXT,
            web_server      TEXT,
            technologies    TEXT,
            cms_detected    TEXT,
            exposed_endpoints TEXT,
            findings        TEXT,
            error           TEXT,
            scanned_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Dependencies scan table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dependencies_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            domain          TEXT NOT NULL UNIQUE,
            external_services TEXT,
            js_libraries    TEXT,
            cdns_used       TEXT,
            tracking_domains TEXT,
            missing_sri     TEXT,
            findings        TEXT,
            error           TEXT,
            scanned_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    conn.commit()
    return conn


def save_headers_batch(conn: sqlite3.Connection, batch: list):
    """Save headers scan results."""
    for result in batch:
        conn.execute("""
            INSERT OR REPLACE INTO headers_scans
            (domain, status, final_url, headers_found, headers_missing, error)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            result["domain"],
            result.get("status"),
            result.get("final_url"),
            json.dumps(result.get("headers_found", {})),
            json.dumps(result.get("headers_missing", [])),
            result.get("error")
        ))
    conn.commit()


def save_dns_batch(conn: sqlite3.Connection, batch: list):
    """Save DNS scan results."""
    for result in batch:
        conn.execute("""
            INSERT OR REPLACE INTO dns_scans
            (domain, dns_records, spf_configured, dkim_configured, dmarc_configured, dnssec_enabled, findings, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            result["domain"],
            json.dumps(result.get("dns_records", {})),
            result.get("spf_configured", False),
            result.get("dkim_configured", False),
            result.get("dmarc_configured", False),
            result.get("dnssec_enabled", False),
            json.dumps(result.get("findings", [])),
            result.get("error")
        ))
    conn.commit()


def save_ssl_batch(conn: sqlite3.Connection, batch: list):
    """Save SSL scan results."""
    for result in batch:
        conn.execute("""
            INSERT OR REPLACE INTO ssl_scans
            (domain, certificate, tls_versions, weaknesses, findings, error)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            result["domain"],
            json.dumps(result.get("certificate", {})),
            json.dumps(result.get("tls_versions", [])),
            json.dumps(result.get("weaknesses", [])),
            json.dumps(result.get("findings", [])),
            result.get("error")
        ))
    conn.commit()


def save_attack_surface_batch(conn: sqlite3.Connection, batch: list):
    """Save attack surface scan results."""
    for result in batch:
        conn.execute("""
            INSERT OR REPLACE INTO attack_surface_scans
            (domain, open_ports, web_server, technologies, cms_detected, exposed_endpoints, findings, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            result["domain"],
            json.dumps(result.get("open_ports", [])),
            result.get("web_server", "Unknown"),
            json.dumps(result.get("technologies", [])),
            json.dumps(result.get("cms_detected", [])),
            json.dumps(result.get("exposed_endpoints", [])),
            json.dumps(result.get("findings", [])),
            result.get("error")
        ))
    conn.commit()


def save_dependencies_batch(conn: sqlite3.Connection, batch: list):
    """Save dependencies scan results."""
    for result in batch:
        conn.execute("""
            INSERT OR REPLACE INTO dependencies_scans
            (domain, external_services, js_libraries, cdns_used, tracking_domains, missing_sri, findings, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            result["domain"],
            json.dumps(result.get("external_services", {})),
            json.dumps(result.get("js_libraries", [])),
            json.dumps(result.get("cdns_used", [])),
            json.dumps(result.get("tracking_domains", [])),
            json.dumps(result.get("missing_sri", [])),
            json.dumps(result.get("findings", [])),
            result.get("error")
        ))
    conn.commit()


def run_multi_vector_scan(domains: list, db_path: str):
    """
    Orchestrate multi-vector security scanning.
    Runs each scanning vector across all domains before proceeding to next vector.
    """
    
    conn = init_db(db_path)
    print("\n" + "="*70)
    print("  MULTI-VECTOR SECURITY SCANNING ENGINE")
    print("="*70)
    
    # Vector 1: HEADERS
    print(f"\n[1/5] HEADERS SCANNING ({len(domains)} domains)...")
    headers_results = scan_headers_batch(domains)
    save_headers_batch(conn, headers_results)
    print(f"  ✓ {len(headers_results)} domains scanned")
    
    # Vector 2: DNS
    print(f"\n[2/5] DNS SECURITY SCANNING ({len(domains)} domains)...")
    dns_results = scan_dns_batch(domains)
    save_dns_batch(conn, dns_results)
    print(f"  ✓ {len(dns_results)} domains scanned")
    
    # Vector 3: SSL/TLS
    print(f"\n[3/5] SSL/TLS SCANNING ({len(domains)} domains)...")
    ssl_results = scan_ssl_batch(domains)
    save_ssl_batch(conn, ssl_results)
    print(f"  ✓ {len(ssl_results)} domains scanned")
    
    # Vector 4: ATTACK SURFACE
    print(f"\n[4/5] ATTACK SURFACE SCANNING ({len(domains)} domains)...")
    attack_results = scan_attack_surface_batch(domains)
    save_attack_surface_batch(conn, attack_results)
    print(f"  ✓ {len(attack_results)} domains scanned")
    
    # Vector 5: DEPENDENCIES
    print(f"\n[5/5] DEPENDENCY SCANNING ({len(domains)} domains)...")
    deps_results = scan_dependencies_batch(domains)
    save_dependencies_batch(conn, deps_results)
    print(f"  ✓ {len(deps_results)} domains scanned")
    
    conn.close()
    print(f"\n[✓] All scans complete. Results stored in {db_path}")
    print("\nDatabase tables created:")
    print("  • headers_scans")
    print("  • dns_scans")
    print("  • ssl_scans")
    print("  • attack_surface_scans")
    print("  • dependencies_scans")

# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Multi-vector security scanner")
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
    run_multi_vector_scan(domains, args.db)
    elapsed = time.time() - start
    print(f"\n[✓] Total time: {elapsed/60:.1f} minutes")


if __name__ == "__main__":
    main()
