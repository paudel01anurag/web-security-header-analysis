"""
export_json.py
--------------
Export per-domain JSON files from the multi-vector SQLite database.

Produces one JSON file per scanned domain at:
    output/full/<rank>_<domain>.json   (when rank is known)
    output/full/<domain>.json          (otherwise)

Each file contains the full multi-vector record assembled by joining all
five `*_scans` tables on `domain`. Fields stored as JSON in SQLite
(`headers_found`, `dns_records`, etc.) are deserialized so the exported
JSON is human-readable and presentation-ready.

Usage:
    # Export every completed domain
    python core/export_json.py

    # Export a small sample (e.g. for the pilot deliverable)
    python core/export_json.py --sample 25

    # Export specific domain(s)
    python core/export_json.py --domain google.com --domain github.com

    # Custom DB / output dir
    python core/export_json.py --db results/scan_results.db --out output/full
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from typing import Any, Dict, List, Optional


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(PROJECT_ROOT, "results", "scan_results.db")
DEFAULT_OUT = os.path.join(PROJECT_ROOT, "output", "full")

# Columns whose values were json.dumps()'d on the way in.
JSON_COLUMNS = {
    "headers_scans":         {"headers_found", "headers_missing"},
    "dns_scans":             {"dns_records", "dkim_selectors_found", "findings"},
    "ssl_scans":             {"certificate", "tls_versions_supported", "weaknesses", "findings"},
    "attack_surface_scans":  {"subdomains", "technologies", "cms_detected", "findings"},
    "dependencies_scans":    {"external_origins", "js_libraries", "cdns_used",
                              "tracking_domains", "findings"},
}


def _safe_json_load(value: Any) -> Any:
    if value is None or value == "":
        return None
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value


def _row_to_dict(cursor: sqlite3.Cursor, row, table: str) -> Dict[str, Any]:
    cols = [d[0] for d in cursor.description]
    out: Dict[str, Any] = {}
    json_cols = JSON_COLUMNS.get(table, set())
    for col, val in zip(cols, row):
        out[col] = _safe_json_load(val) if col in json_cols else val
    return out


def _slugify(name: str) -> str:
    """Make a filesystem-safe filename from a domain."""
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", name)[:120]


def fetch_record(conn: sqlite3.Connection, domain: str) -> Optional[Dict[str, Any]]:
    """Build a unified multi-vector record for one domain."""
    progress = conn.execute(
        "SELECT domain, rank, status, started_at, finished_at, duration_s "
        "FROM scan_progress WHERE domain = ?",
        (domain,),
    ).fetchone()
    if progress is None:
        return None

    cur = conn.cursor()
    record: Dict[str, Any] = {
        "domain": progress[0],
        "rank": progress[1],
        "scan_status": progress[2],
        "started_at": progress[3],
        "finished_at": progress[4],
        "duration_s": progress[5],
    }

    for table, key in [
        ("headers_scans",        "headers_scan"),
        ("dns_scans",            "dns_scan"),
        ("ssl_scans",            "ssl_scan"),
        ("attack_surface_scans", "attack_surface_scan"),
        ("dependencies_scans",   "dependencies_scan"),
    ]:
        cur.execute(f"SELECT * FROM {table} WHERE domain = ?", (domain,))
        row = cur.fetchone()
        if row is None:
            record[key] = None
            continue
        data = _row_to_dict(cur, row, table)
        # `domain` is redundant inside the nested object.
        data.pop("domain", None)
        record[key] = data

    # Errors logged for this domain (may be empty)
    cur.execute(
        "SELECT vector, error_class, message, occurred_at "
        "FROM scan_errors WHERE domain = ? ORDER BY occurred_at",
        (domain,),
    )
    errs = []
    for vector, error_class, message, occurred_at in cur.fetchall():
        errs.append({
            "vector": vector,
            "error_class": error_class,
            "message": message,
            "occurred_at": occurred_at,
        })
    record["errors_logged"] = errs

    return record


def list_completed_domains(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT domain, rank FROM scan_progress "
        "WHERE status = 'completed' ORDER BY rank ASC NULLS LAST, domain ASC"
    ).fetchall()
    return [{"domain": d, "rank": r} for d, r in rows]


def write_json(record: Dict[str, Any], out_dir: str) -> str:
    rank = record.get("rank")
    domain = record["domain"]
    base = f"{rank}_{_slugify(domain)}" if rank is not None else _slugify(domain)
    path = os.path.join(out_dir, f"{base}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, sort_keys=False, default=str)
    return path


def main():
    parser = argparse.ArgumentParser(description="Export per-domain JSON from the scan DB")
    parser.add_argument("--db", default=DEFAULT_DB, help="Path to SQLite DB")
    parser.add_argument("--out", default=DEFAULT_OUT, help="Output directory")
    parser.add_argument("--sample", type=int, help="Export only the first N completed domains")
    parser.add_argument("--domain", action="append", default=[], help="Specific domain(s) to export (repeatable)")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-file output")
    args = parser.parse_args()

    if not os.path.exists(args.db):
        print(f"[X] Database not found: {args.db}")
        sys.exit(2)

    os.makedirs(args.out, exist_ok=True)
    conn = sqlite3.connect(args.db)

    if args.domain:
        targets = args.domain
    else:
        completed = list_completed_domains(conn)
        if args.sample:
            completed = completed[: args.sample]
        targets = [c["domain"] for c in completed]

    if not targets:
        print("[!] No completed domains found in DB.")
        conn.close()
        return

    written = 0
    skipped = 0
    for domain in targets:
        record = fetch_record(conn, domain)
        if record is None:
            skipped += 1
            if not args.quiet:
                print(f"  [skip] {domain}: no scan_progress row")
            continue
        path = write_json(record, args.out)
        written += 1
        if not args.quiet:
            print(f"  [ok]   {os.path.relpath(path, PROJECT_ROOT)}")

    conn.close()
    print(f"\n[OK] Wrote {written} JSON file(s) to {args.out}  (skipped: {skipped})")


if __name__ == "__main__":
    main()
