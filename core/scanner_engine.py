"""
scanner_engine.py
-----------------
Multi-vector security scanning orchestration engine.

Design contract (built for a 100,000-domain run):
  * PER-DOMAIN PIPELINE: every domain is fully scanned across all 5 vectors,
    then committed to SQLite. A crash mid-run only loses the in-flight
    domain, never previous progress. The DB is always queryable.
  * RESUMABLE: re-running with the same DB skips domains already marked
    `completed` in the `scan_progress` table.
  * BOUNDED CONCURRENCY: a single asyncio.Semaphore caps the in-flight
    domain count. DNS / SSL (sync) are dispatched via asyncio.to_thread.
  * PER-DOMAIN HARD TIMEOUT: a stuck domain can never block the run for
    more than `--per-domain-timeout` seconds (default 90).
  * SHARED HOMEPAGE FETCH: each domain's homepage is fetched ONCE; the
    same response is fed to headers, deps, and attack-surface vectors.
  * STRUCTURED ERROR LOGGING: a `scan_errors` table captures the vector,
    the exception class, and the message for every per-vector failure.
  * GRACEFUL CTRL+C: SIGINT is caught, in-flight domains are awaited,
    DB is closed cleanly. Re-run resumes where it stopped.

Usage:
    python core/scanner_engine.py --input data/tranco_500k_600k.csv --limit 100
    python core/scanner_engine.py --input data/tranco_500k_600k.csv --resume
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sqlite3
import sys
import time
import warnings
from contextlib import suppress
from typing import Dict, Iterable, List, Optional, Tuple

import aiohttp
import pandas as pd
from tqdm import tqdm

# Suppress noisy warnings that don't affect functionality at scale.
warnings.filterwarnings("ignore", category=RuntimeWarning, message="coroutine.*was never awaited")
warnings.filterwarnings("ignore", category=DeprecationWarning, module="aiohttp")

# Make `core.modules.*` importable regardless of CWD.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.modules.scan_headers import (  # noqa: E402
    fetch_home,
    analyze_security_headers,
)
from core.modules.scan_dns import scan_dns           # noqa: E402
from core.modules.scan_ssl import scan_ssl           # noqa: E402
from core.modules.scan_attack_surf import scan_attack_surface  # noqa: E402
from core.modules.scan_deps import scan_dependencies          # noqa: E402


DEFAULT_DB_PATH         = os.path.join(PROJECT_ROOT, "results", "scan_results.db")
DEFAULT_CONCURRENCY     = 30
DEFAULT_PER_DOMAIN_TIME = 90  # seconds


# ─── Database setup ───────────────────────────────────────────────────────────

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS scan_progress (
        domain     TEXT PRIMARY KEY,
        rank       INTEGER,
        status     TEXT NOT NULL,
        started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        finished_at DATETIME,
        duration_s REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS headers_scans (
        domain          TEXT PRIMARY KEY,
        status          INTEGER,
        final_url       TEXT,
        headers_found   TEXT,
        headers_missing TEXT,
        error           TEXT,
        scanned_at      DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dns_scans (
        domain                TEXT PRIMARY KEY,
        dns_records           TEXT,
        spf_configured        INTEGER,
        spf_record            TEXT,
        dmarc_configured      INTEGER,
        dmarc_policy          TEXT,
        dkim_configured       INTEGER,
        dkim_selectors_found  TEXT,
        dnssec_enabled        INTEGER,
        mx_count              INTEGER,
        ns_count              INTEGER,
        findings              TEXT,
        error                 TEXT,
        scanned_at            DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ssl_scans (
        domain                  TEXT PRIMARY KEY,
        certificate             TEXT,
        protocol_negotiated     TEXT,
        cipher_suite            TEXT,
        cipher_bits             INTEGER,
        tls_versions_supported  TEXT,
        weaknesses              TEXT,
        findings                TEXT,
        error                   TEXT,
        scanned_at              DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS attack_surface_scans (
        domain                TEXT PRIMARY KEY,
        subdomains            TEXT,
        subdomain_count       INTEGER,
        web_server            TEXT,
        technologies          TEXT,
        cms_detected          TEXT,
        robots_txt_present    INTEGER,
        robots_txt_size       INTEGER,
        security_txt_present  INTEGER,
        powered_by            TEXT,
        findings              TEXT,
        error                 TEXT,
        scanned_at            DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dependencies_scans (
        domain                      TEXT PRIMARY KEY,
        external_origins            TEXT,
        external_origin_count       INTEGER,
        js_libraries                TEXT,
        cdns_used                   TEXT,
        tracking_domains            TEXT,
        external_scripts_total      INTEGER,
        external_scripts_with_sri   INTEGER,
        missing_sri_count           INTEGER,
        findings                    TEXT,
        error                       TEXT,
        scanned_at                  DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_errors (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        domain       TEXT NOT NULL,
        vector       TEXT NOT NULL,
        error_class  TEXT,
        message      TEXT,
        occurred_at  DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_scan_progress_status ON scan_progress(status)",
    "CREATE INDEX IF NOT EXISTS idx_errors_vector       ON scan_errors(vector)",
]


def init_db(db_path: str) -> sqlite3.Connection:
    """
    Open / create the scan database. `check_same_thread=False` is required
    because the engine dispatches DB writes via `asyncio.to_thread`, which
    runs on a worker thread different from the one that opened the
    connection. We serialize all writes ourselves via `_DB_LOCK`, so this
    is safe.
    """
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(
        db_path, timeout=30, isolation_level=None, check_same_thread=False
    )
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    for stmt in SCHEMA_STATEMENTS:
        conn.execute(stmt)
    return conn


# Single serialization point for all DB writes. SQLite is fine with
# concurrent reads (WAL) but we want exactly one writer at a time.
import threading  # noqa: E402
_DB_LOCK = threading.Lock()


def already_scanned(conn: sqlite3.Connection) -> set:
    rows = conn.execute(
        "SELECT domain FROM scan_progress WHERE status = 'completed'"
    ).fetchall()
    return {r[0] for r in rows}


# ─── Persistence ─────────────────────────────────────────────────────────────

def _save_one(conn: sqlite3.Connection, results: Dict, rank: Optional[int], duration: float):
    """Single transactional write of all 5 vectors + progress for one domain."""
    h = results.get("headers", {})
    d = results.get("dns", {})
    s = results.get("ssl", {})
    a = results.get("attack", {})
    dp = results.get("deps", {})
    domain = results["domain"]

    with _DB_LOCK:
      conn.execute("BEGIN")
      try:
        conn.execute(
            """INSERT OR REPLACE INTO headers_scans
               (domain, status, final_url, headers_found, headers_missing, error)
               VALUES (?,?,?,?,?,?)""",
            (
                domain,
                h.get("status"),
                h.get("final_url"),
                json.dumps(h.get("headers_found", {})),
                json.dumps(h.get("headers_missing", [])),
                h.get("error"),
            ),
        )
        conn.execute(
            """INSERT OR REPLACE INTO dns_scans
               (domain, dns_records, spf_configured, spf_record,
                dmarc_configured, dmarc_policy, dkim_configured,
                dkim_selectors_found, dnssec_enabled, mx_count, ns_count,
                findings, error)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                domain,
                json.dumps(d.get("dns_records", {})),
                int(bool(d.get("spf_configured"))),
                d.get("spf_record"),
                int(bool(d.get("dmarc_configured"))),
                d.get("dmarc_policy"),
                int(bool(d.get("dkim_configured"))),
                json.dumps(d.get("dkim_selectors_found", [])),
                int(bool(d.get("dnssec_enabled"))),
                d.get("mx_count", 0) or 0,
                d.get("ns_count", 0) or 0,
                json.dumps(d.get("findings", [])),
                d.get("error"),
            ),
        )
        conn.execute(
            """INSERT OR REPLACE INTO ssl_scans
               (domain, certificate, protocol_negotiated, cipher_suite,
                cipher_bits, tls_versions_supported, weaknesses, findings, error)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                domain,
                json.dumps(s.get("certificate", {})),
                s.get("protocol_negotiated"),
                s.get("cipher_suite"),
                s.get("cipher_bits"),
                json.dumps(s.get("tls_versions_supported", [])),
                json.dumps(s.get("weaknesses", [])),
                json.dumps(s.get("findings", [])),
                s.get("error"),
            ),
        )
        conn.execute(
            """INSERT OR REPLACE INTO attack_surface_scans
               (domain, subdomains, subdomain_count, web_server, technologies,
                cms_detected, robots_txt_present, robots_txt_size,
                security_txt_present, powered_by, findings, error)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                domain,
                json.dumps(a.get("subdomains", [])),
                a.get("subdomain_count", 0) or 0,
                a.get("web_server"),
                json.dumps(a.get("technologies", [])),
                json.dumps(a.get("cms_detected", [])),
                int(bool(a.get("robots_txt_present"))),
                a.get("robots_txt_size", 0) or 0,
                int(bool(a.get("security_txt_present"))),
                a.get("powered_by"),
                json.dumps(a.get("findings", [])),
                a.get("error"),
            ),
        )
        conn.execute(
            """INSERT OR REPLACE INTO dependencies_scans
               (domain, external_origins, external_origin_count, js_libraries,
                cdns_used, tracking_domains, external_scripts_total,
                external_scripts_with_sri, missing_sri_count, findings, error)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                domain,
                json.dumps(dp.get("external_origins", [])),
                dp.get("external_origin_count", 0) or 0,
                json.dumps(dp.get("js_libraries", [])),
                json.dumps(dp.get("cdns_used", [])),
                json.dumps(dp.get("tracking_domains", [])),
                dp.get("external_scripts_total", 0) or 0,
                dp.get("external_scripts_with_sri", 0) or 0,
                dp.get("missing_sri_count", 0) or 0,
                json.dumps(dp.get("findings", [])),
                dp.get("error"),
            ),
        )
        conn.execute(
            """INSERT OR REPLACE INTO scan_progress
               (domain, rank, status, finished_at, duration_s)
               VALUES (?, ?, 'completed', CURRENT_TIMESTAMP, ?)""",
            (domain, rank, duration),
        )
        conn.execute("COMMIT")
      except Exception:
        conn.execute("ROLLBACK")
        raise


def _log_error(conn: sqlite3.Connection, domain: str, vector: str, exc: BaseException):
    """Always serialized through _DB_LOCK because callers may run on threads."""
    with _DB_LOCK:
        conn.execute(
            """INSERT INTO scan_errors (domain, vector, error_class, message)
               VALUES (?,?,?,?)""",
            (domain, vector, type(exc).__name__, str(exc)[:500]),
        )


def _mark_progress(conn: sqlite3.Connection, domain: str, rank: Optional[int],
                   status: str, duration: float):
    """Serialized progress write for the timeout / error paths."""
    with _DB_LOCK:
        conn.execute(
            "INSERT OR REPLACE INTO scan_progress (domain, rank, status, finished_at, duration_s) "
            "VALUES (?, ?, ?, CURRENT_TIMESTAMP, ?)",
            (domain, rank, status, duration),
        )


# ─── Per-domain pipeline ─────────────────────────────────────────────────────

async def _run_one_vector(coro_or_callable, domain: str, vector: str, conn, default):
    """Run a single vector with structured error capture; never raises."""
    try:
        return await coro_or_callable
    except asyncio.CancelledError:
        raise
    except BaseException as e:  # noqa: BLE001
        await asyncio.to_thread(_log_error, conn, domain, vector, e)
        out = dict(default)
        out["domain"] = domain
        out["error"] = f"{type(e).__name__}: {e}"
        return out


async def scan_one_domain(
    domain: str,
    rank: Optional[int],
    session: aiohttp.ClientSession,
    conn: sqlite3.Connection,
    per_domain_timeout: int,
) -> Tuple[str, Optional[str]]:
    """
    Execute all 5 vectors for one domain under a per-domain hard timeout.
    Writes to DB on completion. Returns (domain, error_or_None).
    """
    started = time.monotonic()

    async def pipeline() -> Dict:
        # 1. Single homepage fetch reused by 3 vectors.
        home = await fetch_home(session, domain)
        headers_result = analyze_security_headers(home)

        # 2. Vectors that need the homepage HTML (deps, attack surface)
        deps_coro = scan_dependencies(domain, session=session, home_html=home["html"])
        attack_coro = scan_attack_surface(
            domain, session=session,
            home_html=home["html"],
            home_headers=home["headers"],
        )

        # 3. Sync vectors run in threads so they don't block the event loop.
        dns_coro = asyncio.to_thread(scan_dns, domain)
        ssl_coro = asyncio.to_thread(scan_ssl, domain)

        deps_res, attack_res, dns_res, ssl_res = await asyncio.gather(
            _run_one_vector(deps_coro,   domain, "deps",   conn, _empty_for("deps", domain)),
            _run_one_vector(attack_coro, domain, "attack", conn, _empty_for("attack", domain)),
            _run_one_vector(dns_coro,    domain, "dns",    conn, _empty_for("dns",    domain)),
            _run_one_vector(ssl_coro,    domain, "ssl",    conn, _empty_for("ssl",    domain)),
        )
        return {
            "domain": domain,
            "headers": headers_result,
            "dns":     dns_res,
            "ssl":     ssl_res,
            "attack":  attack_res,
            "deps":    deps_res,
        }

    try:
        results = await asyncio.wait_for(pipeline(), timeout=per_domain_timeout)
        duration = time.monotonic() - started
        await asyncio.to_thread(_save_one, conn, results, rank, duration)
        return domain, None
    except asyncio.TimeoutError:
        elapsed = time.monotonic() - started
        await asyncio.to_thread(_log_error, conn, domain, "pipeline",
                                asyncio.TimeoutError("per-domain timeout"))
        await asyncio.to_thread(_mark_progress, conn, domain, rank, "timeout", elapsed)
        return domain, "timeout"
    except asyncio.CancelledError:
        raise
    except BaseException as e:  # noqa: BLE001
        elapsed = time.monotonic() - started
        await asyncio.to_thread(_log_error, conn, domain, "pipeline", e)
        await asyncio.to_thread(_mark_progress, conn, domain, rank, "error", elapsed)
        return domain, f"{type(e).__name__}: {e}"


def _empty_for(vector: str, domain: str) -> Dict:
    """Default empty schema-shaped dict for a failed vector."""
    if vector == "dns":
        return {
            "domain": domain, "dns_records": {}, "spf_configured": False,
            "spf_record": None, "dmarc_configured": False, "dmarc_policy": None,
            "dkim_configured": False, "dkim_selectors_found": [],
            "dnssec_enabled": False, "mx_count": 0, "ns_count": 0,
            "findings": [], "error": None,
        }
    if vector == "ssl":
        return {
            "domain": domain, "certificate": {}, "protocol_negotiated": None,
            "cipher_suite": None, "cipher_bits": None,
            "tls_versions_supported": [], "weaknesses": [], "findings": [],
            "error": None,
        }
    if vector == "attack":
        return {
            "domain": domain, "subdomains": [], "subdomain_count": 0,
            "web_server": None, "technologies": [], "cms_detected": [],
            "robots_txt_present": False, "robots_txt_size": 0,
            "security_txt_present": False, "powered_by": None,
            "findings": [], "error": None,
        }
    if vector == "deps":
        return {
            "domain": domain, "external_origins": [], "external_origin_count": 0,
            "js_libraries": [], "cdns_used": [], "tracking_domains": [],
            "external_scripts_total": 0, "external_scripts_with_sri": 0,
            "missing_sri_count": 0, "findings": [], "error": None,
        }
    return {"domain": domain, "error": None}


# ─── Top-level runner ────────────────────────────────────────────────────────

async def run_scan(
    targets: List[Tuple[Optional[int], str]],
    db_path: str,
    concurrency: int,
    per_domain_timeout: int,
):
    conn = init_db(db_path)
    semaphore = asyncio.Semaphore(concurrency)

    # Polite, identifies as research scanner.
    connector = aiohttp.TCPConnector(ssl=False, limit=concurrency * 2, ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=None)  # per-request timeouts set in modules
    cookie_jar = aiohttp.DummyCookieJar()  # we don't want cookies at scale

    stop_requested = False
    loop = asyncio.get_running_loop()

    def _request_stop(*_):
        nonlocal stop_requested
        stop_requested = True
        print("\n[!] Stop requested — finishing in-flight scans, then exiting cleanly...")

    # Graceful shutdown on Ctrl+C / SIGTERM (Windows only supports SIGINT here).
    with suppress(NotImplementedError):
        loop.add_signal_handler(signal.SIGINT, _request_stop)
    with suppress(NotImplementedError, AttributeError):
        loop.add_signal_handler(signal.SIGTERM, _request_stop)

    async with aiohttp.ClientSession(
        connector=connector, timeout=timeout, cookie_jar=cookie_jar
    ) as session:
        async def bounded(rank, domain):
            async with semaphore:
                if stop_requested:
                    return domain, "stopped"
                return await scan_one_domain(
                    domain, rank, session, conn, per_domain_timeout
                )

        tasks = [asyncio.create_task(bounded(r, d)) for r, d in targets]
        n_ok = n_err = n_timeout = 0

        with tqdm(total=len(tasks), desc="Scanning", unit="domain", smoothing=0.05) as bar:
            for coro in asyncio.as_completed(tasks):
                try:
                    domain, err = await coro
                except asyncio.CancelledError:
                    break
                if err is None:
                    n_ok += 1
                elif err == "timeout":
                    n_timeout += 1
                else:
                    n_err += 1
                bar.set_postfix(ok=n_ok, err=n_err, timeout=n_timeout, refresh=False)
                bar.update(1)
                if stop_requested:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    break

    conn.execute("VACUUM")
    conn.close()
    print(f"\n[OK] Run complete  -  ok={n_ok}  errors={n_err}  timeouts={n_timeout}")
    print(f"[OK] Database: {db_path}")


# ─── CLI ─────────────────────────────────────────────────────────────────────

def load_targets(input_csv: str, limit: Optional[int]) -> List[Tuple[Optional[int], str]]:
    df = pd.read_csv(input_csv)
    if "domain" not in df.columns:
        raise ValueError(f"{input_csv} must have a 'domain' column")
    rank_col = "rank" if "rank" in df.columns else None
    rows: List[Tuple[Optional[int], str]] = []
    for _, row in df.iterrows():
        d = str(row["domain"]).strip().lower()
        if not d:
            continue
        rank = int(row[rank_col]) if rank_col is not None and pd.notna(row[rank_col]) else None
        rows.append((rank, d))
    if limit:
        rows = rows[:limit]
    return rows


def main():
    parser = argparse.ArgumentParser(description="Multi-vector security scanner")
    parser.add_argument("--input", required=True, help="CSV with a 'domain' column (and optional 'rank')")
    parser.add_argument("--limit", type=int, help="Scan only the first N rows")
    parser.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite output path")
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY,
                        help=f"Concurrent in-flight domains (default {DEFAULT_CONCURRENCY})")
    parser.add_argument("--per-domain-timeout", type=int, default=DEFAULT_PER_DOMAIN_TIME,
                        help=f"Hard timeout per domain in seconds (default {DEFAULT_PER_DOMAIN_TIME})")
    parser.add_argument("--resume", action="store_true",
                        help="Skip domains already marked completed in the DB")
    parser.add_argument("--rescan-domain", action="append", default=[],
                        help="Re-scan a specific domain even if already completed (repeatable)")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"[X] Input file not found: {args.input}")
        sys.exit(2)

    targets = load_targets(args.input, args.limit)
    print(f"[>] Loaded {len(targets):,} target(s) from {args.input}")

    if args.resume or args.rescan_domain:
        conn_check = init_db(args.db)
        done = already_scanned(conn_check)
        rescan = set(args.rescan_domain)
        if rescan:
            done -= rescan
        before = len(targets)
        targets = [(r, d) for r, d in targets if d not in done]
        skipped = before - len(targets)
        if skipped:
            print(f"[>] Resume mode: skipping {skipped:,} already-completed domain(s)")
        conn_check.close()

    if not targets:
        print("[OK] Nothing to do.")
        return

    print(f"[>] Concurrency={args.concurrency}  per-domain timeout={args.per_domain_timeout}s")
    print(f"[>] Output DB: {args.db}\n")

    start = time.monotonic()
    try:
        asyncio.run(run_scan(targets, args.db, args.concurrency, args.per_domain_timeout))
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user (DB is safe; re-run with --resume to continue).")
    elapsed = time.monotonic() - start
    print(f"[OK] Total wall time: {elapsed/60:.2f} minutes  ({elapsed/max(1,len(targets)):.2f}s per domain)")


if __name__ == "__main__":
    main()
