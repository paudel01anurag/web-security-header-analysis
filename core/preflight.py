"""
preflight.py
------------
Pre-flight validation for the multi-vector scanner.

Run this BEFORE launching the 100k production scan. It exercises every
vector against a small set of known-good targets and reports a green/red
verdict per check. Exits non-zero if any critical check fails.

Targets chosen for diversity (each demonstrates a different expected outcome):
  * google.com         - well-configured site, should pass everything
  * github.com         - publishes security.txt, has DMARC, has DKIM
  * cloudflare.com     - perfect TLS, DNSSEC enabled, CDN in use
  * example.com        - minimal site, demonstrates "low signal" baseline
  * expired.badssl.com - SSL: expired-cert detection
  * self-signed.badssl.com - SSL: self-signed detection
  * nonexistent-xyz-abc-9999.invalid - DNS resolution failure handling

Usage:
    python core/preflight.py
    python core/preflight.py --json   # machine-readable output
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

import aiohttp

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.modules.scan_headers import fetch_home, analyze_security_headers   # noqa: E402
from core.modules.scan_dns import scan_dns                                   # noqa: E402
from core.modules.scan_ssl import scan_ssl                                   # noqa: E402
from core.modules.scan_attack_surf import scan_attack_surface                # noqa: E402
from core.modules.scan_deps import scan_dependencies                         # noqa: E402


# ANSI colors (degrade gracefully on non-TTY)
def _c(code: str) -> str:
    return code if sys.stdout.isatty() else ""

GREEN, RED, YELLOW, DIM, RESET = _c("\033[32m"), _c("\033[31m"), _c("\033[33m"), _c("\033[2m"), _c("\033[0m")


@dataclass
class Check:
    name: str
    passed: bool
    detail: str
    elapsed_s: float = 0.0
    critical: bool = True


@dataclass
class TargetReport:
    domain: str
    checks: List[Check] = field(default_factory=list)

    @property
    def all_critical_passed(self) -> bool:
        return all(c.passed for c in self.checks if c.critical)


# ─── Per-target check sets ────────────────────────────────────────────────────

async def check_headers(session: aiohttp.ClientSession, domain: str, expect_status_lt: int = 500) -> Check:
    t0 = time.monotonic()
    home = await fetch_home(session, domain)
    res = analyze_security_headers(home)
    elapsed = time.monotonic() - t0
    if res["error"]:
        return Check("headers/fetch", False, f"fetch error: {res['error']}", elapsed)
    status = res["status"] or 0
    if status >= expect_status_lt and status != 0:
        return Check("headers/fetch", False, f"unexpected HTTP status {status}", elapsed)
    found = len(res["headers_found"])
    detail = f"HTTP {status}, {found} security header(s) present"
    return Check("headers/fetch", True, detail, elapsed)


def check_dns(domain: str, expect_records: bool = True) -> Check:
    t0 = time.monotonic()
    res = scan_dns(domain)
    elapsed = time.monotonic() - t0
    if res["error"]:
        return Check("dns/lookup", not expect_records, f"error: {res['error']}", elapsed,
                     critical=expect_records)
    has_a = bool(res["dns_records"].get("A"))
    if expect_records and not has_a:
        return Check("dns/lookup", False, "no A record returned", elapsed)
    if not expect_records:
        # We expected this domain to fail to resolve.
        return Check("dns/lookup", not has_a, "domain unexpectedly resolves" if has_a else "correctly unresolvable", elapsed)
    detail = f"A={len(res['dns_records'].get('A', []))} MX={res['mx_count']} SPF={res['spf_configured']} DMARC={res['dmarc_configured']} DKIM={res['dkim_configured']} DNSSEC={res['dnssec_enabled']}"
    return Check("dns/lookup", True, detail, elapsed)


def check_ssl(domain: str, expect_valid: bool = True, expect_expired: bool = False, expect_self_signed: bool = False) -> Check:
    t0 = time.monotonic()
    res = scan_ssl(domain)
    elapsed = time.monotonic() - t0
    if res["error"]:
        if not expect_valid:
            return Check("ssl/handshake", True, f"as expected: {res['error']}", elapsed, critical=False)
        return Check("ssl/handshake", False, f"error: {res['error']}", elapsed)
    cert = res["certificate"]
    if expect_expired:
        return Check("ssl/handshake", cert["is_expired"], f"is_expired={cert['is_expired']}", elapsed)
    if expect_self_signed:
        return Check("ssl/handshake", cert["is_self_signed"], f"is_self_signed={cert['is_self_signed']}", elapsed)
    detail = f"{res['protocol_negotiated']} cn={cert['subject_cn']} expires_in={cert['days_until_expiry']}d"
    return Check("ssl/handshake", True, detail, elapsed)


async def check_attack_surface(session: aiohttp.ClientSession, domain: str) -> Check:
    t0 = time.monotonic()
    res = await scan_attack_surface(domain, session=session)
    elapsed = time.monotonic() - t0
    if res["error"]:
        return Check("attack/passive", False, f"error: {res['error']}", elapsed, critical=False)
    detail = f"subs={res['subdomain_count']} server={res['web_server']} robots={res['robots_txt_present']} security.txt={res['security_txt_present']}"
    return Check("attack/passive", True, detail, elapsed, critical=False)


async def check_deps(session: aiohttp.ClientSession, domain: str) -> Check:
    t0 = time.monotonic()
    res = await scan_dependencies(domain, session=session)
    elapsed = time.monotonic() - t0
    if res["error"]:
        return Check("deps/parse", False, f"error: {res['error']}", elapsed, critical=False)
    detail = f"origins={res['external_origin_count']} cdns={len(res['cdns_used'])} trackers={len(res['tracking_domains'])} libs={len(res['js_libraries'])}"
    return Check("deps/parse", True, detail, elapsed, critical=False)


# ─── Suite definition ─────────────────────────────────────────────────────────

async def run_suite(session: aiohttp.ClientSession) -> List[TargetReport]:
    reports: List[TargetReport] = []

    async def _add(domain: str, *checks: Check):
        report = TargetReport(domain=domain, checks=list(checks))
        reports.append(report)

    # 1. Well-configured site
    domain = "google.com"
    checks = await asyncio.gather(
        check_headers(session, domain),
        asyncio.to_thread(check_dns, domain, True),
        asyncio.to_thread(check_ssl, domain, True),
        check_attack_surface(session, domain),
        check_deps(session, domain),
    )
    await _add(domain, *checks)

    # 2. Publishes security.txt
    domain = "github.com"
    checks = await asyncio.gather(
        check_headers(session, domain),
        asyncio.to_thread(check_dns, domain, True),
        asyncio.to_thread(check_ssl, domain, True),
        check_attack_surface(session, domain),
        check_deps(session, domain),
    )
    await _add(domain, *checks)

    # 3. Cloudflare - DNSSEC + perfect TLS
    domain = "cloudflare.com"
    checks = await asyncio.gather(
        check_headers(session, domain),
        asyncio.to_thread(check_dns, domain, True),
        asyncio.to_thread(check_ssl, domain, True),
        check_attack_surface(session, domain),
        check_deps(session, domain),
    )
    await _add(domain, *checks)

    # 4. Minimal baseline
    domain = "example.com"
    checks = await asyncio.gather(
        check_headers(session, domain),
        asyncio.to_thread(check_dns, domain, True),
        asyncio.to_thread(check_ssl, domain, True),
    )
    await _add(domain, *checks)

    # 5. Expired cert detection
    domain = "expired.badssl.com"
    checks = [await asyncio.to_thread(check_ssl, domain, True, expect_expired=True)]
    await _add(domain, *checks)

    # 6. Self-signed cert detection
    domain = "self-signed.badssl.com"
    checks = [await asyncio.to_thread(check_ssl, domain, True, expect_self_signed=True)]
    await _add(domain, *checks)

    # 7. Unresolvable domain — every vector must fail gracefully (no crash)
    domain = "nonexistent-xyz-abc-9999.invalid"
    checks = await asyncio.gather(
        check_headers(session, domain, expect_status_lt=10_000),  # any response OK; no-crash is what we test
        asyncio.to_thread(check_dns, domain, expect_records=False),
        asyncio.to_thread(check_ssl, domain, expect_valid=False),
    )
    # For the unresolvable domain, the headers vector "passing" means
    # it returned a structured error rather than crashing. Convert here:
    fixed = []
    for c in checks:
        if c.name == "headers/fetch" and not c.passed and c.detail.startswith("fetch error"):
            fixed.append(Check(c.name, True, f"correctly returned error: {c.detail}", c.elapsed_s, critical=False))
        else:
            fixed.append(c)
    await _add(domain, *fixed)

    return reports


# ─── Reporting ───────────────────────────────────────────────────────────────

def print_report(reports: List[TargetReport]) -> int:
    total_checks = 0
    failed_critical = 0

    print(f"\n{'='*78}")
    print(f"  PRE-FLIGHT VALIDATION REPORT")
    print(f"{'='*78}")

    for r in reports:
        print(f"\n  {r.domain}")
        for c in r.checks:
            total_checks += 1
            mark = f"{GREEN}PASS{RESET}" if c.passed else f"{RED}FAIL{RESET}"
            crit = "" if c.critical else f" {DIM}(non-critical){RESET}"
            print(f"    [{mark}] {c.name:<22} {c.detail}  {DIM}({c.elapsed_s:.2f}s){RESET}{crit}")
            if not c.passed and c.critical:
                failed_critical += 1

    print(f"\n{'='*78}")
    if failed_critical == 0:
        print(f"  {GREEN}GREEN LIGHT{RESET}: {total_checks} checks across {len(reports)} targets, no critical failures.")
        print(f"  Safe to launch the production scan.")
        verdict = 0
    else:
        print(f"  {RED}RED LIGHT{RESET}: {failed_critical} critical check(s) failed out of {total_checks}.")
        print(f"  Fix the failures above before launching the 100k scan.")
        verdict = 1
    print(f"{'='*78}\n")
    return verdict


def report_to_json(reports: List[TargetReport]) -> str:
    out = []
    for r in reports:
        out.append({
            "domain": r.domain,
            "all_critical_passed": r.all_critical_passed,
            "checks": [
                {
                    "name": c.name,
                    "passed": c.passed,
                    "critical": c.critical,
                    "detail": c.detail,
                    "elapsed_s": c.elapsed_s,
                }
                for c in r.checks
            ],
        })
    return json.dumps(out, indent=2)


# ─── Entry ───────────────────────────────────────────────────────────────────

async def _main(as_json: bool):
    connector = aiohttp.TCPConnector(ssl=False, limit=10)
    timeout = aiohttp.ClientTimeout(total=20)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        reports = await run_suite(session)
    if as_json:
        print(report_to_json(reports))
        return 0 if all(r.all_critical_passed for r in reports) else 1
    return print_report(reports)


def main():
    parser = argparse.ArgumentParser(description="Pre-flight validation for the multi-vector scanner")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of human-readable")
    args = parser.parse_args()
    sys.exit(asyncio.run(_main(args.json)))


if __name__ == "__main__":
    main()
