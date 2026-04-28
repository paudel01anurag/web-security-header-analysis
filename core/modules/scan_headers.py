"""
scan_headers.py
---------------
HTTP security-response-header analyzer.

Two responsibilities:
  1. `fetch_home`  - perform ONE HTTP GET against a domain (https first,
                     then http fallback). Returns status, final URL, response
                     headers, and HTML body.  This is the single shared HTTP
                     fetch the engine reuses for the headers, deps, and
                     attack-surface vectors.
  2. `analyze_security_headers` - pure function that classifies which of
                     the tracked security headers were present / missing.

Returned schema for `scan_headers` (stable contract):
    {
        "domain": str,
        "status": int | None,
        "final_url": str | None,
        "headers_found": {header_name: value, ...},
        "headers_missing": [header_name, ...],
        "error": str | None,
    }
"""

from __future__ import annotations

import asyncio
from typing import Dict, List, Optional, Tuple

import aiohttp


SECURITY_HEADERS = {
    "Content-Security-Policy":       "XSS, injection",
    "Strict-Transport-Security":     "MITM, protocol downgrade",
    "X-Frame-Options":               "Clickjacking",
    "X-Content-Type-Options":        "MIME sniffing",
    "Referrer-Policy":               "Information disclosure",
    "Permissions-Policy":            "Feature abuse",
    "Cross-Origin-Resource-Policy":  "Cross-origin data theft",
    "Cross-Origin-Embedder-Policy":  "Cross-origin information leaks",
    "Cross-Origin-Opener-Policy":    "Cross-origin window attacks",
    "Cache-Control":                 "Sensitive data caching",
}

DEFAULT_TIMEOUT = 10
USER_AGENT = "Mozilla/5.0 (research-scanner/1.0; +academic study; passive scan)"


async def fetch_home(
    session: aiohttp.ClientSession,
    domain: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict:
    """
    Fetch the homepage of `domain`. Tries HTTPS first, then HTTP. Returns a
    dict with status, final URL, full response headers, and HTML body.
    Never raises - on total failure, returns a dict with `error` set and
    other fields None / empty so the rest of the pipeline can continue.
    """
    last_err: Optional[str] = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=timeout),
                allow_redirects=True,
                ssl=False,
                headers={"User-Agent": USER_AGENT},
            ) as resp:
                # Cap body read so a single huge response can't OOM us at scale.
                body_bytes = await resp.content.read(2_000_000)
                try:
                    html = body_bytes.decode(resp.charset or "utf-8", errors="ignore")
                except (LookupError, UnicodeDecodeError):
                    html = body_bytes.decode("utf-8", errors="ignore")
                return {
                    "domain":    domain,
                    "status":    resp.status,
                    "final_url": str(resp.url),
                    "headers":   dict(resp.headers),
                    "html":      html,
                    "error":     None,
                }
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            last_err = f"{type(e).__name__}: {e}"
        except Exception as e:  # noqa: BLE001
            last_err = f"{type(e).__name__}: {e}"

    return {
        "domain":    domain,
        "status":    None,
        "final_url": None,
        "headers":   {},
        "html":      "",
        "error":     last_err or "Unknown fetch error",
    }


def analyze_security_headers(home: Dict) -> Dict:
    """
    Pure analyzer. Given a `home` dict from `fetch_home`, classify which
    SECURITY_HEADERS are present vs. missing. Header lookup is
    case-insensitive (aiohttp's CIMultiDict already provides this when
    available; we fall back to a manual scan for plain dicts).
    """
    raw = home.get("headers") or {}

    # Build a case-insensitive lookup once.
    if hasattr(raw, "get") and not isinstance(raw, dict):
        # CIMultiDict (already case-insensitive)
        ci = raw
    else:
        ci = {k.lower(): v for k, v in raw.items()}

    def _get(name: str) -> Optional[str]:
        if isinstance(ci, dict):
            return ci.get(name.lower())
        return ci.get(name)

    headers_found: Dict[str, str] = {}
    for header_name in SECURITY_HEADERS:
        val = _get(header_name)
        if val:
            headers_found[header_name] = val

    headers_missing = [h for h in SECURITY_HEADERS if h not in headers_found]

    return {
        "domain":          home.get("domain"),
        "status":          home.get("status"),
        "final_url":       home.get("final_url"),
        "headers_found":   headers_found,
        "headers_missing": headers_missing,
        "error":           home.get("error"),
    }


async def scan_headers(
    domain: str,
    session: Optional[aiohttp.ClientSession] = None,
) -> Dict:
    """
    Standalone convenience function: fetch + analyze in one call.
    The engine prefers to call `fetch_home` once per domain and feed the
    result into `analyze_security_headers` directly so other vectors can
    share the same HTML body.
    """
    own_session = False
    if session is None:
        connector = aiohttp.TCPConnector(ssl=False, limit=10)
        session = aiohttp.ClientSession(connector=connector)
        own_session = True
    try:
        home = await fetch_home(session, domain)
        return analyze_security_headers(home)
    finally:
        if own_session:
            await session.close()


async def scan_headers_batch(
    domains: List[str], concurrency: int = 50
) -> List[Dict]:
    """Concurrent batch helper retained for standalone use and tests."""
    semaphore = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(ssl=False, limit=concurrency)

    async def bounded(session, d):
        async with semaphore:
            home = await fetch_home(session, d)
            return analyze_security_headers(home)

    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [bounded(session, d) for d in domains]
        return await asyncio.gather(*tasks, return_exceptions=False)
