"""
scan_headers.py
---------------
Scans HTTP security response headers on target domain.

Returns:
    dict: {
        "domain": str,
        "status": int,
        "final_url": str,
        "headers_found": dict (header_name: value),
        "headers_missing": list,
        "error": str or None
    }
"""

import asyncio
import aiohttp
from typing import Dict, List, Optional


SECURITY_HEADERS = {
    "Content-Security-Policy": "XSS, injection attacks",
    "Strict-Transport-Security": "MITM, protocol downgrade",
    "X-Frame-Options": "Clickjacking",
    "X-Content-Type-Options": "MIME sniffing",
    "Referrer-Policy": "Information disclosure",
    "Permissions-Policy": "Feature abuse",
    "Cross-Origin-Resource-Policy": "Cross-origin data theft",
    "Cross-Origin-Embedder-Policy": "Cross-origin information leaks",
    "Cross-Origin-Opener-Policy": "Cross-origin window attacks",
    "Cache-Control": "Data exposure in cache",
}

TIMEOUT_SECS = 10


async def scan_headers(
    domain: str,
    session: Optional[aiohttp.ClientSession] = None
) -> Dict:
    """
    Scan a domain for HTTP security headers.
    
    Args:
        domain: Target domain (e.g., "example.com")
        session: Optional aiohttp session for reuse
        
    Returns:
        Dictionary with headers found, missing, status, and any errors.
    """
    
    should_close_session = False
    if session is None:
        connector = aiohttp.TCPConnector(ssl=False, limit=10)
        session = aiohttp.ClientSession(connector=connector)
        should_close_session = True
    
    try:
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}"
            try:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=TIMEOUT_SECS),
                    allow_redirects=True,
                    ssl=False,
                    headers={"User-Agent": "Mozilla/5.0 (research-scanner/1.0)"}
                ) as resp:
                    # Extract security headers
                    headers_found = {}
                    for header_name in SECURITY_HEADERS.keys():
                        value = resp.headers.get(header_name)
                        if value:
                            headers_found[header_name] = value
                    
                    # Determine which headers are missing
                    headers_missing = [
                        h for h in SECURITY_HEADERS.keys() if h not in headers_found
                    ]
                    
                    return {
                        "domain": domain,
                        "status": resp.status,
                        "final_url": str(resp.url),
                        "headers_found": headers_found,
                        "headers_missing": headers_missing,
                        "error": None,
                    }
            except Exception as e:
                last_error = str(e)
        
        # Both HTTP and HTTPS failed
        return {
            "domain": domain,
            "status": None,
            "final_url": None,
            "headers_found": {},
            "headers_missing": list(SECURITY_HEADERS.keys()),
            "error": f"Failed to connect via both HTTPS and HTTP: {last_error}",
        }
    
    finally:
        if should_close_session:
            await session.close()


async def scan_headers_batch(domains: List[str], concurrency: int = 50) -> List[Dict]:
    """
    Scan multiple domains for security headers concurrently.
    
    Args:
        domains: List of target domains
        concurrency: Number of concurrent connections
        
    Returns:
        List of scan results
    """
    
    results = []
    semaphore = asyncio.Semaphore(concurrency)
    
    async def bounded_scan(domain):
        async with semaphore:
            return await scan_headers(domain)
    
    connector = aiohttp.TCPConnector(ssl=False, limit=concurrency)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [scan_headers(domain, session) for domain in domains]
        results = await asyncio.gather(*tasks, return_exceptions=False)
    
    return results
