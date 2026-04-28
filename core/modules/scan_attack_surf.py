"""
scan_attack_surf.py
-------------------
PASSIVE attack-surface assessment for a target domain.

Per project_constitution.md, this module performs ONLY non-intrusive,
read-only operations:
  * Subdomain enumeration via Certificate Transparency logs (crt.sh).
  * Fetch /robots.txt (a file every site publicly serves).
  * Fetch /.well-known/security.txt (RFC 9116; site explicitly opts-in).
  * Fingerprint web server / framework / CMS from the HTTP response headers
    AND the HTML body of the home page (already fetched once).

Explicitly out of scope (and removed from the previous version):
  * Port scanning (was active; ethical/legal issue at 100k scale).
  * Probing /admin, /.git, /.env, etc. (was active vulnerability scanning).

Returned schema (stable contract):
    {
        "domain": str,
        "subdomains": [str, ...],         # bounded sample from crt.sh
        "subdomain_count": int,           # full count (not just sampled)
        "web_server": str | None,
        "technologies": [str, ...],
        "cms_detected": [str, ...],
        "robots_txt_present": bool,
        "robots_txt_size": int,
        "security_txt_present": bool,
        "powered_by": str | None,
        "findings": [str, ...],
        "error": str | None,
    }
"""

from __future__ import annotations

import asyncio
import re
from typing import Dict, List, Optional

import aiohttp


# crt.sh public CT-log search endpoint. Returns JSON when output=json.
CRT_SH_URL = "https://crt.sh/?q={query}&output=json"
CRT_SH_TIMEOUT = 15
CRT_SH_MAX_SUBDOMAINS_RETURNED = 100  # cap how many we keep in the row

# Header-based server/framework fingerprints
SERVER_HEADER_FINGERPRINTS = {
    "nginx": "Nginx",
    "apache": "Apache",
    "microsoft-iis": "IIS",
    "cloudflare": "Cloudflare",
    "fastly": "Fastly",
    "akamai": "Akamai",
    "litespeed": "LiteSpeed",
    "openresty": "OpenResty",
    "caddy": "Caddy",
    "envoy": "Envoy",
    "gws": "Google Web Server",
    "amazons3": "Amazon S3",
    "vercel": "Vercel",
    "netlify": "Netlify",
    "github.com": "GitHub Pages",
}

# Other-header fingerprints (header_name -> tech name)
EXTRA_HEADER_FINGERPRINTS = {
    "x-powered-by": None,            # value passed through
    "x-aspnet-version": "ASP.NET",
    "x-aspnetmvc-version": "ASP.NET MVC",
    "x-drupal-cache": "Drupal",
    "x-generator": None,
    "x-shopify-stage": "Shopify",
    "cf-ray": "Cloudflare",
}

# CMS markers found in HTML body (cheap regex pass)
CMS_HTML_MARKERS = {
    "WordPress":   re.compile(r"/wp-(content|includes|json)/", re.I),
    "Drupal":      re.compile(r'(content="Drupal\s|/sites/(default|all)/)', re.I),
    "Joomla":      re.compile(r"/components/com_|joomla", re.I),
    "Magento":     re.compile(r"Mage\.Cookies|/skin/frontend/", re.I),
    "Shopify":     re.compile(r"cdn\.shopify\.com", re.I),
    "Squarespace": re.compile(r"static1\.squarespace\.com", re.I),
    "Wix":         re.compile(r"wix\.com|static\.wixstatic\.com", re.I),
    "Ghost":       re.compile(r'content="Ghost\s', re.I),
}


def _empty_result(domain: str, error: Optional[str] = None) -> Dict:
    return {
        "domain": domain,
        "subdomains": [],
        "subdomain_count": 0,
        "web_server": None,
        "technologies": [],
        "cms_detected": [],
        "robots_txt_present": False,
        "robots_txt_size": 0,
        "security_txt_present": False,
        "powered_by": None,
        "findings": [],
        "error": error,
    }


async def _fetch_text(
    session: aiohttp.ClientSession, url: str, timeout: int = 8
) -> Optional[str]:
    """GET a URL and return text body, or None on any error / non-2xx."""
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=timeout),
            ssl=False,
            allow_redirects=True,
        ) as resp:
            if 200 <= resp.status < 300:
                return await resp.text(errors="ignore")
    except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeDecodeError):
        pass
    except Exception:  # noqa: BLE001
        pass
    return None


async def _fetch_status(
    session: aiohttp.ClientSession, url: str, timeout: int = 6
) -> Optional[int]:
    """HEAD-equivalent: just get status without downloading body."""
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=timeout),
            ssl=False,
            allow_redirects=True,
        ) as resp:
            return resp.status
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return None
    except Exception:  # noqa: BLE001
        return None


async def _query_crtsh(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """
    Query crt.sh for all certificates issued for *.<domain> and extract the
    unique set of subdomains. crt.sh is a public CT-log mirror — fully passive
    and the canonical data source for this kind of enumeration.
    """
    url = CRT_SH_URL.format(query=f"%25.{domain}")
    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=CRT_SH_TIMEOUT),
            ssl=False,
            headers={"Accept": "application/json"},
        ) as resp:
            if resp.status != 200:
                return []
            try:
                data = await resp.json(content_type=None)
            except Exception:  # noqa: BLE001
                return []
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return []
    except Exception:  # noqa: BLE001
        return []

    if not isinstance(data, list):
        return []

    subs: set[str] = set()
    suffix = "." + domain.lower()
    for entry in data:
        name_value = entry.get("name_value") if isinstance(entry, dict) else None
        if not name_value:
            continue
        for raw in str(name_value).splitlines():
            name = raw.strip().lower().lstrip("*.")
            if not name:
                continue
            # Keep only names that actually belong to this domain.
            if name == domain.lower() or name.endswith(suffix):
                subs.add(name)
    return sorted(subs)


def _fingerprint_headers(headers) -> Dict:
    """Extract server/tech info from response headers."""
    server_value = (headers.get("Server") or "").strip()
    web_server: Optional[str] = None
    technologies: List[str] = []

    if server_value:
        lower = server_value.lower()
        for marker, label in SERVER_HEADER_FINGERPRINTS.items():
            if marker in lower:
                web_server = label
                break
        if web_server is None:
            web_server = server_value.split("/")[0][:40]

    powered_by = headers.get("X-Powered-By")
    if powered_by:
        technologies.append(f"X-Powered-By: {powered_by[:60]}")

    for hname, label in EXTRA_HEADER_FINGERPRINTS.items():
        val = headers.get(hname)
        if val and label and label not in technologies:
            technologies.append(label)
        elif val and not label and val not in technologies:
            technologies.append(val[:60])

    return {
        "web_server": web_server,
        "technologies": technologies,
        "powered_by": powered_by,
    }


def _detect_cms(html: str) -> List[str]:
    detected: List[str] = []
    if not html:
        return detected
    for cms_name, pattern in CMS_HTML_MARKERS.items():
        if pattern.search(html):
            detected.append(cms_name)
    return detected


async def scan_attack_surface(
    domain: str,
    session: Optional[aiohttp.ClientSession] = None,
    home_html: Optional[str] = None,
    home_headers: Optional[Dict[str, str]] = None,
) -> Dict:
    """
    Run the passive attack-surface checks. Optionally accepts already-fetched
    HTML and headers from a prior scan vector to avoid duplicate requests.
    """
    own_session = False
    if session is None:
        connector = aiohttp.TCPConnector(ssl=False, limit=10)
        session = aiohttp.ClientSession(connector=connector)
        own_session = True

    findings: List[str] = []
    try:
        # If the caller didn't pre-fetch the homepage, do it once here.
        if home_html is None or home_headers is None:
            try:
                async with session.get(
                    f"https://{domain}",
                    timeout=aiohttp.ClientTimeout(total=10),
                    ssl=False,
                    allow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0 (research-scanner/1.0)"},
                ) as resp:
                    home_headers = dict(resp.headers)
                    home_html = await resp.text(errors="ignore")
            except Exception:  # noqa: BLE001
                home_headers = home_headers or {}
                home_html = home_html or ""

        # Run independent passive lookups concurrently.
        subs_task = _query_crtsh(session, domain)
        robots_task = _fetch_text(session, f"https://{domain}/robots.txt", timeout=6)
        sec_txt_task = _fetch_status(session, f"https://{domain}/.well-known/security.txt", timeout=6)

        subdomains, robots_body, sec_txt_status = await asyncio.gather(
            subs_task, robots_task, sec_txt_task, return_exceptions=False
        )

        fingerprint = _fingerprint_headers(home_headers or {})
        cms_detected = _detect_cms(home_html or "")
        robots_present = robots_body is not None
        robots_size = len(robots_body or "")
        security_txt_present = sec_txt_status is not None and 200 <= sec_txt_status < 300

        if subdomains:
            findings.append(f"{len(subdomains)} subdomain(s) found in CT logs")
        if cms_detected:
            findings.append(f"CMS detected: {', '.join(cms_detected)}")
        if security_txt_present:
            findings.append("Publishes security.txt (good practice)")
        elif robots_present:
            findings.append("Publishes robots.txt; no security.txt")

        return {
            "domain": domain,
            "subdomains": subdomains[:CRT_SH_MAX_SUBDOMAINS_RETURNED],
            "subdomain_count": len(subdomains),
            "web_server": fingerprint["web_server"],
            "technologies": fingerprint["technologies"],
            "cms_detected": cms_detected,
            "robots_txt_present": robots_present,
            "robots_txt_size": robots_size,
            "security_txt_present": security_txt_present,
            "powered_by": fingerprint["powered_by"],
            "findings": findings,
            "error": None,
        }
    except Exception as e:  # noqa: BLE001
        result = _empty_result(domain, f"Attack-surface scan error: {e}")
        result["findings"] = findings
        return result
    finally:
        if own_session:
            await session.close()


async def scan_attack_surface_batch(
    domains: List[str], concurrency: int = 25
) -> List[Dict]:
    """Concurrent batch helper. crt.sh is the bottleneck so we keep
    concurrency modest (their API rate-limits aggressively)."""
    semaphore = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(ssl=False, limit=concurrency * 2)

    async def bounded(session, d):
        async with semaphore:
            return await scan_attack_surface(d, session=session)

    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [bounded(session, d) for d in domains]
        return await asyncio.gather(*tasks, return_exceptions=False)
