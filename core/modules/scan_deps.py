"""
scan_deps.py
------------
PASSIVE third-party / supply-chain dependency analysis.

Scope: download the home page HTML once, then parse it locally for:
  * External script/stylesheet/img origins
  * JavaScript library + version (regex on filenames + globals)
  * CDN usage
  * Tracking / analytics / advertising domains
  * Subresource Integrity (SRI) compliance on external scripts/styles

No paid APIs, no remote CVE lookups (per project_constitution).

Returned schema (stable contract):
    {
        "domain": str,
        "external_origins": [str, ...],         # unique third-party hostnames
        "external_origin_count": int,
        "js_libraries": [{"name": str, "version": str | None}, ...],
        "cdns_used": [str, ...],
        "tracking_domains": [str, ...],
        "external_scripts_total": int,
        "external_scripts_with_sri": int,
        "missing_sri_count": int,
        "findings": [str, ...],
        "error": str | None,
    }
"""

from __future__ import annotations

import asyncio
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import aiohttp


CDN_DOMAIN_FRAGMENTS = {
    "Cloudflare":        ["cloudflare.com", "cdnjs.cloudflare.com"],
    "Cloudfront":        ["cloudfront.net"],
    "Akamai":            ["akamaized.net", "akamai.net", "akamaihd.net"],
    "Fastly":            ["fastly.net", "fastlylb.net"],
    "MaxCDN":            ["maxcdn.com", "netdna-cdn.com"],
    "jsDelivr":          ["jsdelivr.net"],
    "unpkg":             ["unpkg.com"],
    "Google Hosted":     ["ajax.googleapis.com", "fonts.googleapis.com", "fonts.gstatic.com"],
    "Microsoft AJAX":    ["ajax.aspnetcdn.com"],
    "BootstrapCDN":      ["bootstrapcdn.com"],
    "KeyCDN":            ["kxcdn.com"],
    "Stackpath":         ["stackpathcdn.com"],
}

TRACKING_DOMAIN_FRAGMENTS = {
    "Google Analytics":  ["google-analytics.com", "googletagmanager.com", "analytics.google.com"],
    "Facebook":          ["facebook.com", "facebook.net", "fbcdn.net", "connect.facebook.net"],
    "Twitter / X":       ["twitter.com", "twimg.com", "ads-twitter.com"],
    "LinkedIn":          ["linkedin.com", "licdn.com"],
    "Hotjar":            ["hotjar.com", "hotjar.io"],
    "Mixpanel":          ["mixpanel.com"],
    "Amplitude":         ["amplitude.com"],
    "Segment":           ["segment.com", "segment.io"],
    "Intercom":          ["intercom.io", "intercom.com", "intercomcdn.com"],
    "Hubspot":           ["hs-analytics.net", "hubspot.com", "hsforms.net"],
    "Adobe":             ["omtrdc.net", "demdex.net"],
    "Microsoft Clarity": ["clarity.ms"],
    "Doubleclick":       ["doubleclick.net"],
    "Yandex Metrica":    ["mc.yandex.ru"],
}

# Library-detection regexes applied to <script src=...> filenames.
JS_LIBRARY_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("jQuery",       re.compile(r"jquery[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Bootstrap",    re.compile(r"bootstrap[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("React",        re.compile(r"react[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Vue",          re.compile(r"\bvue[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Angular",      re.compile(r"angular[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("D3",           re.compile(r"\bd3[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Lodash",       re.compile(r"lodash[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Underscore",   re.compile(r"underscore[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Moment",       re.compile(r"moment[-.]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("Chart.js",     re.compile(r"chart[-.]?(\d+\.\d+(?:\.\d+)?)?\.js", re.I)),
]

# Cheap HTML extraction
SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*\bsrc=[\"']([^\"']+)[\"'][^>]*>", re.I)
LINK_TAG_RE = re.compile(r"<link\b[^>]*\bhref=[\"']([^\"']+)[\"'][^>]*>", re.I)
INTEGRITY_ATTR_RE = re.compile(r"integrity=[\"']", re.I)


def _empty_result(domain: str, error: Optional[str]) -> Dict:
    return {
        "domain": domain,
        "external_origins": [],
        "external_origin_count": 0,
        "js_libraries": [],
        "cdns_used": [],
        "tracking_domains": [],
        "external_scripts_total": 0,
        "external_scripts_with_sri": 0,
        "missing_sri_count": 0,
        "findings": [],
        "error": error,
    }


def _is_external(url: str, base_domain: str) -> Tuple[bool, str]:
    """
    Returns (is_external, hostname). Treats relative URLs and same-host URLs
    as internal. Strips port, lowercases.
    """
    try:
        parsed = urlparse(url)
    except Exception:  # noqa: BLE001
        return False, ""
    host = (parsed.netloc or "").lower().split(":")[0]
    if not host:
        return False, ""
    base = base_domain.lower()
    if host == base or host.endswith("." + base):
        return False, host
    return True, host


def _classify_origin(host: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (cdn_name, tracker_name) for a given external host."""
    cdn_name = None
    tracker_name = None
    for name, fragments in CDN_DOMAIN_FRAGMENTS.items():
        if any(frag in host for frag in fragments):
            cdn_name = name
            break
    for name, fragments in TRACKING_DOMAIN_FRAGMENTS.items():
        if any(frag in host for frag in fragments):
            tracker_name = name
            break
    return cdn_name, tracker_name


def parse_html_for_dependencies(domain: str, html: str) -> Dict:
    """Pure parsing logic; isolated for unit testing."""
    if not html:
        return _empty_result(domain, error="empty HTML")

    script_srcs = SCRIPT_TAG_RE.findall(html)
    link_tags_full = LINK_TAG_RE.findall(html)
    # Find <script> tags that have integrity= attribute
    script_tags_with_integrity = re.findall(
        r"<script\b[^>]*\bintegrity=[\"'][^\"']+[\"'][^>]*\bsrc=[\"']([^\"']+)[\"']"
        r"|<script\b[^>]*\bsrc=[\"']([^\"']+)[\"'][^>]*\bintegrity=[\"'][^\"']+[\"']",
        html,
        flags=re.I,
    )
    sri_protected_srcs: Set[str] = set()
    for a, b in script_tags_with_integrity:
        sri_protected_srcs.add(a or b)

    external_origins: Set[str] = set()
    cdns: Set[str] = set()
    trackers: Set[str] = set()
    js_libs: Dict[str, Optional[str]] = {}
    external_scripts_total = 0
    external_scripts_with_sri = 0

    # Process scripts (count externals + SRI compliance + library detection)
    for src in script_srcs:
        is_ext, host = _is_external(src, domain)
        if not is_ext:
            continue
        external_scripts_total += 1
        external_origins.add(host)
        if src in sri_protected_srcs:
            external_scripts_with_sri += 1
        cdn, tracker = _classify_origin(host)
        if cdn:
            cdns.add(cdn)
        if tracker:
            trackers.add(tracker)
        # Library detection on the URL filename
        for lib_name, pattern in JS_LIBRARY_PATTERNS:
            m = pattern.search(src)
            if m:
                version = m.group(1) if m.lastindex else None
                # Keep the most-specific version we've seen
                if lib_name not in js_libs or (version and not js_libs[lib_name]):
                    js_libs[lib_name] = version

    # Process external link tags (stylesheets, fonts) for origin/tracker info
    for href in link_tags_full:
        is_ext, host = _is_external(href, domain)
        if not is_ext:
            continue
        external_origins.add(host)
        cdn, tracker = _classify_origin(host)
        if cdn:
            cdns.add(cdn)
        if tracker:
            trackers.add(tracker)

    findings: List[str] = []
    if trackers:
        findings.append(f"{len(trackers)} tracking/analytics provider(s) detected")
    if cdns:
        findings.append(f"CDN(s) in use: {', '.join(sorted(cdns))}")
    if external_scripts_total and external_scripts_with_sri < external_scripts_total:
        missing = external_scripts_total - external_scripts_with_sri
        findings.append(f"{missing} external script(s) without Subresource Integrity")
    if js_libs:
        findings.append(f"{len(js_libs)} known JS libraries identified")

    return {
        "domain": domain,
        "external_origins": sorted(external_origins),
        "external_origin_count": len(external_origins),
        "js_libraries": [{"name": n, "version": v} for n, v in sorted(js_libs.items())],
        "cdns_used": sorted(cdns),
        "tracking_domains": sorted(trackers),
        "external_scripts_total": external_scripts_total,
        "external_scripts_with_sri": external_scripts_with_sri,
        "missing_sri_count": max(0, external_scripts_total - external_scripts_with_sri),
        "findings": findings,
        "error": None,
    }


async def _fetch_home_html(
    session: aiohttp.ClientSession, domain: str, timeout: int = 10
) -> Tuple[Optional[str], Optional[str]]:
    """Returns (html, error). Tries https then http."""
    last_err: Optional[str] = None
    for scheme in ("https", "http"):
        try:
            async with session.get(
                f"{scheme}://{domain}",
                timeout=aiohttp.ClientTimeout(total=timeout),
                ssl=False,
                allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (research-scanner/1.0)"},
            ) as resp:
                text = await resp.text(errors="ignore")
                return text, None
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            last_err = f"{type(e).__name__}: {e}"
        except Exception as e:  # noqa: BLE001
            last_err = f"{type(e).__name__}: {e}"
    return None, last_err or "unknown fetch error"


async def scan_dependencies(
    domain: str,
    session: Optional[aiohttp.ClientSession] = None,
    home_html: Optional[str] = None,
) -> Dict:
    """
    Scan a domain for third-party dependencies. If `home_html` is provided
    (e.g. from the headers/attack-surface vector), no extra HTTP request
    is made — important when running 5 vectors per domain at scale.
    """
    own_session = False
    if session is None and home_html is None:
        connector = aiohttp.TCPConnector(ssl=False, limit=10)
        session = aiohttp.ClientSession(connector=connector)
        own_session = True

    try:
        if home_html is None:
            assert session is not None
            home_html, fetch_err = await _fetch_home_html(session, domain)
            if home_html is None:
                return _empty_result(domain, f"Could not fetch homepage: {fetch_err}")

        return parse_html_for_dependencies(domain, home_html)
    finally:
        if own_session and session is not None:
            await session.close()


async def scan_dependencies_batch(
    domains: List[str], concurrency: int = 50
) -> List[Dict]:
    """Concurrent batch helper for standalone use; engine drives concurrency
    explicitly in the per-domain pipeline."""
    semaphore = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(ssl=False, limit=concurrency)

    async def bounded(session, d):
        async with semaphore:
            return await scan_dependencies(d, session=session)

    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [bounded(session, d) for d in domains]
        return await asyncio.gather(*tasks, return_exceptions=False)
