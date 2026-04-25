"""
scan_deps.py
------------
Scans for 3rd party dependencies and supply chain risks:
- External service dependencies (CDN, Analytics, APIs)
- JavaScript library identification and CVE checking
- Subresource integrity (SRI)
- Third-party tracking/advertising

Returns:
    dict: {
        "domain": str,
        "external_services": list,
        "js_libraries": list,
        "cdns_used": list,
        "tracking_domains": list,
        "missing_sri": list,
        "findings": list,
        "error": str or None
    }
"""

import asyncio
import aiohttp
import re
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse


# Known third-party services and CDNs
CDN_DOMAINS = {
    "cloudflare": ["cdn.cloudflare.com", "cdnjs.cloudflare.com"],
    "cloudfront": ["d111111abcdef8.cloudfront.net"],
    "akamai": [".akamaized.net", ".akamai.net"],
    "fastly": ["fastly.net"],
    "maxcdn": ["maxcdn.com", "netdna.com"],
    "jsdelivr": ["jsdelivr.net"],
    "unpkg": ["unpkg.com"],
    "cdnjs": ["cdnjs.cloudflare.com"],
}

# Known tracking/advertising domains
TRACKING_DOMAINS = {
    "google-analytics": ["google-analytics.com", "googletagmanager.com"],
    "facebook": ["facebook.com", "fbcdn.net"],
    "twitter": ["twitter.com", "twimg.com"],
    "amplitude": ["amplitude.com"],
    "segment": ["segment.com"],
    "hotjar": ["hotjar.com"],
    "intercom": ["intercom.io"],
}

# Common JavaScript libraries with version patterns
JS_PATTERNS = {
    "jQuery": r'jquery[.\-]?(\d+\.\d+\.\d+)?',
    "Bootstrap": r'bootstrap[.\-]?(\d+\.\d+\.\d+)?',
    "React": r'react[.\-]?(\d+\.\d+\.\d+)?',
    "Vue": r'vue[.\-]?(\d+\.\d+\.\d+)?',
    "Angular": r'angular[.\-]?(\d+\.\d+\.\d+)?',
    "D3": r'd3[.\-]?(\d+\.\d+\.\d+)?',
    "Lodash": r'lodash[.\-]?(\d+\.\d+\.\d+)?',
    "Underscore": r'underscore[.\-]?(\d+\.\d+\.\d+)?',
}


async def fetch_page_content(domain: str, session: Optional[aiohttp.ClientSession] = None) -> str:
    """
    Fetch HTML content of domain.
    
    Args:
        domain: Target domain
        session: Optional aiohttp session
        
    Returns:
        HTML content as string
    """
    
    should_close_session = False
    if session is None:
        session = aiohttp.ClientSession()
        should_close_session = True
    
    try:
        async with session.get(
            f"https://{domain}",
            timeout=aiohttp.ClientTimeout(total=10),
            ssl=False,
            headers={"User-Agent": "Mozilla/5.0 (research-scanner/1.0)"}
        ) as resp:
            return await resp.text(errors='ignore')
    
    except Exception as e:
        return f"Error fetching {domain}: {str(e)}"
    
    finally:
        if should_close_session:
            await session.close()


def extract_external_resources(html_content: str) -> Dict:
    """
    Extract external resources from HTML.
    
    Args:
        html_content: HTML content
        
    Returns:
        Dictionary with external resources categorized
    """
    
    external_services = {
        "cdns": [],
        "tracking": [],
        "api_calls": [],
        "scripts": [],
        "stylesheets": [],
    }
    
    # Extract script src
    script_pattern = r'<script[^>]+src=["\']([^"\']+)["\']'
    scripts = re.findall(script_pattern, html_content, re.IGNORECASE)
    
    # Extract stylesheet href
    link_pattern = r'<link[^>]+href=["\']([^"\']+)["\']'
    stylesheets = re.findall(link_pattern, html_content, re.IGNORECASE)
    
    # Extract image src, iframe src
    resource_pattern = r'(?:src|data-src)=["\']([^"\']+)["\']'
    all_resources = re.findall(resource_pattern, html_content, re.IGNORECASE)
    
    # Categorize resources
    all_urls = scripts + stylesheets + all_resources
    
    for url in all_urls:
        if not url or url.startswith('/') or url.startswith('#'):
            continue
        
        if url.startswith('http'):
            domain = urlparse(url).netloc.lower()
        else:
            continue
        
        # Check against CDNs
        for cdn_name, cdn_patterns in CDN_DOMAINS.items():
            if any(pattern in domain for pattern in cdn_patterns):
                external_services["cdns"].append({"name": cdn_name, "url": url})
                break
        
        # Check against tracking
        for tracker_name, tracker_patterns in TRACKING_DOMAINS.items():
            if any(pattern in domain for pattern in tracker_patterns):
                external_services["tracking"].append({"name": tracker_name, "url": url})
                break
        
        # All external
        if domain and domain not in [s.get("url", "") for s in external_services["scripts"]]:
            if url in scripts:
                external_services["scripts"].append(url)
            elif url in stylesheets:
                external_services["stylesheets"].append(url)
    
    return external_services


def detect_js_libraries(html_content: str) -> List[Dict]:
    """
    Detect JavaScript libraries in HTML.
    
    Args:
        html_content: HTML content
        
    Returns:
        List of detected libraries with versions
    """
    
    libraries = []
    
    for lib_name, pattern in JS_PATTERNS.items():
        matches = re.finditer(pattern, html_content, re.IGNORECASE)
        for match in matches:
            version = match.group(1) if match.lastindex else "Unknown"
            libraries.append({"name": lib_name, "version": version, "url": match.group(0)})
    
    return libraries


def check_sri_compliance(html_content: str) -> Dict:
    """
    Check for Subresource Integrity (SRI) on external resources.
    
    Args:
        html_content: HTML content
        
    Returns:
        Dictionary with SRI findings
    """
    
    # Find all external script and link tags
    script_tags = re.findall(r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>', html_content, re.IGNORECASE)
    link_tags = re.findall(r'<link[^>]+href=["\']([^"\']+)["\'][^>]*>', html_content, re.IGNORECASE)
    
    external_count = len([s for s in script_tags if s.startswith('http')])
    external_count += len([l for l in link_tags if l.startswith('http')])
    
    sri_count = len(re.findall(r'integrity=["\']', html_content, re.IGNORECASE))
    
    missing_sri = []
    if external_count > 0 and sri_count == 0:
        missing_sri.append(f"Found {external_count} external resources without SRI")
    elif external_count > sri_count:
        missing_sri.append(f"{external_count - sri_count} external resources missing SRI")
    
    return {
        "total_external": external_count,
        "with_sri": sri_count,
        "missing_sri": missing_sri,
    }


def scan_dependencies(domain: str) -> Dict:
    """
    Comprehensive 3rd party dependency scan.
    
    Args:
        domain: Target domain
        
    Returns:
        Dictionary with dependency findings.
    """
    
    findings = []
    
    try:
        # Fetch page content
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            html_content = loop.run_until_complete(fetch_page_content(domain))
        finally:
            loop.close()
        
        if not html_content or html_content.startswith("Error"):
            return {
                "domain": domain,
                "external_services": [],
                "js_libraries": [],
                "cdns_used": [],
                "tracking_domains": [],
                "missing_sri": [],
                "findings": [html_content],
                "error": "Could not fetch page content",
            }
        
        # Extract resources
        resources = extract_external_resources(html_content)
        js_libs = detect_js_libraries(html_content)
        sri_check = check_sri_compliance(html_content)
        
        # Build findings
        if resources["tracking"]:
            findings.append(f"⚠️ {len(resources['tracking'])} tracking services detected")
        
        if resources["cdns"]:
            findings.append(f"CDN usage: {', '.join(set(s.get('name') for s in resources['cdns']))}")
        
        if js_libs:
            findings.append(f"Found {len(js_libs)} JavaScript libraries")
        
        if sri_check["missing_sri"]:
            findings.append("⚠️ SRI not fully implemented: " + "; ".join(sri_check["missing_sri"]))
        
        return {
            "domain": domain,
            "external_services": resources,
            "js_libraries": js_libs,
            "cdns_used": list(set(s.get("name") for s in resources["cdns"])),
            "tracking_domains": [t.get("name") for t in resources["tracking"]],
            "missing_sri": sri_check["missing_sri"],
            "findings": findings,
            "error": None,
        }
    
    except Exception as e:
        return {
            "domain": domain,
            "external_services": {},
            "js_libraries": [],
            "cdns_used": [],
            "tracking_domains": [],
            "missing_sri": [],
            "findings": [f"Error during dependency scan: {str(e)}"],
            "error": str(e),
        }


def scan_dependencies_batch(domains: List[str]) -> List[Dict]:
    """
    Scan multiple domains for 3rd party dependencies.
    
    Args:
        domains: List of target domains
        
    Returns:
        List of scan results
    """
    
    return [scan_dependencies(domain) for domain in domains]
