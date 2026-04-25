"""
scan_attack_surf.py
-------------------
Scans for common attack surface indicators:
- Exposed services and ports
- Known vulnerabilities (via headers/responses)
- Technology/framework detection
- Subdomain enumeration (passive)

Returns:
    dict: {
        "domain": str,
        "open_ports": list,
        "web_server": str,
        "technologies": list,
        "known_vulnerabilities": list,
        "exposed_endpoints": list,
        "findings": list,
        "error": str or None
    }
"""

import asyncio
import aiohttp
import socket
from typing import Dict, List, Optional


# Common port/service combinations
COMMON_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    22: "SSH",
    21: "FTP",
    25: "SMTP",
    3306: "MySQL",
    5432: "PostgreSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
}

# Technology fingerprints
TECH_SIGNATURES = {
    "Server": [
        ("Apache", ["Apache"]),
        ("Nginx", ["nginx"]),
        ("IIS", ["Microsoft-IIS"]),
        ("Cloudflare", ["cloudflare"]),
        ("Fastly", ["fastly"]),
    ],
    "Framework": [
        ("WordPress", ["wp-content", "wp-admin"]),
        ("Joomla", ["component/com_"]),
        ("Drupal", ["/sites/default/"]),
        ("Django", ["django-admin"]),
        ("Flask", ["Werkzeug"]),
        ("Express", ["express"]),
    ]
}

# Known vulnerable endpoints
VULNERABLE_PATHS = [
    "/.env",
    "/config.php",
    "/admin",
    "/.git",
    "/.aws",
    "/backup",
    "/sql",
    "/admin.php",
    "/wp-admin",
]


def detect_open_ports(domain: str, ports: List[int] = None, timeout: int = 3) -> List[int]:
    """
    Detect open ports on target domain.
    
    Args:
        domain: Target domain
        ports: List of ports to check (default: common ports)
        timeout: Connection timeout
        
    Returns:
        List of open ports
    """
    
    if ports is None:
        ports = list(COMMON_PORTS.keys())
    
    open_ports = []
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((domain, port))
            sock.close()
            if result == 0:
                open_ports.append(port)
        except (socket.gaierror, socket.error, OSError):
            pass
    
    return open_ports


async def detect_technologies(domain: str, session: Optional[aiohttp.ClientSession] = None) -> Dict:
    """
    Detect web technologies via HTTP headers and content.
    
    Args:
        domain: Target domain
        session: Optional aiohttp session
        
    Returns:
        Dictionary with detected technologies.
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
            headers = dict(resp.headers)
            content = await resp.text(errors='ignore')
            
            tech_detected = {
                "server": headers.get("Server", "Unknown"),
                "frameworks": [],
                "cms": [],
            }
            
            # Detect server
            server_header = headers.get("Server", "")
            for tech_name, patterns in TECH_SIGNATURES.get("Framework", []):
                for pattern in patterns:
                    if pattern.lower() in content.lower():
                        tech_detected["cms"].append(tech_name)
                        break
            
            return tech_detected
        
    except Exception as e:
        return {
            "server": f"Error: {str(e)}",
            "frameworks": [],
            "cms": [],
        }
    
    finally:
        if should_close_session:
            await session.close()


async def scan_vulnerable_endpoints(
    domain: str,
    session: Optional[aiohttp.ClientSession] = None
) -> List[str]:
    """
    Scan for common vulnerable endpoints.
    
    Args:
        domain: Target domain
        session: Optional aiohttp session
        
    Returns:
        List of discovered/accessible endpoints
    """
    
    should_close_session = False
    if session is None:
        session = aiohttp.ClientSession()
        should_close_session = True
    
    discovered = []
    
    try:
        for path in VULNERABLE_PATHS:
            try:
                async with session.head(
                    f"https://{domain}{path}",
                    timeout=aiohttp.ClientTimeout(total=5),
                    ssl=False,
                    allow_redirects=False
                ) as resp:
                    if resp.status < 404:  # Found, server error, etc.
                        discovered.append(f"{path} ({resp.status})")
            except Exception:
                pass
    
    finally:
        if should_close_session:
            await session.close()
    
    return discovered


def scan_attack_surface(domain: str) -> Dict:
    """
    Comprehensive attack surface scan.
    
    Args:
        domain: Target domain
        
    Returns:
        Dictionary with attack surface findings.
    """
    
    findings = []
    
    try:
        # Detect open ports
        open_ports = detect_open_ports(domain)
        if open_ports:
            findings.append(f"Open ports detected: {open_ports}")
        
        # Run async operations
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            tech_info = loop.run_until_complete(detect_technologies(domain))
            vulnerable = loop.run_until_complete(scan_vulnerable_endpoints(domain))
        finally:
            loop.close()
        
        # Risk assessment
        if open_ports:
            findings.append(f"⚠️ {len(open_ports)} exposed service ports")
        
        if vulnerable:
            findings.append(f"⚠️ {len(vulnerable)} potentially vulnerable endpoints found")
        
        if tech_info.get("cms"):
            findings.append(f"CMS detected: {', '.join(tech_info['cms'])}")
        
        return {
            "domain": domain,
            "open_ports": [{"port": p, "service": COMMON_PORTS.get(p, "Unknown")} for p in open_ports],
            "web_server": tech_info.get("server", "Unknown"),
            "technologies": tech_info.get("frameworks", []),
            "cms_detected": tech_info.get("cms", []),
            "exposed_endpoints": vulnerable,
            "findings": findings,
            "error": None,
        }
    
    except Exception as e:
        return {
            "domain": domain,
            "open_ports": [],
            "web_server": "Unknown",
            "technologies": [],
            "cms_detected": [],
            "exposed_endpoints": [],
            "findings": [f"Error during attack surface scan: {str(e)}"],
            "error": str(e),
        }


def scan_attack_surface_batch(domains: List[str]) -> List[Dict]:
    """
    Scan multiple domains for attack surface indicators.
    
    Args:
        domains: List of target domains
        
    Returns:
        List of scan results
    """
    
    return [scan_attack_surface(domain) for domain in domains]
