"""
Multi-vector security scanning modules.

Each module is independent and exposes a synchronous or async scan function
plus a batch helper. The engine drives concurrency by composing them.
"""

from .scan_headers import (
    SECURITY_HEADERS,
    analyze_security_headers,
    fetch_home,
    scan_headers,
    scan_headers_batch,
)
from .scan_dns import scan_dns, scan_dns_batch
from .scan_ssl import scan_ssl, get_certificate_info, scan_ssl_batch
from .scan_attack_surf import scan_attack_surface, scan_attack_surface_batch
from .scan_deps import (
    parse_html_for_dependencies,
    scan_dependencies,
    scan_dependencies_batch,
)

__all__ = [
    # headers
    "SECURITY_HEADERS",
    "analyze_security_headers",
    "fetch_home",
    "scan_headers",
    "scan_headers_batch",
    # dns
    "scan_dns",
    "scan_dns_batch",
    # ssl
    "scan_ssl",
    "get_certificate_info",
    "scan_ssl_batch",
    # attack surface
    "scan_attack_surface",
    "scan_attack_surface_batch",
    # dependencies
    "parse_html_for_dependencies",
    "scan_dependencies",
    "scan_dependencies_batch",
]
