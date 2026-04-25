"""
scan_ssl.py
-----------
Scans SSL/TLS certificate validity, ciphers, and security configurations.

Returns:
    dict: {
        "domain": str,
        "certificate": dict (validity, issuer, cipher info),
        "tls_versions": list,
        "weaknesses": list,
        "findings": list,
        "error": str or None
    }
"""

import ssl
import socket
from datetime import datetime
from typing import Dict, List, Optional


WEAK_CIPHERS = [
    "RC4", "MD5", "DES", "3DES", "NULL", "EXPORT", "eNULL", "aNULL"
]

WEAK_TLS_VERSIONS = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]
STRONG_TLS_VERSIONS = ["TLSv1.2", "TLSv1.3"]


def get_certificate_info(domain: str, port: int = 443, timeout: int = 10) -> Dict:
    """
    Retrieve and analyze SSL/TLS certificate.
    
    Args:
        domain: Target domain
        port: HTTPS port (default 443)
        timeout: Connection timeout
        
    Returns:
        Dictionary with certificate and TLS information.
    """
    
    findings = []
    weaknesses = []
    tls_versions = []
    certificate_info = {}
    
    try:
        # Create SSL context to gather cipher and TLS info
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                
                # Get protocol version
                protocol = ssock.version
                tls_versions.append(protocol)
                findings.append(f"TLS Version: {protocol}")
                
                # Check for weak TLS versions
                if any(weak in protocol for weak in WEAK_TLS_VERSIONS):
                    weaknesses.append(f"Weak TLS version detected: {protocol}")
                
                # Get cipher suite
                cipher = ssock.cipher()
                if cipher:
                    cipher_name, protocol_version, bits = cipher
                    certificate_info["cipher"] = cipher_name
                    certificate_info["cipher_bits"] = bits
                    findings.append(f"Cipher: {cipher_name} ({bits} bits)")
                    
                    # Check for weak ciphers
                    if any(weak.upper() in cipher_name.upper() for weak in WEAK_CIPHERS):
                        weaknesses.append(f"Weak cipher in use: {cipher_name}")
                    
                    if bits < 128:
                        weaknesses.append(f"Low encryption strength: {bits} bits")
                
                # Get peer certificate
                der_cert = ssock.getpeercert_bin()
                if der_cert:
                    try:
                        import certifi
                        import ssl
                        
                        # Get certificate details
                        cert_dict = ssock.getpeercert()
                        
                        # Subject
                        subject = dict(x[0] for x in cert_dict.get("subject", []))
                        certificate_info["subject"] = subject.get("commonName", "N/A")
                        certificate_info["issuer"] = {
                            x[0]: x[1] for x in dict(x[0] for x in cert_dict.get("issuer", [])).items()
                        }
                        
                        # Validity
                        not_before = datetime.strptime(
                            cert_dict.get("notBefore", ""), "%b %d %H:%M:%S %Y %Z"
                        ) if cert_dict.get("notBefore") else None
                        not_after = datetime.strptime(
                            cert_dict.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z"
                        ) if cert_dict.get("notAfter") else None
                        
                        certificate_info["valid_from"] = str(not_before)
                        certificate_info["valid_until"] = str(not_after)
                        
                        # Check certificate expiration
                        if not_after and not_after < datetime.utcnow():
                            weaknesses.append("❌ Certificate has expired!")
                        elif not_after and (not_after - datetime.utcnow()).days < 30:
                            weaknesses.append(f"⚠️ Certificate expires in {(not_after - datetime.utcnow()).days} days")
                        
                        # Subject Alternative Names
                        san = cert_dict.get("subjectAltName", [])
                        certificate_info["san"] = [name for typ, name in san if typ == "DNS"]
                        findings.append(f"Certificate CN: {certificate_info['subject']}")
                        
                    except Exception as e:
                        findings.append(f"Could not parse certificate details: {str(e)}")
        
        # Attempt to detect TLS versions supported (by trying different contexts)
        for tls_version in ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"]:
            try:
                ctx = ssl.SSLContext(getattr(ssl, f"PROTOCOL_{tls_version.replace('.', '_')}"))
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((domain, port), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain):
                        if tls_version not in tls_versions:
                            tls_versions.append(tls_version)
            except (ssl.SSLError, socket.error, OSError):
                pass
        
        findings.append(f"Supported TLS versions: {', '.join(tls_versions)}")
        
        return {
            "domain": domain,
            "certificate": certificate_info,
            "tls_versions": tls_versions,
            "weaknesses": weaknesses,
            "findings": findings,
            "error": None,
        }
    
    except socket.gaierror:
        return {
            "domain": domain,
            "certificate": {},
            "tls_versions": [],
            "weaknesses": ["DNS resolution failed"],
            "findings": [],
            "error": f"Could not resolve {domain}",
        }
    except (ssl.SSLError, socket.error, TimeoutError) as e:
        return {
            "domain": domain,
            "certificate": {},
            "tls_versions": [],
            "weaknesses": ["SSL connection failed"],
            "findings": [],
            "error": str(e),
        }


def scan_ssl_batch(domains: List[str]) -> List[Dict]:
    """
    Scan multiple domains for SSL/TLS configurations.
    
    Args:
        domains: List of target domains
        
    Returns:
        List of scan results
    """
    
    return [get_certificate_info(domain) for domain in domains]
