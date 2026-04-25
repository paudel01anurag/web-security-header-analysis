"""
scan_dns.py
-----------
Scans DNS security and mail authentication records.

Returns:
    dict: {
        "domain": str,
        "dns_records": dict (type -> list of values),
        "spf_configured": bool,
        "dkim_configured": bool,
        "dmarc_configured": bool,
        "dnssec_enabled": bool,
        "findings": list,
        "error": str or None
    }
"""

import dns.resolver
import dns.dnssec
import dns.query
from typing import Dict, List, Optional


DNS_RECORD_TYPES = ["A", "MX", "NS", "TXT", "CNAME", "SOA", "SRV"]


def scan_dns(domain: str, timeout: int = 10) -> Dict:
    """
    Scan DNS security records and configurations.
    
    Args:
        domain: Target domain
        timeout: Query timeout in seconds
        
    Returns:
        Dictionary with DNS findings.
    """
    
    findings = []
    dns_records = {}
    spf_configured = False
    dkim_configured = False
    dmarc_configured = False
    dnssec_enabled = False
    
    try:
        # Set timeout
        dns.resolver.default_resolver.timeout = timeout
        
        # Scan standard DNS records
        for record_type in DNS_RECORD_TYPES:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                dns_records[record_type] = [str(rr) for rr in answers]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
                pass
        
        # Check SPF (TXT record with "v=spf1")
        try:
            txt_records = dns.resolver.resolve(domain, "TXT")
            for rr in txt_records:
                txt_value = str(rr).strip('"')
                if txt_value.startswith("v=spf1"):
                    spf_configured = True
                    findings.append("SPF record found: " + txt_value[:50] + "...")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        
        # Check DKIM (try default selectors)
        dkim_selectors = ["default", "selector1", "selector2", "k1", "k2"]
        for selector in dkim_selectors:
            try:
                dkim_domain = f"{selector}._domainkey.{domain}"
                dns.resolver.resolve(dkim_domain, "TXT")
                dkim_configured = True
                findings.append(f"DKIM record found with selector '{selector}'")
                break
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                pass
        
        # Check DMARC
        try:
            dmarc_domain = f"_dmarc.{domain}"
            dmarc_records = dns.resolver.resolve(dmarc_domain, "TXT")
            for rr in dmarc_records:
                txt_value = str(rr).strip('"')
                if txt_value.startswith("v=DMARC1"):
                    dmarc_configured = True
                    findings.append("DMARC record found: " + txt_value[:50] + "...")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        
        # Check DNSSEC
        try:
            # Query with DNSSEC validation
            dns_request = dns.query.https(domain, dns.rdatatype.A, verify=False)
            if dns_request.flags & dns.flags.DO:
                dnssec_enabled = True
                findings.append("DNSSEC appears to be enabled")
        except Exception:
            pass
        
        # Risk assessment
        if not spf_configured:
            findings.append("⚠️ SPF not configured - email spoofing risk")
        if not dkim_configured:
            findings.append("⚠️ DKIM not configured - email authentication weak")
        if not dmarc_configured:
            findings.append("⚠️ DMARC not configured - no email policy enforcement")
        if not dnssec_enabled:
            findings.append("⚠️ DNSSEC not enabled - DNS spoofing risk")
        
        return {
            "domain": domain,
            "dns_records": dns_records,
            "spf_configured": spf_configured,
            "dkim_configured": dkim_configured,
            "dmarc_configured": dmarc_configured,
            "dnssec_enabled": dnssec_enabled,
            "findings": findings,
            "error": None,
        }
    
    except Exception as e:
        return {
            "domain": domain,
            "dns_records": {},
            "spf_configured": False,
            "dkim_configured": False,
            "dmarc_configured": False,
            "dnssec_enabled": False,
            "findings": [f"Error during DNS scan: {str(e)}"],
            "error": str(e),
        }


def scan_dns_batch(domains: List[str]) -> List[Dict]:
    """
    Scan multiple domains for DNS configurations.
    
    Args:
        domains: List of target domains
        
    Returns:
        List of scan results
    """
    
    return [scan_dns(domain) for domain in domains]
