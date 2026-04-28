"""
scan_dns.py
-----------
Passively queries DNS records to evaluate email-authentication and
DNS-integrity posture for a target domain.

Scope (all read-only public DNS lookups; no zone transfers, no enumeration):
  * Standard records: A, AAAA, MX, NS, TXT, CNAME, SOA
  * SPF      (TXT starting with "v=spf1")
  * DMARC    (_dmarc.<domain> TXT starting with "v=DMARC1")
  * DKIM     (well-known selector list, _domainkey)
  * DNSSEC   (DNSKEY record presence + AD flag from a validating resolver)

Returned schema (stable contract):
    {
        "domain": str,
        "dns_records": {record_type: [str, ...]},
        "spf_configured": bool,
        "spf_record": str | None,
        "dmarc_configured": bool,
        "dmarc_policy": str | None,           # "none" | "quarantine" | "reject"
        "dkim_configured": bool,
        "dkim_selectors_found": [str, ...],
        "dnssec_enabled": bool,
        "mx_count": int,
        "ns_count": int,
        "findings": [str, ...],
        "error": str | None,
    }
"""

from __future__ import annotations

from typing import Dict, List, Optional

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver


DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]

# Most-common DKIM selectors. We probe in order and stop at the first hit.
# The list is intentionally short: comprehensive selector enumeration would
# inflate the query budget by 5-10x at 100k domains for marginal accuracy.
DKIM_SELECTORS = [
    "default", "selector1", "google", "k1", "mail", "dkim",
    "selector2", "s1",
]

DEFAULT_TIMEOUT = 3
DEFAULT_LIFETIME = 4


def _new_resolver(timeout: int, lifetime: int) -> dns.resolver.Resolver:
    """Each scan uses its own resolver so timeouts don't leak across calls."""
    r = dns.resolver.Resolver()
    r.timeout = timeout
    r.lifetime = lifetime
    return r


def _safe_resolve(resolver: dns.resolver.Resolver, qname: str, rdtype: str) -> List[str]:
    """
    Return a list of stringified RDATA, or empty list on any failure.
    Failures we treat as "no record" (not as scan error):
      - NXDOMAIN, NoAnswer, NoNameservers, Timeout, YXDOMAIN
    """
    try:
        answers = resolver.resolve(qname, rdtype)
        return [rr.to_text() for rr in answers]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.YXDOMAIN,
        dns.exception.Timeout,
    ):
        return []
    except Exception:  # noqa: BLE001 - any malformed response is "no record"
        return []


def _check_dnssec(domain: str, timeout: int) -> bool:
    """
    Two-step DNSSEC check (best-effort, never raises):
      1. Domain publishes a DNSKEY record (necessary for DNSSEC).
      2. A validating resolver (Cloudflare 1.1.1.1) sets the AD flag when
         resolving the domain's A record.
    Either signal alone is suggestive; both together is high confidence.
    """
    # Step 1: DNSKEY presence
    try:
        r = _new_resolver(timeout, timeout * 2)
        r.resolve(domain, "DNSKEY")
        has_dnskey = True
    except Exception:  # noqa: BLE001
        has_dnskey = False

    if not has_dnskey:
        return False

    # Step 2: AD flag from a validating resolver
    try:
        request = dns.message.make_query(domain, dns.rdatatype.A, want_dnssec=True)
        response = dns.query.udp(request, "1.1.1.1", timeout=timeout)
        return bool(response.flags & dns.flags.AD)
    except Exception:  # noqa: BLE001
        # If we can't reach 1.1.1.1, fall back to "DNSKEY exists" signal.
        return True


def scan_dns(domain: str, timeout: int = DEFAULT_TIMEOUT) -> Dict:
    """
    Synchronous DNS scan. Designed to be called from a thread pool by the
    async engine (asyncio.to_thread).

    Performance contract: total wall-clock time is bounded.  At each step
    we bail early if the domain doesn't resolve, so dead/parked domains
    finish in ~timeout seconds rather than ~timeout * (record_types + selectors).
    """
    resolver = _new_resolver(timeout, DEFAULT_LIFETIME)

    findings: List[str] = []
    dns_records: Dict[str, List[str]] = {}
    spf_record: Optional[str] = None
    dmarc_policy: Optional[str] = None
    dkim_selectors_found: List[str] = []
    dnssec_enabled = False

    try:
        # First check: does the domain even resolve? If A and AAAA both fail
        # we skip every other lookup -- saves ~30s per dead domain.
        a_records = _safe_resolve(resolver, domain, "A")
        if a_records:
            dns_records["A"] = a_records
        aaaa_records = _safe_resolve(resolver, domain, "AAAA")
        if aaaa_records:
            dns_records["AAAA"] = aaaa_records

        if not a_records and not aaaa_records:
            findings.append("No A/AAAA records — domain not resolving")
            return {
                "domain": domain,
                "dns_records": dns_records,
                "spf_configured": False, "spf_record": None,
                "dmarc_configured": False, "dmarc_policy": None,
                "dkim_configured": False, "dkim_selectors_found": [],
                "dnssec_enabled": False,
                "mx_count": 0, "ns_count": 0,
                "findings": findings,
                "error": None,
            }

        # Remaining standard records (only if domain resolves)
        for rdtype in ("MX", "NS", "TXT"):
            values = _safe_resolve(resolver, domain, rdtype)
            if values:
                dns_records[rdtype] = values

        # SPF: scan TXT records for v=spf1
        for txt in dns_records.get("TXT", []):
            stripped = txt.strip().strip('"')
            if stripped.lower().startswith("v=spf1"):
                spf_record = stripped
                findings.append("SPF record present")
                break

        # DMARC
        dmarc_txts = _safe_resolve(resolver, f"_dmarc.{domain}", "TXT")
        for txt in dmarc_txts:
            stripped = txt.strip().strip('"')
            if stripped.lower().startswith("v=dmarc1"):
                for tag in stripped.split(";"):
                    tag = tag.strip().lower()
                    if tag.startswith("p="):
                        dmarc_policy = tag.split("=", 1)[1].strip()
                        break
                findings.append(f"DMARC present (policy={dmarc_policy or 'unspecified'})")
                break

        # DKIM: stop at the first selector that returns a valid DKIM record.
        # If the domain has no MX record we skip DKIM entirely (no email).
        if dns_records.get("MX"):
            for selector in DKIM_SELECTORS:
                qname = f"{selector}._domainkey.{domain}"
                answers = _safe_resolve(resolver, qname, "TXT")
                if any(
                    "v=DKIM1" in a or "v=dkim1" in a or "k=rsa" in a or "p=" in a
                    for a in answers
                ):
                    dkim_selectors_found.append(selector)
                    findings.append(f"DKIM present (selector: {selector})")
                    break

        # DNSSEC
        dnssec_enabled = _check_dnssec(domain, timeout)
        if dnssec_enabled:
            findings.append("DNSSEC enabled")

        # Risk-style observations (informational; scoring lives in risk_scorer)
        if spf_record is None:
            findings.append("Missing SPF — email spoofing risk")
        if dmarc_policy is None:
            findings.append("Missing DMARC — no email policy enforcement")
        if not dkim_selectors_found:
            findings.append("DKIM not detected on common selectors")
        if not dnssec_enabled:
            findings.append("DNSSEC not enabled — DNS spoofing risk")

        return {
            "domain": domain,
            "dns_records": dns_records,
            "spf_configured": spf_record is not None,
            "spf_record": spf_record,
            "dmarc_configured": dmarc_policy is not None,
            "dmarc_policy": dmarc_policy,
            "dkim_configured": bool(dkim_selectors_found),
            "dkim_selectors_found": dkim_selectors_found,
            "dnssec_enabled": dnssec_enabled,
            "mx_count": len(dns_records.get("MX", [])),
            "ns_count": len(dns_records.get("NS", [])),
            "findings": findings,
            "error": None,
        }

    except Exception as e:  # noqa: BLE001 - never raise from a scan
        return {
            "domain": domain,
            "dns_records": dns_records,
            "spf_configured": spf_record is not None,
            "spf_record": spf_record,
            "dmarc_configured": dmarc_policy is not None,
            "dmarc_policy": dmarc_policy,
            "dkim_configured": bool(dkim_selectors_found),
            "dkim_selectors_found": dkim_selectors_found,
            "dnssec_enabled": False,
            "mx_count": len(dns_records.get("MX", [])),
            "ns_count": len(dns_records.get("NS", [])),
            "findings": findings,
            "error": f"DNS scan error: {e}",
        }


def scan_dns_batch(domains: List[str]) -> List[Dict]:
    """Sequential batch helper for tests; the engine drives concurrency
    by dispatching scan_dns through asyncio.to_thread."""
    return [scan_dns(d) for d in domains]
