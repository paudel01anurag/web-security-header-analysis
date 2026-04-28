"""
scan_ssl.py
-----------
Passively scans SSL/TLS certificate validity, supported protocols, and
cipher strength for a target domain.

This module performs a single TLS handshake on port 443 (the same handshake
any normal HTTPS client makes) and parses the certificate the server presents.
Because we use a tolerant SSL context, we successfully complete the handshake
even against expired / self-signed / mismatched-name servers — and then parse
the raw DER bytes with `cryptography` so we can still see and report the
problems.

Returned schema (stable contract for scanner_engine and risk_scorer):
    {
        "domain": str,
        "certificate": {
            "subject_cn": str | None,
            "issuer_cn": str | None,
            "issuer_org": str | None,
            "valid_from": str | None,         # ISO 8601
            "valid_until": str | None,        # ISO 8601
            "days_until_expiry": int | None,  # negative = expired
            "is_expired": bool,
            "is_self_signed": bool,
            "san": [str, ...],
            "serial_number": str | None,
            "signature_algorithm": str | None,
        },
        "protocol_negotiated": str | None,    # e.g. "TLSv1.3"
        "cipher_suite": str | None,
        "cipher_bits": int | None,
        "tls_versions_supported": [str, ...],
        "weaknesses": [str, ...],
        "findings": [str, ...],
        "error": str | None,
    }
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID, ExtensionOID


WEAK_CIPHER_FRAGMENTS = ("RC4", "MD5", "DES", "3DES", "NULL", "EXPORT", "ANON")

TLS_VERSIONS_TO_PROBE = [
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
]
WEAK_TLS_VERSIONS = {"TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"}

DEFAULT_TIMEOUT = 8


def _empty_result(domain: str, error: str) -> Dict:
    return {
        "domain": domain,
        "certificate": {
            "subject_cn": None,
            "issuer_cn": None,
            "issuer_org": None,
            "valid_from": None,
            "valid_until": None,
            "days_until_expiry": None,
            "is_expired": False,
            "is_self_signed": False,
            "san": [],
            "serial_number": None,
            "signature_algorithm": None,
        },
        "protocol_negotiated": None,
        "cipher_suite": None,
        "cipher_bits": None,
        "tls_versions_supported": [],
        "weaknesses": [],
        "findings": [],
        "error": error,
    }


def _name_attribute(name: x509.Name, oid) -> Optional[str]:
    try:
        attrs = name.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else None
    except Exception:  # noqa: BLE001
        return None


def _parse_der_certificate(der_bytes: bytes) -> Dict:
    """Parse a DER-encoded x509 cert into our flat dict shape."""
    cert = x509.load_der_x509_certificate(der_bytes, backend=default_backend())

    subject_cn = _name_attribute(cert.subject, NameOID.COMMON_NAME)
    issuer_cn = _name_attribute(cert.issuer, NameOID.COMMON_NAME)
    issuer_org = _name_attribute(cert.issuer, NameOID.ORGANIZATION_NAME)

    # Use UTC-aware comparisons. cryptography returns naive UTC datetimes
    # via the legacy properties; the new `*_utc` properties are tz-aware.
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_until_expiry = (not_after - now).days
    is_expired = not_after < now
    is_self_signed = cert.subject == cert.issuer

    san_entries: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_entries = [v for v in san_ext.value.get_values_for_type(x509.DNSName)]
    except (x509.ExtensionNotFound, ValueError):
        pass

    sig_algorithm = None
    try:
        sig_algorithm = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    except Exception:  # noqa: BLE001
        sig_algorithm = None

    return {
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "issuer_org": issuer_org,
        "valid_from": not_before.isoformat(),
        "valid_until": not_after.isoformat(),
        "days_until_expiry": days_until_expiry,
        "is_expired": is_expired,
        "is_self_signed": is_self_signed,
        "san": san_entries,
        "serial_number": format(cert.serial_number, "x"),
        "signature_algorithm": sig_algorithm,
    }


def _probe_tls_versions(domain: str, timeout: int) -> List[str]:
    """Discover which TLS versions the server accepts."""
    supported: List[str] = []
    for label, version in TLS_VERSIONS_TO_PROBE:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = version
                ctx.maximum_version = version
            except (ValueError, AttributeError):
                continue
            with socket.create_connection((domain, 443), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                    actual = tls.version()
                    if actual and actual not in supported:
                        supported.append(actual)
        except (ssl.SSLError, socket.timeout, socket.gaierror, OSError):
            continue
    return supported


def _strict_verify_outcome(domain: str, port: int, timeout: int) -> Optional[str]:
    """
    Return None if a strict (cert-validating) handshake succeeds.
    Otherwise return a short reason string (e.g. "expired", "self-signed",
    "hostname mismatch", "untrusted root", or the raw error).
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain):
                return None
    except ssl.SSLCertVerificationError as e:
        # `verify_message` is set in 3.8+ and is the clean reason text.
        msg = (getattr(e, "verify_message", None) or str(e) or "").lower()
        if "expired" in msg:
            return "expired"
        if "self-signed" in msg or "self signed" in msg:
            return "self-signed"
        if "hostname mismatch" in msg or "doesn't match" in msg:
            return "hostname mismatch"
        if "unable to get local issuer" in msg or "untrusted" in msg:
            return "untrusted issuer"
        return msg or "verify failed"
    except (ssl.SSLError, socket.error, OSError) as e:
        return f"handshake failed: {e}"


def scan_ssl(domain: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> Dict:
    """Synchronous TLS scan; designed for asyncio.to_thread invocation."""
    findings: List[str] = []
    weaknesses: List[str] = []

    try:
        # Tolerant context so the handshake works even with a bad cert chain.
        primary_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        primary_ctx.check_hostname = False
        primary_ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((domain, port), timeout=timeout) as raw_sock:
            with primary_ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                negotiated = tls_sock.version()
                cipher_info = tls_sock.cipher() or (None, None, None)
                cipher_name, _proto_str, cipher_bits = cipher_info
                der_bytes = tls_sock.getpeercert(binary_form=True)

        if not der_bytes:
            return _empty_result(domain, "Server presented no certificate")

        cert = _parse_der_certificate(der_bytes)

        # Strict verify — tells us *why* a cert is bad if it is.
        strict_reason = _strict_verify_outcome(domain, port, timeout)
        if strict_reason is None:
            findings.append("Certificate passes strict verification")
        else:
            weaknesses.append(f"Strict verification failed: {strict_reason}")

        # Validity-window weaknesses
        if cert["is_expired"]:
            weaknesses.append("Certificate has expired")
        elif cert["days_until_expiry"] is not None and cert["days_until_expiry"] < 30:
            weaknesses.append(f"Certificate expires in {cert['days_until_expiry']} day(s)")
        if cert["is_self_signed"]:
            weaknesses.append("Self-signed certificate")

        # Cipher and protocol weaknesses
        if cipher_name:
            upper = cipher_name.upper()
            if any(frag in upper for frag in WEAK_CIPHER_FRAGMENTS):
                weaknesses.append(f"Weak cipher in use: {cipher_name}")
            if cipher_bits is not None and cipher_bits < 128:
                weaknesses.append(f"Low encryption strength: {cipher_bits} bits")
        if negotiated in WEAK_TLS_VERSIONS:
            weaknesses.append(f"Negotiated weak TLS version: {negotiated}")

        supported_versions = _probe_tls_versions(domain, timeout)
        for v in supported_versions:
            if v in WEAK_TLS_VERSIONS:
                weaknesses.append(f"Weak TLS version still enabled: {v}")

        findings.append(f"Negotiated {negotiated} with cipher {cipher_name}")
        if supported_versions:
            findings.append(f"Server accepts: {', '.join(supported_versions)}")
        if cert["valid_until"]:
            findings.append(f"Certificate valid until {cert['valid_until'][:10]}")

        return {
            "domain": domain,
            "certificate": cert,
            "protocol_negotiated": negotiated,
            "cipher_suite": cipher_name,
            "cipher_bits": cipher_bits,
            "tls_versions_supported": supported_versions,
            "weaknesses": weaknesses,
            "findings": findings,
            "error": None,
        }

    except socket.gaierror:
        return _empty_result(domain, f"DNS resolution failed for {domain}")
    except socket.timeout:
        return _empty_result(domain, f"Timed out connecting to {domain}:{port}")
    except ConnectionRefusedError:
        return _empty_result(domain, f"Connection refused on {domain}:{port}")
    except ssl.SSLError as e:
        return _empty_result(domain, f"SSL handshake failed: {e}")
    except OSError as e:
        return _empty_result(domain, f"OS error: {e}")
    except Exception as e:  # noqa: BLE001
        return _empty_result(domain, f"Unexpected SSL scan error: {e}")


# Backward-compatible alias
get_certificate_info = scan_ssl


def scan_ssl_batch(domains: List[str]) -> List[Dict]:
    """Sequential helper for tests; engine drives concurrency via to_thread."""
    return [scan_ssl(d) for d in domains]
