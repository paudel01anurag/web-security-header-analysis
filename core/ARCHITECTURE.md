# Multi-Vector Security Scanning Architecture

## Overview
The scanning engine now implements a **5-vector security assessment model** that evaluates domains across multiple attack surfaces:

1. **Headers** - HTTP security headers
2. **DNS** - Email authentication & domain security  
3. **SSL/TLS** - Certificate and encryption strength
4. **Attack Surface** - Exposed services and technologies
5. **Dependencies** - 3rd party risks and supply chain

---

## Module Descriptions

### 1. `scan_headers.py`
**Purpose**: Analyze HTTP security response headers

**Checks**:
- Content-Security-Policy (XSS protection)
- Strict-Transport-Security (MITM protection)
- X-Frame-Options (Clickjacking)
- X-Content-Type-Options (MIME sniffing)
- Referrer-Policy (Information leakage)
- Permissions-Policy (Feature abuse)
- CORS headers (Cross-origin attacks)
- Cache-Control (Data exposure)

**Output**:
```json
{
  "domain": "example.com",
  "status": 200,
  "headers_found": {"Content-Security-Policy": "default-src 'self'"},
  "headers_missing": ["Strict-Transport-Security", ...],
  "error": null
}
```

### 2. `scan_dns.py`
**Purpose**: Validate email authentication and domain security

**Checks**:
- SPF (Sender Policy Framework) configuration
- DKIM (DomainKeys Identified Mail) records
- DMARC (Domain-based Message Authentication) policy
- DNSSEC validation
- Standard DNS records (A, MX, NS, TXT)

**Output**:
```json
{
  "domain": "example.com",
  "dns_records": {"A": ["1.2.3.4"], "MX": ["mail.example.com"]},
  "spf_configured": true,
  "dkim_configured": true,
  "dmarc_configured": false,
  "dnssec_enabled": false,
  "findings": ["⚠️ DMARC not configured", "⚠️ DNSSEC not enabled"],
  "error": null
}
```

### 3. `scan_ssl.py`
**Purpose**: Assess SSL/TLS certificate and encryption strength

**Checks**:
- Certificate validity (not expired, proper CN/SAN)
- TLS version support (identify weak versions: SSLv3, TLSv1.0, TLSv1.1)
- Cipher suite strength (identify weak ciphers like RC4, 3DES)
- Certificate Transparency
- Certificate issuer and key strength

**Output**:
```json
{
  "domain": "example.com",
  "certificate": {
    "subject": "example.com",
    "valid_from": "2023-01-01",
    "valid_until": "2025-01-01",
    "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
    "cipher_bits": 256
  },
  "tls_versions": ["TLSv1.2", "TLSv1.3"],
  "weaknesses": ["⚠️ Certificate expires in 15 days"],
  "error": null
}
```

### 4. `scan_attack_surf.py`
**Purpose**: Identify exposed services and technologies

**Checks**:
- Open ports (HTTP, HTTPS, SSH, FTP, databases, etc.)
- Web server detection (Apache, Nginx, IIS, Cloudflare)
- CMS detection (WordPress, Joomla, Drupal)
- Framework detection (Django, Flask, Express, React)
- Vulnerable endpoints (/.env, /config.php, /.git, /admin)

**Output**:
```json
{
  "domain": "example.com",
  "open_ports": [
    {"port": 80, "service": "HTTP"},
    {"port": 443, "service": "HTTPS"}
  ],
  "web_server": "nginx/1.25.1",
  "cms_detected": ["WordPress"],
  "exposed_endpoints": ["/admin (401)", "/wp-admin (200)"],
  "findings": ["CMS detected: WordPress", "⚠️ 2 potentially vulnerable endpoints found"],
  "error": null
}
```

### 5. `scan_deps.py`
**Purpose**: Analyze 3rd party dependencies and supply chain risks

**Checks**:
- CDN usage (Cloudflare, Akamai, Fastly, etc.)
- Tracking/Analytics services (Google Analytics, Facebook Pixel, etc.)
- JavaScript library versions (jQuery, React, Angular, etc.)
- Subresource Integrity (SRI) implementation
- External resource counts

**Output**:
```json
{
  "domain": "example.com",
  "external_services": {
    "cdns": [{"name": "cloudflare", "url": "https://cdnjs.cloudflare.com/..."}],
    "tracking": [{"name": "google-analytics", "url": "https://google-analytics.com/..."}],
    "scripts": ["https://example.com/app.js"],
    "stylesheets": ["https://example.com/style.css"]
  },
  "js_libraries": [
    {"name": "jQuery", "version": "3.6.0"},
    {"name": "Bootstrap", "version": "5.1.3"}
  ],
  "cdns_used": ["cloudflare"],
  "tracking_domains": ["google-analytics"],
  "missing_sri": ["Found 5 external resources without SRI"],
  "findings": ["⚠️ 2 tracking services detected", "SRI not fully implemented"],
  "error": null
}
```

---

## Scanner Engine Orchestration

### Execution Flow
```
scanner_engine.py
    ├─ Parse arguments (domain list, limit, output DB)
    ├─ Load domain CSV
    │
    ├─ [Vector 1] Run headers scan on ALL domains
    │   └─ Populate headers_scans table
    │
    ├─ [Vector 2] Run DNS scan on ALL domains
    │   └─ Populate dns_scans table
    │
    ├─ [Vector 3] Run SSL scan on ALL domains
    │   └─ Populate ssl_scans table
    │
    ├─ [Vector 4] Run attack surface scan on ALL domains
    │   └─ Populate attack_surface_scans table
    │
    ├─ [Vector 5] Run dependency scan on ALL domains
    │   └─ Populate dependencies_scans table
    │
    └─ Report completion
```

### Database Schema

#### headers_scans
```sql
id, domain (UNIQUE), status, final_url, headers_found (JSON), 
headers_missing (JSON), error, scanned_at
```

#### dns_scans
```sql
id, domain (UNIQUE), dns_records (JSON), spf_configured (BOOL),
dkim_configured (BOOL), dmarc_configured (BOOL), dnssec_enabled (BOOL),
findings (JSON), error, scanned_at
```

#### ssl_scans
```sql
id, domain (UNIQUE), certificate (JSON), tls_versions (JSON),
weaknesses (JSON), findings (JSON), error, scanned_at
```

#### attack_surface_scans
```sql
id, domain (UNIQUE), open_ports (JSON), web_server,
technologies (JSON), cms_detected (JSON), exposed_endpoints (JSON),
findings (JSON), error, scanned_at
```

#### dependencies_scans
```sql
id, domain (UNIQUE), external_services (JSON), js_libraries (JSON),
cdns_used (JSON), tracking_domains (JSON), missing_sri (JSON),
findings (JSON), error, scanned_at
```

---

## Usage

### Basic Scan (Test with 10 domains)
```bash
python core/scanner_engine.py --input data/tranco_500k_600k.csv --limit 10
```

### Full Scan
```bash
python core/scanner_engine.py --input data/tranco_500k_600k.csv
```

### Custom Output Location
```bash
python core/scanner_engine.py --input data/tranco_500k_600k.csv --db results/my_scan.db
```

---

## Dependencies
Add to `requirements.txt`:
```
aiohttp>=3.8.0
pandas>=1.3.0
dnspython>=2.3.0
tqdm>=4.62.0
```

Install:
```bash
pip install -r requirements.txt
```

---

## Next Steps
1. **Scoring Logic**: Implement multi-vector risk scoring (0-100 per domain)
2. **Aggregation**: Create `risk_scorer.py` to combine all vectors into a single risk score
3. **Reporting**: Update `risk_scorer.py` to generate comprehensive PDF reports
4. **Analysis**: Compare pilot (headers-only) with multi-vector results

---

## Architecture Notes

### Per-Vector Processing
- Each vector runs **sequentially** across ALL domains before proceeding to next
- This allows for:
  - Progressive monitoring
  - Early error detection
  - Resource optimization (separate timeouts per vector type)

### Result Format Consistency
- Every module returns: `domain`, `findings` (list), `error` (if applicable)
- Vector-specific data stored as JSON in database
- Enables easy querying and aggregation

### Scalability
- Batch processing ready for 100K domains
- Separate tables prevent performance bottlenecks
- Can pause/resume scanning per vector
