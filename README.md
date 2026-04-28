# Multi-Vector Risk Analysis of 100,000 Companies: Vulnerability Overview

**Course:** Master's Final Project
**Dataset:** Tranco Top 1M (subset: ranks 500,000 – 600,000)
**Model:** Multi-Vector Risk Assessment (CVSS-inspired weighting)

---

## Overview

This project conducts a large-scale **passive** security analysis of 100,000
mid-tier websites. For each domain it evaluates five independent vectors —
HTTP security headers, DNS / email-authentication posture, SSL/TLS
certificate health, attack surface (subdomains via Certificate Transparency),
and third-party dependencies — and produces a composite risk score out of 100.

The pipeline is built for a 100,000-domain run: every domain is fully scanned
end-to-end then committed to SQLite, so an interrupted run never loses
progress and can be resumed at any time.

---

## Progress Tracking

### Phase 1 — Pilot Study (complete)
- [x] Lab environment configured (Windows + Python 3.13 / WSL2 + Python 3.12)
- [x] Tranco list downloaded and sliced (ranks 500k–600k)
- [x] Pilot run on 100 domains with header-only scanner
- [x] Multi-Vector Risk model designed and weights justified
- [x] 6-chart visualization pipeline + automated PDF report

### Phase 2 — Multi-Vector Engine Hardening (complete)
- [x] Five-vector scanner modules rewritten and stabilized
- [x] Per-domain pipeline with hard timeouts and resumable SQLite writes
- [x] Pre-flight validator that exercises every vector against known-good
      targets before any large run
- [x] Per-domain JSON exporter and composite multi-vector scorer
- [x] All active scanning removed (port scans, endpoint probes) — the
      scanner is now strictly passive in line with the ethical statement

### Phase 3 — Production Run (next)
- [ ] 100-domain Beta validation on the new engine
- [ ] Full 100,000-domain scan
- [ ] Comparative analysis: pilot (header-only) vs full multi-vector
- [ ] Final lab report and methodology submission

---

## Repository Structure

```text
PROJECTFILES/
├── core/                          # Active engines and scoring
│   ├── scanner_engine.py          # ★ Multi-vector orchestrator (production)
│   ├── preflight.py               # ★ Run BEFORE any large scan
│   ├── export_json.py             # SQLite -> per-domain JSON exporter
│   ├── multi_vector_scorer.py     # Composite risk scoring (5 vectors)
│   ├── risk_scorer.py             # Pilot scorer (header CSV input)
│   ├── download_tranco.py         # Download + slice Tranco top-1M
│   └── modules/                   # The 5 sensors
│       ├── scan_headers.py        # 1. HTTP security headers + shared homepage fetch
│       ├── scan_dns.py            # 2. SPF / DMARC / DKIM / DNSSEC
│       ├── scan_ssl.py            # 3. TLS handshake + cert (parsed via cryptography)
│       ├── scan_attack_surf.py    # 4. Passive: crt.sh + robots.txt + security.txt
│       └── scan_deps.py           # 5. Third-party scripts + SRI compliance
├── data/
│   └── tranco_500k_600k.csv       # Source domain list (100k subset)
├── pilot/                         # Phase-1 audit trail (do not modify)
│   ├── pilot_results.csv
│   ├── pilot_scored_results.csv
│   ├── pilot_scoring.py
│   ├── pilot_scoring_report.txt
│   ├── pilot_scoring_report.pdf
│   └── visualizations/            # 6 PNG charts from the pilot
├── results/                       # Live SQLite DB and scoring artifacts
│   ├── scan_results.db            # Multi-vector results
│   ├── multi_vector_scored.csv    # Per-domain composite + tier
│   └── multi_vector_summary.json  # Aggregate statistics
├── output/
│   └── full/                      # Per-domain JSON exports for spot-checking
├── project_constitution.md        # Project specification
├── requirements.txt
└── README.md
```

---

## Setup

### Prerequisites
- Python **3.11+** (tested on 3.13 on Windows and 3.12 on WSL2 Ubuntu)
- ~500 MB free disk for the full SQLite database
- Internet access (DNS, HTTPS, crt.sh)

### Install
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / WSL:
source .venv/bin/activate

pip install -r requirements.txt
```

### One-time data prep
```bash
python core/download_tranco.py
```

---

## How to Run a Scan

The launch checklist is **always**: pre-flight → small beta → full run → score → export.

### 1. Pre-flight (run before every large scan)
Validates each of the 5 vectors against known-good targets
(google.com, github.com, cloudflare.com, expired.badssl.com, …) and
prints a green/red verdict.

```bash
python core/preflight.py
```

### 2. Beta scan (100 domains, ~3-5 minutes)
```bash
python core/scanner_engine.py --input data/tranco_500k_600k.csv --limit 100
```

Useful flags:
- `--concurrency 30` — number of in-flight domains (default 30)
- `--per-domain-timeout 90` — hard ceiling per domain in seconds
- `--db results/scan_results.db` — SQLite output path

### 3. Full 100k scan (resumable)
```bash
python core/scanner_engine.py --input data/tranco_500k_600k.csv
```

Safe to Ctrl-C at any time. Resume with:
```bash
python core/scanner_engine.py --input data/tranco_500k_600k.csv --resume
```

### 4. Compute composite risk scores
```bash
python core/multi_vector_scorer.py
```

Writes `results/multi_vector_scored.csv` (one row per domain) and
`results/multi_vector_summary.json` (aggregate stats).

### 5. Export per-domain JSON for spot-checking / presentation
```bash
# Sample of 25 from the latest run
python core/export_json.py --sample 25

# Specific domain(s)
python core/export_json.py --domain google.com --domain github.com

# Everything that's been scanned
python core/export_json.py
```

Files land in `output/full/<rank>_<domain>.json`.

---

## How to Inspect Results

Three layers, easiest to most powerful:

| Layer | Path | Best for |
|---|---|---|
| Per-domain JSON | `output/full/*.json` | Spot-checking one site, presentation |
| Run-level CSV | `results/multi_vector_scored.csv` | Sorting, ranking, charts |
| Raw SQLite DB | `results/scan_results.db` | Ad-hoc SQL queries |

The database has these tables:

- `scan_progress` — one row per domain (`status` = completed / timeout / error)
- `headers_scans`, `dns_scans`, `ssl_scans`, `attack_surface_scans`,
  `dependencies_scans` — one row per domain per vector
- `scan_errors` — every per-vector failure with class + message

Open with [DB Browser for SQLite](https://sqlitebrowser.org/) for a GUI,
or via `sqlite3 results/scan_results.db` from the CLI.

---

## Multi-Vector Risk Model

### Vector weights
| Vector | Weight | Rationale |
|---|---|---|
| HTTP Headers | 0.30 | Direct exploit vectors (XSS, clickjacking, MITM) |
| SSL / TLS    | 0.25 | MITM, expired certs, weak ciphers |
| DNS          | 0.20 | Email spoofing, DNS hijacking |
| Dependencies | 0.15 | Supply-chain risk, tracking |
| Attack Surface | 0.10 | Informational (passive recon only) |

Composite risk ∈ [0, 100] (higher = more risk). Tiers:
**Elite** < 20 · **Proactive** < 40 · **Basic** < 60 · **At Risk** < 80 · **Critical** ≥ 80.

### Security headers analysed
| Header | Attack Mitigated | Severity |
|---|---|---|
| Content-Security-Policy       | XSS, parser differentials      | Critical (2.0) |
| Strict-Transport-Security     | MITM, protocol downgrade       | Critical (2.0) |
| X-Frame-Options               | Clickjacking                   | High (1.5) |
| X-Content-Type-Options        | MIME confusion                 | High (1.5) |
| Permissions-Policy            | Feature abuse                  | High (1.5) |
| Referrer-Policy               | Information leakage            | Medium (1.0) |
| Cache-Control                 | Cache poisoning                | Medium (1.0) |
| Cross-Origin-Resource-Policy  | XS-Leaks                       | Medium (1.0) |
| Cross-Origin-Embedder-Policy  | XS-Leaks                       | Medium (1.0) |
| Cross-Origin-Opener-Policy   | XS-Leaks                       | Medium (1.0) |

### Attack-technique mapping
| Attack Technique | Headers / Controls That Mitigate It |
|---|---|
| **XS-Leaks**             | CORP, COEP, COOP |
| **Parser Differentials** | CSP, X-Content-Type-Options |
| **Cache Poisoning**      | Cache-Control |
| **MITM / HTTP downgrade**| HSTS |
| **Clickjacking**         | X-Frame-Options |
| **Email spoofing**       | SPF, DKIM, DMARC |
| **DNS spoofing**         | DNSSEC |

---

## Ethical Statement

This study is **entirely passive**. Only publicly available HTTP response
headers, DNS records, the public TLS handshake, public Certificate
Transparency log entries (crt.sh), and standard published files
(`/robots.txt`, `/.well-known/security.txt`) are collected.

**No payloads are sent, no systems are exploited, no credentials or personal
data are accessed**, and no port scanning or vulnerable-endpoint probing is
performed. The research complies with responsible-disclosure norms.

---

## License

For academic research purposes only.
