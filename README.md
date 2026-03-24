# Multi-Vector Risk Analysis of 100,000 Companies: Vulnerability Overview

**Master's Project — Informatics (Cybersecurity)**
**Author:** Anurag Paudel | **Supervisor:** Dr Bhupendra Acharya | **Date:** March 2026

---

## Project Summary

This project conducts a large-scale passive security analysis of 100,000 web domains
sourced from the Tranco top-1M ranking list (ranks 500,000–600,000). It measures the
prevalence of missing HTTP security response headers and maps absences to known 2025
web attack techniques including XS-Leaks, Parser Differentials, Cache Poisoning, and
HTTP/2 abuse vectors. All scanning is entirely passive — no payloads are sent and no
systems are exploited.

---

## Repository Structure
```
web-security-header-analysis/
│
├── README.md                  # This file
├── requirements.txt           # Python dependencies
│
├── data/
│   └── tranco_500k_600k.csv   # Domain list (Tranco ranks 500k–600k)
│
├── src/
│   ├── download_tranco.py     # Step 1: Download and slice Tranco list
│   ├── scanner.py             # Step 2: Async HTTP header scanner
│   ├── scoring.py             # Step 3: Risk scoring model
│   └── analysis.py            # Step 4: Statistical analysis and charts
│
├── results/
│   └── scan_results.db        # SQLite database (generated after scan)
│
└── docs/
    └── project_report.md      # Full project report
```

---

## Progress

- [x] Development environment set up (WSL2 + Python 3.11)
- [x] Tranco list downloaded and sliced (ranks 500k–600k)
- [x] Basic scanner prototype written and tested
- [ ] Full scan of 100,000 domains
- [ ] Risk scoring model finalized
- [ ] Statistical analysis and visualizations
- [ ] Final report written

---

## Setup Instructions

### Prerequisites

- Windows 11 with WSL2 (Ubuntu 24.04)
- Python 3.11+
- Git

### Installation
```bash
# Clone the repository
git clone https://github.com/YOURUSERNAME/web-security-header-analysis.git
cd web-security-header-analysis

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Running the scanner
```bash
# Step 1: Download Tranco list
python src/download_tranco.py

# Step 2: Run the scanner — test with 100 domains first
python src/scanner.py --input data/tranco_500k_600k.csv --limit 100

# Step 3: Score results
python src/scoring.py

# Step 4: Generate analysis charts
python src/analysis.py
```

---

## Security Headers Analysed

| Header | Attack Mitigated | Risk Weight |
|---|---|---|
| Content-Security-Policy | XSS, Parser Differentials | 3 |
| Strict-Transport-Security | MITM, HTTP/2 abuse | 3 |
| Cross-Origin-Resource-Policy | XS-Leaks | 3 |
| Cross-Origin-Embedder-Policy | XS-Leaks | 3 |
| Cross-Origin-Opener-Policy | XS-Leaks | 3 |
| X-Frame-Options | Clickjacking | 2 |
| X-Content-Type-Options | MIME confusion | 2 |
| Cache-Control | Cache poisoning | 2 |
| Referrer-Policy | Information leakage | 1 |
| Permissions-Policy | Feature abuse | 1 |

**Maximum possible risk score: 23** (all headers missing)

---

## Attack Technique Mapping

| Attack Technique | Headers That Mitigate It |
|---|---|
| XS-Leaks | CORP, COEP, COOP |
| Parser Differentials | CSP, X-Content-Type-Options |
| Cache Poisoning | Cache-Control |
| MITM / HTTP downgrade | HSTS |
| Clickjacking | X-Frame-Options |

---

## Ethical Statement

This study is entirely passive. Only publicly available HTTP response headers are
collected. No attack payloads are sent, no systems are exploited, and no credentials
or personal data are accessed. The research complies with responsible disclosure norms.

---

## License

For academic research purposes only — [Your University Name], 2026.
