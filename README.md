# 🛡️ Database Lab: Security Header Analysis (Pilot Study)
**Course:** Database Management Systems | **Assignment:** Pilot Scoring & Data Visualization
**Focus:** Tranco Top 1M (500k–600k Range) | **Model:** Multi-Vector Risk Assessment

---

## 📋 Lab Overview
This lab processes raw HTTP header scan results for 100,000 domains. It utilizes a **Multi-Vector Risk Model** to calculate a "Security GPA" for each site based on the presence of critical security headers. This current version represents a **Pilot Study** (Proof of Concept) used to validate the database pipeline and scoring logic before scaling to a production-level scan.

---

## ✅ Progress Tracking

### **Phase 1: Pilot Study (Current)**
- [x] Lab environment set up (WSL2 + Python 3.12)
- [x] Local virtual environment configured inside `/pilot` directory
- [x] Tranco list segmented (ranks 500,000–600,000)
- [x] Raw header data collected and stored in `pilot_results.csv`
- [x] Multi-Vector Risk scoring logic implemented in Python
- [x] Statistical analysis and 6-chart visualization pipeline completed
- [x] Automated PDF report generation finalized

### **Phase 2: Production Scale (Upcoming)**
- [ ] Present Pilot findings for **"Green Signal"** review with professor
- [ ] Scale pipeline to the full 100,000 domain dataset
- [ ] Migrate data processing to **SQLite** for high-volume query performance
- [ ] Perform comparative analysis between the Pilot segment and the full dataset
- [ ] Final Lab Report and Methodology submission

---

## 📂 Repository Structure
```text
PROJECTFILES/
├── .venv/                       # Global environment (Root)
├── pilot/                       # ACTIVE: Pilot Study Workspace
│   ├── venv/                    # Local environment for pilot scripts
│   ├── visualizations/          # Generated analytical charts (PNG)
│   ├── pilot_results.csv        # Raw input data (Segmented)
│   ├── pilot_scored_results.csv # Processed data with GPA scores
│   ├── pilot_scoring_report.pdf # Final compiled report
│   ├── pilot_scoring_report.txt # Statistical summary text file
│   └── pilot_scoring.py         # Main analysis pipeline script
├── data/
│   └── tranco_500k_600k.csv     # Source domain list
├── .gitignore                  # Excludes venv/ and pilot_archive/
├── download_tranco.py           # Data acquisition script
├── scanner.py                   # Async header collection script
├── requirements.txt             # Python dependencies
└── README.md                    # Lab Documentation


### Prerequisites

- Windows 11 with WSL2 (Ubuntu 24.04)
- Python 3.11+
- Git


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

## Security Headers Analysed

| Header | Attack Mitigated | GPA Weight |
| :--- | :--- | :--- |
| Content-Security-Policy | XSS, Parser Differentials | 2.0 |
| Strict-Transport-Security | MITM, Protocol Downgrades | 2.0 |
| X-Frame-Options | Clickjacking | 1.5 |
| X-Content-Type-Options | MIME confusion | 1.5 |
| Permissions-Policy | Feature abuse | 1.5 |
| Referrer-Policy | Information leakage | 1.0 |
| Cache-Control | Cache poisoning | 1.0 |
| Cross-Origin-Resource-Policy | XS-Leaks | 1.0 |
| Cross-Origin-Embedder-Policy | XS-Leaks | 1.0 |
| Cross-Origin-Opener-Policy | XS-Leaks | 1.0 |

### Attack Technique Mapping

| Attack Technique | Headers That Mitigate It |
| :--- | :--- |
| **XS-Leaks** | CORP, COEP, COOP |
| **Parser Differentials** | CSP, X-Content-Type-Options |
| **Cache Poisoning** | Cache-Control |
| **MITM / HTTP downgrade** | Strict-Transport-Security (HSTS) |
| **Clickjacking** | X-Frame-Options |

## Ethical Statement

This study is entirely passive. Only publicly available HTTP response headers are
collected. No attack payloads are sent, no systems are exploited, and no credentials
or personal data are accessed. The research complies with responsible disclosure norms.

