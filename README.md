# web-security-header-analysis
# Multi-Vector Risk Analysis of 100,000 Companies: Vulnerability Overview
Master's Project — Informatics
Author: Anurag Paudel  |  **Supervisor:** Dr Bhupendra Acharya  |  Date: 24 March 2026

## Project Summary
This project conducts a large-scale passive security analysis of 100,000 web domains sourced from the Tranco top-1M ranking list (ranks 500,000–600,000). It measures the prevalence of missing HTTP security response headers and maps absences to known 2025 web attack techniques, including XS-Leaks, Parser Differentials, Cache Poisoning, and HTTP/2 abuse vectors. All scanning is entirely passive — no payloads are sent and no systems are exploited.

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

## Progress
DONE
Development environment set up (WSL2 + Python 3.11)
DONE
Tranco list downloaded and sliced (ranks 500k–600k)
DONE
Basic scanner prototype written and tested    
NEXT
Full scan of 100,000 domains
NEXT
Risk scoring and analysis
NEXT
Final report

## Setup Instructions
git clone → python3 -m venv venv → source venv/bin/activate → pip install -r requirements.txt
