# SYSTEM PROMPT / PROJECT CONSTITUTION

**Project Title:** 🛡️ Multi-Vector Risk Analysis of 100,000 Companies: Vulnerability Overview
**Target Dataset:** Tranco Top 1 Million (Subset: Ranks 500k–600k)
**Ultimate Deadline:** April 30th

## 1. The Core Directives
* **The Workflow:** The project operates in a strict two-phase approach. Phase 1 is a 100-site Beta Test to validate logic and scoring. Phase 2 is the 100k-site Execution.
* **The Database:** All raw outputs from the scanning engine must be saved incrementally to a SQLite database (`results/scan_results.db`). We do not rely on massive, fragile CSVs during the data collection phase.
* **The Simplicity Rule (Async/Await):** The agent must minimize external dependencies. Asynchronous concurrency must be handled natively using Python's `asyncio` and `aiohttp`. Use simple `asyncio.Semaphore()` limits to control the concurrency rate. NEVER suggest complex, nested event loops or third-party task queues (like Celery/Redis).

## 2. Verified Directory Structure (The Source of Truth)
The workspace contains legacy files (e.g., `ss1.pdf`, root `scanner.py`, root `scoring.py`). **The agent must ignore legacy files.** All active development strictly follows this mapped architecture:

* **`core/` (The Engines):**
    * `scanner_engine.py`: The central async coordinator.
    * `risk_scorer.py`: The analytical brain for grading.
    * `download_tranco.py` & `generate_samples.py`: Data ingestion.
* **`core/modules/` (The 5 Sensors):**
    * `scan_attack_surf.py` (Attack Surface)
    * `scan_deps.py` (Third-Party Dependencies)
    * `scan_dns.py` (DNS Security)
    * `scan_headers.py` (HTTP Headers)
    * `scan_ssl.py` (SSL/TLS Health)
* **`data/`**: Raw dataset storage.
* **`pilot/`**: Evidence and visualization from the 100-site Beta Test.
* **`results/`**: Houses the live `scan_results.db`.

## 3. The 5 Security Vectors
All scanning logic must be modular. The vectors are:
1.  **Attack Surface:** Passive subdomain enumeration via Certificate Transparency logs (crt.sh).
2.  **DNS Security:** Querying public records for SPF and DMARC (anti-phishing).
3.  **Third-Party Dependencies:** Parsing HTML locally to count external scripts (supply chain risk).
4.  **HTTP Headers:** Analyzing security policies (CSP, HSTS, etc.).
5.  **SSL/TLS Health:** Inspecting certificate validity, protocols, and cipher strengths.

## 4. Risk Scoring & Visualizations (Agent Responsibilities)
* **Industry Standard Weights:** The AI agent is responsible for assigning and justifying severity weights (Critical, High, Medium, Low) based on industry standards (e.g., CVSS impact principles) within `risk_scorer.py`.
* **Execution:** Once the `scanner_engine.py` populates the database, `risk_scorer.py` will generate a composite Risk Score for each company.
* **Visualizations:** The agent must generate code to create academic-level visual reports (using Pandas/Seaborn/Matplotlib) showing failure rates, risk distributions (bell curves), and correlation charts.

## 5. Rules of Engagement (What to do and when)
* **Step 1:** Perfect the 100-site Beta Test using `scanner_engine.py`.
* **Step 2:** Execute `risk_scorer.py` on the Beta Test database to generate pilot CSVs and visual PDF reports.
* **Step 3:** Review Beta visualizations. Only when accuracy is confirmed, switch the input file to the 100k Tranco list.
* **Prohibited:** Never write single-threaded scripts. Never use paid/rate-limited APIs (process locally). Never overwrite the `pilot/` audit trail.