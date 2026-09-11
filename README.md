# Multi-Vector Security Posture of the Mid-Popularity Web

A passive five-vector security assessment of **99,987 domains**, built as the final project
for an M.S. in Informatics (Cybersecurity) at the University of Louisiana at Lafayette.

Each domain is evaluated independently across HTTP security headers, DNS and email
authentication, TLS configuration, attack surface via Certificate Transparency, and
third-party dependency integrity, then combined into a composite risk score using
CVSS-inspired weighting.

**Dataset:** Tranco ranks 500,001–600,000, scanned May 2026
**Coverage:** 99,987 of 100,001 domains completed all five vectors (99.99%)

**[Full findings report](analysis/findings.md)** ·
**[Figures](analysis/figures/)** ·
**[Data tables](analysis/tables/)** ·
**[Final report (PDF)](Anurag_Paudel_Final_Report_Masters_Project.pdf)**

---

## Headline findings

**Subresource Integrity is effectively absent from the web.** Of the 35,083 sites that load
external JavaScript, 33,037 — **94.2%** — ship no SRI hashes at all. Only 315 sites achieve
full coverage. This is the most striking result in the dataset, and it represents an
unguarded supply-chain path on nearly every site that depends on third-party code.

**No single audit tool can substitute for a composite assessment.** Inter-vector Pearson
correlations peak at r = 0.64 and mostly fall below 0.40, meaning a domain's posture in one
vector explains very little about another. Quantified directly: **95.1% of sites would
appear at least 20 points safer under any single-vector audit** than under the composite
score. The mean blindness gap is 41.6 points.

**TLS modernisation succeeded; everything else stalled.** TLS 1.3 accounts for 88.3% of
successful handshakes, and **zero domains** negotiated TLS 1.1, TLS 1.0 or SSLv3. Meanwhile
Content-Security-Policy sits at 16.4% adoption, Strict-Transport-Security at 25.8%, and
DNSSEC at 4.9%.

**Concentration risk is severe.** Cloudflare alone serves 45.6% of sites with an
identifiable server header. Cloudflare, Nginx and Apache together cover 83.7%.

### Security tier distribution

| Tier | Count | Share | Interpretation |
|---|---|---|---|
| Elite | 4,701 | 4.7% | Strong posture across all five vectors |
| Proactive | 40,306 | 40.3% | Solid baseline with selective hardening |
| Basic | 36,958 | 37.0% | Minimum hygiene only |
| At Risk | 4,890 | 4.9% | Material gaps exposing one or more vectors |
| Critical | 13,132 | 13.1% | Severe simultaneous failures |

Mean composite risk 46.2, median 41.7, on a 0–100 scale where higher means more risk.

### Control adoption across 99,987 domains

| Adoption band | Controls |
|---|---|
| Mainstream (≥30%) | SPF 57.7% · Cache-Control 51.1% · DMARC 41.1% · X-Frame-Options 36.9% · X-Content-Type-Options 36.5% · DKIM 32.4% |
| Emerging (10–30%) | Referrer-Policy 26.6% · Strict-Transport-Security 25.8% · Content-Security-Policy 16.4% · Cross-Origin-Opener-Policy 14.6% |
| Marginal (<10%) | Permissions-Policy 9.1% · DNSSEC 4.9% · Cross-Origin-Resource-Policy 4.9% · Cross-Origin-Embedder-Policy 4.6% |

The HSTS gap (74.2% of sites omit it) and the DNSSEC gap (95.1% omit it) are the most
consequential, because both leave users exposed to passive downgrade attacks that no other
control in the framework mitigates.

Full analysis, including correlation matrices, CDN blast-radius modelling, certificate
authority market share and tracker prevalence, is in
**[analysis/findings.md](analysis/findings.md)**.

---

## Multi-Vector Risk Model

| Vector | Weight | Rationale |
|---|---|---|
| HTTP Headers | 0.30 | Direct exploit vectors (XSS, clickjacking, MITM) |
| SSL / TLS | 0.25 | MITM, expired certificates, weak ciphers |
| DNS | 0.20 | Email spoofing, DNS hijacking |
| Dependencies | 0.15 | Supply-chain risk, tracking |
| Attack Surface | 0.10 | Informational, passive recon only |

Composite risk runs 0–100, higher meaning more risk. Tiers: **Elite** below 20,
**Proactive** below 40, **Basic** below 60, **At Risk** below 80, **Critical** at 80+.

### Headers analysed and what they mitigate

| Header | Attack Mitigated | Severity |
|---|---|---|
| Content-Security-Policy | XSS, parser differentials | Critical (2.0) |
| Strict-Transport-Security | MITM, protocol downgrade | Critical (2.0) |
| X-Frame-Options | Clickjacking | High (1.5) |
| X-Content-Type-Options | MIME confusion | High (1.5) |
| Permissions-Policy | Feature abuse | High (1.5) |
| Referrer-Policy | Information leakage | Medium (1.0) |
| Cache-Control | Cache poisoning | Medium (1.0) |
| Cross-Origin-Resource-Policy | XS-Leaks | Medium (1.0) |
| Cross-Origin-Embedder-Policy | XS-Leaks | Medium (1.0) |
| Cross-Origin-Opener-Policy | XS-Leaks | Medium (1.0) |

The DNS vector adds SPF, DKIM, DMARC and DNSSEC, covering email spoofing and DNS hijacking.

---

## Engineering

The scanner was built to survive a 100,000-domain run unattended.

- **Resumable by design.** Every domain is fully scanned across all five vectors and then
  committed to SQLite, so an interrupted run never loses progress and resumes from the last
  completed domain.
- **Hard per-domain timeouts** stop one unresponsive host from stalling the run.
- **Structured failure recording.** The 13 timeouts and 1 pipeline error in the production
  run were written to `scan_errors` as typed failures rather than silently corrupting
  results, which is why coverage is a measured 99.99% rather than an estimate.
- **Pre-flight validator** exercises all five vectors against known-good targets, including
  deliberately broken ones such as `expired.badssl.com`, before any large run begins.
- **Every figure is reproducible** from `analysis/scripts/track_*.py` against the results
  database.

---

## Repository Structure

```text
├── core/                          # Scanning engine and scoring
│   ├── scanner_engine.py          # Multi-vector orchestrator
│   ├── preflight.py               # Run BEFORE any large scan
│   ├── multi_vector_scorer.py     # Composite risk scoring
│   ├── export_json.py             # SQLite -> per-domain JSON
│   ├── risk_scorer.py             # Pilot scorer (header CSV input)
│   ├── download_tranco.py         # Download and slice Tranco top-1M
│   └── modules/                   # The five sensors
│       ├── scan_headers.py        # HTTP security headers
│       ├── scan_dns.py            # SPF / DKIM / DMARC / DNSSEC
│       ├── scan_ssl.py            # TLS handshake and certificate
│       ├── scan_attack_surf.py    # crt.sh, robots.txt, security.txt
│       └── scan_deps.py           # Third-party scripts and SRI
├── analysis/
│   ├── findings.md                # Full findings report
│   ├── figures/                   # 300 DPI charts (PNG + PDF)
│   ├── tables/                    # Companion CSV for every figure
│   └── scripts/                   # Regenerate any figure from the DB
├── results/
│   ├── multi_vector_scored.csv    # Composite score + tier, all 99,987 domains
│   └── multi_vector_summary.json  # Aggregate statistics
├── data/tranco_500k_600k.csv      # Source domain list
├── pilot/                         # Phase-1 header-only pilot (100 domains)
├── output/full/                   # Sample per-domain JSON exports
└── Anurag_Paudel_Final_Report_Masters_Project.pdf
```

### A note on the results database

The full SQLite database (`results/scan_results.db`, 231 MB) holds every raw per-vector
observation and is excluded from version control because it exceeds GitHub's file size
limit. `results/multi_vector_scored.csv` carries the composite score and tier for all
99,987 domains, and `analysis/tables/` carries the aggregates behind every figure, so the
published findings remain fully inspectable without it. The database is available on
request.

---

## Reproducing a Scan

Requires Python 3.11 or newer, tested on 3.13 (Windows) and 3.12 (WSL2 Ubuntu). A full run
needs roughly 500 MB of disk and outbound access for DNS, HTTPS and crt.sh.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     Linux/WSL: source .venv/bin/activate
pip install -r requirements.txt
python core/download_tranco.py
```

The order is always pre-flight, beta, full run, score, export.

```bash
python core/preflight.py                                                     # validate all 5 vectors
python core/scanner_engine.py --input data/tranco_500k_600k.csv --limit 100  # beta, ~3-5 min
python core/scanner_engine.py --input data/tranco_500k_600k.csv              # full run
python core/scanner_engine.py --input data/tranco_500k_600k.csv --resume     # resume after interrupt
python core/multi_vector_scorer.py                                           # composite scoring
python core/export_json.py --sample 25                                       # per-domain JSON
```

Flags: `--concurrency 30` for in-flight domains, `--per-domain-timeout 90` for the hard
ceiling per domain, `--db results/scan_results.db` for the SQLite path.

---

## Ethical Statement

This study is **entirely passive**. It collects only publicly available HTTP response
headers, DNS records, the public TLS handshake, public Certificate Transparency log entries
via crt.sh, and standard published files at `/robots.txt` and `/.well-known/security.txt`.

No payloads are sent, no systems are exploited, no credentials or personal data are
accessed, and no port scanning or vulnerable-endpoint probing is performed. Active scanning
present in early iterations was removed to bring the engine into line with this statement.

**Findings are reported in aggregate. No individual domain is identified as vulnerable.**

---

## Author

**Anurag Paudel** — M.S. Informatics (Cybersecurity), University of Louisiana at Lafayette, 2026

[github.com/paudel01anurag](https://github.com/paudel01anurag) ·
[linkedin.com/in/paudel01anurag](https://www.linkedin.com/in/paudel01anurag/)

## License

Released for academic and research use.
