# Security Posture of the Mid-Popularity Web

A passive security scan of **99,987 websites** across five areas: HTTP headers, DNS and
email authentication, TLS, attack surface and third-party scripts. It began as my final
project for the M.S. in Informatics (Cybersecurity) at the University of Louisiana at
Lafayette, and I have revised the scoring and results since.

**Question:** how secure are ordinary websites, and can one type of check tell you?

**Data:** Tranco ranks 500,001 to 600,000, scanned 28 April to 2 May 2026. Of the 99,987
domains processed, 84,014 (84.0%) returned an HTTP response and were scored.

**[Full findings](analysis/findings.md)** · **[Methodology](METHODOLOGY.md)** ·
**[Figures](analysis/figures/)** · **[Data tables](analysis/tables/)**

## Key findings

**1. Almost nobody verifies third-party scripts.** Of the 35,083 sites that load external
JavaScript, **94.2% use no Subresource Integrity (SRI)** hashes. Only 315 sites hash every
external script.

![Bar charts: 35,083 of 83,007 retrieved pages load external scripts. Of those, 315 have full SRI, 1,731 partial and 33,037 none.](analysis/figures/c1_sri_coverage.png)

**2. One check does not tell you about the others.** The five area scores are almost
unrelated: no pair has a correlation stronger than 0.20 in either direction. Judged only by
its strongest area, 94.2% of sites look at least 20 points safer than their combined score.

**3. TLS is ahead of everything else.** Of the sites that completed a TLS handshake, 88.3%
used TLS 1.3. Among sites that responded, only 30.7% send HSTS, 19.5% send a
Content-Security-Policy and 5.5% use DNSSEC.

**4. Most sites sit in the middle.** 90.3% are rated Proactive or Basic, and 0.1% Critical.

![Donut chart of 84,014 scored sites: Elite 5.5%, Proactive 47.5%, Basic 42.9%, At Risk 4.0%, Critical 0.1%.](analysis/figures/a1_tier_distribution.png)

## How it works

Each area gets a risk score from 0 (best) to 100 (worst), and a weighted average gives the
combined score.

| Area | Weight | What is checked |
|---|---|---|
| HTTP headers | 30% | Ten security headers, including CSP and HSTS |
| TLS | 25% | Certificate validity, protocol and cipher |
| DNS | 20% | SPF, DKIM, DMARC and DNSSEC |
| Third-party scripts | 15% | External origins, trackers, libraries and SRI |
| Attack surface | 10% | `robots.txt`, `security.txt` and CMS fingerprint |

The scanner saves each domain to SQLite as it finishes, so a run can stop and resume. A
time limit per domain keeps one slow site from holding up the rest.

## Main limitations

- 10,464 of the scored responses were 4xx errors, often a block page and not the real site.
- The TLS scan could not detect TLS 1.1 or older, so it says nothing about how common they are.
- Certificate Transparency lookups returned data for only 21 domains, so the attack surface
  score does not reflect subdomains.
- The weights are my own judgement, inspired by CVSS. They are not an industry standard.

More detail is in the [findings](analysis/findings.md#6-limitations).

## Ethics

The scan is passive. It reads public HTTP responses, DNS records, TLS certificates and
published files. It sends no payloads and does no port scanning. **Results are published
without domain names**, and raw results stay private.

## Run it

Requires Python 3.11 or newer.

```bash
python -m venv .venv                  # then activate it
pip install -r requirements.txt

python core/preflight.py              # check all five scanners first
python core/scanner_engine.py --input data/tranco_500k_600k.csv --limit 100
python core/multi_vector_scorer.py    # score the results
python -m unittest discover -s tests  # test the scorer
```

Remove `--limit` for a full run and add `--resume` to continue one. The correlation figures
can be rebuilt from the published scores with `python analysis/scripts/track_b_correlation.py`.
The other figures need the scan database.

## Repository

| Path | Contents |
|---|---|
| `core/` | Scanner, five scan modules and scorer |
| `analysis/` | Findings, figures, data tables and the scripts that make them |
| `results/` | Summary and anonymised scores |
| `tests/` | Tests for the scorer |
| `data/` | The Tranco domain list used as input |

## Author

**Anurag Paudel** · [GitHub](https://github.com/paudel01anurag) ·
[LinkedIn](https://www.linkedin.com/in/paudel01anurag/)
