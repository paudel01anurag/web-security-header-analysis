# Multi-Vector Security Posture of the Mid-Popularity Web

## Findings from a 100,000-Domain Passive Scan

**Author:** Anurag Paudel
**Dataset:** Tranco rank 500,001 – 600,000 (n = 100,001), scanned May 2026
**Scan engine:** Five-vector passive scanner (HTTP Headers, DNS Security, SSL/TLS, Attack Surface, Third-Party Dependencies)
**Coverage:** 99,987 of 100,001 domains completed all five vectors (success rate 99.99%); 13 timeouts and 1 pipeline-level error were recorded as structured failures rather than data corruption.

> All figures referenced below live in `analysis/figures/` (PNG + PDF, 300 DPI) with companion CSVs in `analysis/tables/`. Every figure can be regenerated from `analysis/scripts/track_*.py` against the SQLite database at `results/scan_results.db`.

---

## Executive Summary

A passive five-vector scan of 99,987 mid-popularity domains reveals a web that has largely **succeeded at TLS modernization** but has barely begun to deploy modern HTTP security headers, email authentication, or supply-chain integrity controls.

* Only **4.7%** of sites achieve the "Elite" security tier; **13.1%** sit in the "Critical" tier (Figure A1).
* The mean composite risk score is **46.2 / 100** with a long tail of high-risk outliers driven by simultaneous failures across multiple vectors (Figure A2).
* **Subresource Integrity is effectively absent**: of the 35,083 sites that load external JavaScript, **94.2% (33,037 sites)** ship zero SRI hashes (Figure C1) — the single most striking finding in the dataset.
* TLS 1.3 dominates handshakes at **88.3%** of responsive sites (Figure E1), and **78.4%** of all certificates are issued by free CAs (Let's Encrypt + Google Trust Services, Figure E2).
* Cross-vector correlations are weak-to-moderate (max Pearson r = 0.64), proving that **no single audit tool can stand in for the composite assessment**: 95.1% of sites would look at least 20 points safer under any single-vector audit than under the multi-vector composite (Figure B2).

---

## 1. The State of Web Security Posture (Track A)

### 1.1 Security tier distribution — Figure A1

The 99,987 scored domains fall into the framework's five tiers as follows:

| Tier        | Count   | Share  | Interpretation                                  |
|-------------|---------|--------|-------------------------------------------------|
| Elite       | 4,701   | 4.7 %  | Strong posture across all five vectors          |
| Proactive   | 40,306  | 40.3 % | Solid baseline with selective hardening         |
| Basic       | 36,958  | 37.0 % | Minimum hygiene only                            |
| At Risk     | 4,890   | 4.9 %  | Material gaps exposing one or more vectors      |
| Critical    | 13,132  | 13.1 % | Severe simultaneous failures                    |

The dominant "Proactive + Basic" middle (77.3 % combined) is the practical reality of the mid-popularity web: most sites do *something*, but few do *everything*. The 13.1 % Critical tail is large enough to constitute a genuine attack surface worth policy attention.

### 1.2 Composite risk-score distribution — Figure A2

The composite-risk distribution (mean **46.2**, median **41.7**) is right-skewed with a sharp secondary peak at the upper bound. The two modes correspond to (a) the modal Proactive/Basic cluster around scores 35–50, and (b) the Critical tier cluster near 85, where multiple vectors fail simultaneously. The distribution therefore reflects *systemic*, not random, weakness: high-risk sites are not just "weak in one place" but are concurrently weak across the framework.

### 1.3 Adoption of security controls — Figure A3

Across the fourteen primary controls (10 HTTP headers + 4 DNS/email-authentication mechanisms):

| Adoption tier         | Controls (% of 99,987 domains)                                                                  |
|-----------------------|--------------------------------------------------------------------------------------------------|
| Mainstream (≥ 30 %)   | SPF (57.7 %), Cache-Control (51.1 %), DMARC (41.1 %), X-Frame-Options (36.9 %), X-Content-Type-Options (36.5 %), DKIM (32.4 %) |
| Emerging (10 – 30 %)  | Referrer-Policy (26.6 %), Strict-Transport-Security (25.8 %), Content-Security-Policy (16.4 %), Cross-Origin-Opener-Policy (14.6 %)|
| Marginal (< 10 %)     | Permissions-Policy (9.1 %), DNSSEC (4.9 %), Cross-Origin-Resource-Policy (4.9 %), Cross-Origin-Embedder-Policy (4.6 %)            |

The **HSTS gap** (74.2 % of sites omit it) and **DNSSEC gap** (95.1 % omit it) are the most consequential omissions, because both leave users open to passive downgrade attacks that no other control mitigates.

### 1.4 TLS protocol adoption — Figure A4

Of the 99,987 scanned domains, **73.4 %** negotiated TLS 1.3, **9.7 %** TLS 1.2, and **16.9 %** failed to complete a TLS handshake at all (typically due to closed port 443, network errors, or rate-limiting). **Zero domains negotiated TLS 1.1, TLS 1.0, or SSLv3.** The deprecated-protocol problem that defined the late 2010s web has been functionally solved at this corpus's scale.

### 1.5 Web-server / CDN concentration — Figure A5

Of the 77,472 sites with an identifiable server header, **Cloudflare alone accounts for 45.6 %** (35,333 sites). Combined with Nginx (23.5 %) and Apache (14.6 %), the top three servers cover 83.7 % of the identifiable web. This is a textbook concentration-risk picture: a critical bug in any one of these three platforms would cascade to tens of thousands of mid-popularity sites simultaneously.

---

## 2. Why a Multi-Vector Composite Matters (Track B)

### 2.1 Cross-vector correlation matrix — Figure B1

Pearson correlations between the five vector risk scores range from **r = −0.11** (DNS vs Attack Surface) to **r = 0.64** (SSL/TLS vs Dependencies); Spearman rank correlations show a similar pattern (max ρ = 0.47, Headers vs SSL/TLS). All inter-vector correlations except SSL/TLS ↔ Dependencies fall below |r| = 0.40.

This is the empirical foundation of the multi-vector framework: **a domain's posture in one vector explains very little of its posture in another**. Email-authentication discipline (DNS) is essentially independent of attack-surface tidiness; HTTP-header hygiene predicts only a fraction of TLS quality. Composite assessment is therefore not redundant — it is the only way to obtain a faithful picture of overall risk.

### 2.2 Single-vector blindness — Figure B2

To quantify the cost of single-tool auditing, each domain's *best* single-vector score (the lowest of its five vector scores) was compared to its composite risk:

| Statistic           | Blindness gap (composite − best single vector) |
|---------------------|------------------------------------------------|
| Mean                | **41.6 points**                                |
| Median              | 41.4 points                                    |
| 75th percentile     | 50.5 points                                    |
| 95th percentile     | 55.5 points                                    |
| Sites with gap > 20 | 95,096 (95.1 % of corpus)                      |
| Sites with gap > 40 | 53,792 (53.8 % of corpus)                      |

A practitioner who relied solely on, say, an HTTPS-only audit (the most common form of "free site security check") would underestimate the true composite risk by a median of 41 points on the 0–100 scale for over half of the web. This is a strong, defensible argument for adopting multi-vector frameworks in policy and procurement contexts.

### 2.3 Per-vector risk distributions — Figure B3

Decomposing the composite reveals strikingly different per-vector profiles:

| Vector         | Mean | Median | Interpretation                                                  |
|----------------|------|--------|------------------------------------------------------------------|
| Headers        | 77.0 | 85.2   | Consistently high risk — most sites omit modern security headers |
| DNS            | 68.8 | 75.0   | Consistently high risk — most lack full email authentication     |
| SSL/TLS        | 18.2 | 0.0    | Largely solved — most sites are fully secure on TLS              |
| Dependencies   | 15.6 | 6.0    | Low risk for the majority (most sites load few/no external scripts) |
| Attack Surface | 24.4 | 30.0   | Moderate, tightly clustered — small variance                     |

The composite risk of 46.2 is therefore driven *almost entirely* by Headers and DNS failures. Practitioners aiming to move sites out of the Critical tier should prioritize **HSTS deployment, CSP rollout, and DMARC strict-policy adoption** — not further TLS work, which already has near-saturation success.

---

## 3. Supply-Chain & Dependency Risk (Track C)

### 3.1 SRI coverage — Figure C1 (the headline finding)

Of the 99,987 scanned sites, **64,904 (64.9 %)** load no external scripts at all and are immune to script-supply-chain attacks. Among the **35,083 sites that *do* load external scripts**:

* **33,037 (94.2 %)** ship zero Subresource Integrity hashes.
* **1,731 (4.9 %)** have partial SRI (some scripts hashed, some not).
* **315 (0.9 %)** have full SRI on every external script.

A single compromised CDN library would therefore propagate unchallenged to over 33,000 of the scanned sites with no integrity check to detect tampering. This is the dataset's most actionable finding: **SRI is the lowest-cost, highest-impact mitigation available**, and it is essentially untouched by the mid-popularity web.

### 3.2 CDN concentration / blast radius — Figure C2

The "blast radius" view (number of dependent sites per CDN host) shows extreme concentration:

| CDN host             | Dependent sites |
|----------------------|-----------------|
| Google Hosted (ajax.googleapis.com) | 20,379          |
| cdnjs.cloudflare.com | 6,263           |
| jsDelivr             | 4,695           |
| BootstrapCDN         | 1,881           |
| unpkg                | 1,281           |
| CloudFront           | 1,055           |

A single malicious push to Google Hosted Libraries would, in this corpus, simultaneously affect **20,379 sites** — more than 1 in 5 of the entire 100k sample. Coupled with the SRI gap above, the supply-chain blast radius is currently mitigated by nothing more than the operational integrity of the CDN providers themselves.

### 3.3 Tracking-domain concentration — Figure C3

Across the 18,307 sites that load any tracking domain, **Google Analytics is loaded by 17,013 (92.9 %)**. DoubleClick (also Google) and Facebook follow at 1,617 and 1,441 respectively. The privacy implication is straightforward: Google has direct visibility into the audience traffic of nearly every analytics-instrumented mid-popularity site in the sample.

### 3.4 JavaScript library footprint — Figure C4

The top-20 detected JavaScript libraries map to a small number of foundational frameworks (jQuery, React, Vue, Bootstrap, Angular, etc.). Their high concentration confirms that **a vulnerability in any of these top libraries has cross-cutting impact**. Combined with §3.1 and §3.2, this defines a coherent supply-chain risk picture: most sites depend on a handful of libraries served by a handful of CDNs with essentially no SRI protection.

---

## 4. TLS & Certificate Health (Track E)

### 4.1 TLS adoption among responsive sites — Figure E1

Restricted to the 83,120 sites that completed a TLS handshake:

* **TLS 1.3** — 73,379 (88.3 %)
* **TLS 1.2** — 9,741 (11.7 %)
* **TLS 1.1, 1.0, SSLv3** — 0 (0.0 %)

TLS 1.3 has effectively reached majority status even in the mid-popularity bracket. The remaining 11.7 % on TLS 1.2 represents a long-tail upgrade opportunity rather than a security crisis.

### 4.2 Certificate Authority market share — Figure E2

Of 83,073 parsed certificates:

| CA                       | Certificates issued | Share |
|--------------------------|---------------------|-------|
| Let's Encrypt            | 41,906              | 50.4 % |
| Google Trust Services    | 23,262              | 28.0 % |
| Amazon                   | 3,428               | 4.1 % |
| DigiCert                 | 3,391               | 4.1 % |
| Sectigo                  | 3,318               | 4.0 % |
| GlobalSign               | 2,036               | 2.5 % |
| All other CAs (combined) | 5,732               | 6.9 % |

Free CAs (Let's Encrypt + Google Trust Services + ZeroSSL) collectively issue **roughly 79 %** of certificates in this corpus. The democratization of TLS is now an empirical reality, not just an aspirational claim.

### 4.3 Certificate expiry urgency — Figure E3

| Bucket                | Sites  | Share  |
|-----------------------|--------|--------|
| Already expired       | 1,012  | 1.0 %  |
| Expires < 7 days      | 217    | 0.2 %  |
| Expires 7 – 30 days   | 2,307  | 2.3 %  |
| Expires 30 – 90 days  | 66,708 | 66.7 % |
| Expires > 90 days     | 12,876 | 12.9 % |
| No certificate / TLS failed | 16,867 | 16.9 % |

The dominant 30–90-day bucket reflects the Let's Encrypt 90-day renewal cycle (consistent with §4.2's 50.4 % market share). Operational neglect appears in the 1,229 sites (1.2 %) that are either already serving expired certificates or will be within seven days of the scan — a small but non-trivial captive sample for follow-up case studies.

---

## 5. Cross-Cutting Discussion

Three themes recur across the four tracks:

1. **TLS modernization is the success story; HTTP-layer hygiene is the failure story.** The community-wide push to TLS 1.3 + free certificates worked. The equivalent push for HSTS, CSP, and DMARC-strict has not.

2. **Concentration risk is genuine and growing.** Cloudflare (45.6 % of identifiable web servers), Google Hosted (20.4 % of all scanned sites via at least one script), and Let's Encrypt (50.4 % of certificates) each represent single points where one operational failure or one supply-chain compromise would propagate to tens of thousands of sites at once.

3. **Single-vector audits systematically understate risk by ~40 points (median).** This is the single most important methodological argument for multi-vector frameworks — and it can now be made with quantitative evidence, not just intuition.

---

## 6. Limitations

* **Mid-popularity bias.** The corpus is Tranco 500k – 600k. Top-1k and tail-of-the-long-tail (rank > 1M) sites may exhibit different patterns; cross-bracket comparison is left for future work.
* **Single point-in-time snapshot.** Headers, DNS records, and certificates change continuously. Findings reflect the state on the scan day (2026-05-01) and do not capture longitudinal drift.
* **Passive-only by design.** No active probing, port scanning, or vulnerability exploitation was performed (see `project_constitution.md`). Real exploitation potential is therefore *under*-stated, not over-stated.
* **CMS / fingerprinting depends on disclosed banners.** Hidden or deliberately misleading server headers (e.g., custom WAFs) are bucketed under "unknown" rather than counted as a particular product.
* **External-script lookups rely on what the homepage HTML reveals.** Scripts loaded by client-side JavaScript after page render are not observed by passive HTML parsing.
* **Categorical fragmentation in CA names.** Issuer organization names are not normalized in raw certificates (e.g., `DigiCert Inc` vs `DigiCert, Inc.` appear separately in Figure E2). Top-2 entries are unaffected; long-tail counts are slightly under-aggregated.

---

## 7. Conclusion

The mid-popularity web in 2026 looks fundamentally different from the 2018 web that motivated most existing security frameworks: TLS is largely solved, free CAs dominate, and active deprecated-protocol negotiation has effectively vanished. What has *not* changed is the layer above TLS: HTTP security headers, email authentication, DNSSEC, and Subresource Integrity remain the unfinished business of web security at scale.

The multi-vector framework introduced here makes that unfinished business *measurable*. Every site can be placed on a 0–100 composite risk axis whose drivers are decomposable into per-vector contributions, and the gap between any single-vector audit and the multi-vector composite is large enough (median 41 points) to constitute a strong defense of the multi-vector approach itself.

The most actionable single recommendation that emerges from this dataset is the **deployment of Subresource Integrity** on the 33,037 sites that currently load external scripts without any integrity protection. It is, by some margin, the cheapest and most effective security improvement available to the largest number of operators in the corpus.

---

*Generated from `results/scan_results.db` (241 MB, all five vector tables intact, 99,987 rows per table) and `results/multi_vector_scored.csv` (99,987 scored domains). All figures and supporting CSVs are reproducible via `analysis/scripts/track_{a,b,c,e}*.py`.*
