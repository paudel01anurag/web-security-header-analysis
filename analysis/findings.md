# Findings: Multi-Vector Risk Analysis of Mid-Popularity Web Domains

**Author:** Anurag Paudel
**Data:** Tranco ranks 500,001 to 600,000, scanned 28 April to 2 May 2026

Of 100,001 domains, 99,987 were processed and **84,014 (84.0%) returned an HTTP response**.
Percentages use those 84,014 sites unless a section says otherwise. The other 15,973 are not
assessed. Scoring is explained in [METHODOLOGY.md](../METHODOLOGY.md). Each figure is in
[`figures/`](figures/), with its numbers in [`tables/`](tables/).

## Summary

- **94.2%** of sites that load external JavaScript use no Subresource Integrity (SRI).
- The five area scores are almost unrelated, so one type of check says little about the rest.
- TLS is in good shape: 88.3% of completed handshakes used TLS 1.3.
- Headers and DNS are the weak areas: 19.5% of sites send a Content-Security-Policy and 5.5%
  use DNSSEC.
- The mean risk score is 39.9 out of 100. Only 0.1% of sites are rated Critical.

## 1. Overall posture

### 1.1 Security tiers (Figure A1)

| Tier | Sites | Share |
|---|---:|---:|
| Elite | 4,630 | 5.5% |
| Proactive | 39,873 | 47.5% |
| Basic | 36,015 | 42.9% |
| At Risk | 3,386 | 4.0% |
| Critical | 110 | 0.1% |

Nine in ten sites are Proactive or Basic: they do something, but few do everything.

### 1.2 Risk scores (Figure A2)

The mean is 39.9 and the median 39.4. Half of all sites score between 33.1 and 46.8.

### 1.3 Adoption of security controls (Figure A3)

| Adoption | Controls |
|---|---|
| 30% or more | SPF 65.4%, Cache-Control 60.8%, DMARC 46.9%, X-Frame-Options 43.9%, X-Content-Type-Options 43.5%, DKIM 37.2%, Referrer-Policy 31.6%, Strict-Transport-Security 30.7% |
| 10% to 30% | Content-Security-Policy 19.5%, Cross-Origin-Opener-Policy 17.4%, Permissions-Policy 10.8% |
| Below 10% | Cross-Origin-Resource-Policy 5.9%, Cross-Origin-Embedder-Policy 5.5%, DNSSEC 5.5% |

Two gaps matter most. Without HSTS, an attacker on the network can try to keep a visitor on
unencrypted HTTP. Without DNSSEC, a resolver cannot detect a forged DNS answer.

### 1.4 TLS (Figures A4 and E1)

Of the sites that responded, 85.6% negotiated TLS 1.3, 11.4% TLS 1.2, and 3.0% completed no
TLS handshake. Counting all 83,120 domains that completed a handshake, including some that
gave no HTTP response, TLS 1.3 has 88.3% and TLS 1.2 has 11.7%.

The scanner offered only TLS 1.2 and 1.3, so these figures cannot show how many sites still
accept older versions.

### 1.5 Web servers (Figure A5)

Of the 77,472 sites with an identifiable server, Cloudflare serves 45.6%, Nginx 23.5% and
Apache 14.6%. Together they cover 83.7%.

## 2. Why check more than one area

### 2.1 Correlation between areas (Figure B1)

Pearson correlations run from -0.20 (DNS and attack surface) to 0.14 (headers and TLS). A
site's result in one area says very little about its result in another.

### 2.2 Judging a site by its strongest area (Figure B2)

This compares each site's combined score with its best single area.

| Measure | Result |
|---|---:|
| Mean gap | 39.3 points |
| Median gap | 38.9 points |
| Sites with a gap above 20 points | 79,113 (94.2%) |
| Sites with a gap above 40 points | 38,011 (45.2%) |

This is the most a single check could mislead, because it uses the strongest area for each
site. It does not mean every single-area check would look safer. For most sites, headers or
DNS alone look worse than the combined score.

### 2.3 Scores by area (Figure B3)

| Area | Mean risk | Median risk |
|---|---:|---:|
| HTTP headers | 72.7 | 77.8 |
| DNS | 64.6 | 60.0 |
| Attack surface | 23.4 | 20.0 |
| Third-party scripts | 9.1 | 3.0 |
| TLS | 5.8 | 0.0 |

Headers and DNS drive most of the risk. HSTS, a Content-Security-Policy and an enforced DMARC
policy would help most sites more than further TLS work.

## 3. Third-party scripts

### 3.1 Subresource Integrity (Figure C1)

SRI lets a browser reject a script that has changed. Of the 83,007 pages retrieved, 35,083
load external scripts:

| SRI use | Sites | Share |
|---|---:|---:|
| No script hashed | 33,037 | 94.2% |
| Some scripts hashed | 1,731 | 4.9% |
| Every script hashed | 315 | 0.9% |

If a third party serving one of these scripts were compromised, a site without SRI would have
no integrity check to stop the changed file.

SRI does not fit every script. It suits fixed, versioned files such as a library on a CDN. It
does not suit scripts that change without notice, such as Google Tag Manager, which 14,030 of
these sites load.

### 3.2 Shared providers (Figure C2)

| Provider | Dependent sites |
|---|---:|
| Google Hosted (fonts and libraries) | 20,379 |
| Cloudflare | 6,263 |
| jsDelivr | 4,695 |
| BootstrapCDN | 1,881 |
| unpkg | 1,281 |
| CloudFront | 1,055 |

Most of the Google figure is fonts: 18,601 sites use Google Fonts, while 3,676 use its
JavaScript library host.

### 3.3 Trackers (Figure C3)

18,307 sites load a known tracker. Google Analytics or Tag Manager appears on 17,013 of them
(92.9%), DoubleClick on 1,617 and Facebook on 1,441.

### 3.4 JavaScript libraries (Figure C4)

jQuery is the most common library detected (7,237 sites), followed by Bootstrap (1,999).
Detection uses file names, so bundled libraries are missed.

## 4. Certificates

### 4.1 Certificate authorities (Figure E2)

Of 83,073 certificates with a named issuer, Let's Encrypt issued 50.4% and Google Trust
Services 28.0%. Amazon, DigiCert and Sectigo each have about 4%.

### 4.2 Validity (Figure E3)

Of 83,120 certificates, 1,012 (1.2%) had expired and 217 (0.3%) had less than seven days
left. Another 2,613 (3.1%) failed verification because the certificate did not match the
domain name.

## 5. Conclusion

Encryption is widely deployed on these sites. The layers around it are not: security headers,
DNS protection and script integrity are all far behind. Because the five areas barely move
together, a good result in one is not evidence of a good result in the others.

The clearest practical step is to add SRI to fixed, versioned third-party scripts, then HSTS
and an enforced DMARC policy.

## 6. Limitations

- **Error and block pages.** 72,399 of the 84,014 responses were successful (2xx) and 10,464
  were 4xx errors, including 7,217 "403 Forbidden". Block pages often carry their own headers.
  Counting successful responses only, Permissions-Policy falls from 10.8% to 6.6%,
  Cross-Origin-Resource-Policy from 5.9% to 1.0% and Cross-Origin-Embedder-Policy from 5.5%
  to 0.6%. The SRI result stays at 94.2%.
- **Old TLS versions.** TLS 1.1 and older could not be detected. 61 domains failed with an
  "unsupported protocol" error and may use them.
- **Subdomains.** Certificate Transparency lookups returned data for only 21 domains, so
  subdomains have almost no effect on the attack surface score.
- **Failed TLS connections.** 2,549 sites responded over HTTP but completed no TLS handshake,
  and get the maximum TLS risk. Some may be temporary network failures.
- **DKIM.** Only eight common selectors were checked, so real DKIM use is probably higher.
- **Home page HTML only.** Scripts added later by JavaScript are not seen.
- **One range, one moment.** Results describe ranks 500,001 to 600,000 at the time of the scan.
- **Chosen weights.** The weights and tier cut-offs are judgement calls.
