# Methodology

## Scope

The input is Tranco ranks 500,001 to 600,000: 100,001 domains, of which 99,987 were
processed. The other 14 failed with 13 timeouts and one pipeline error. The scan ran from
28 April to 2 May 2026.

The scan is passive. It makes the requests a normal visitor or mail server could make:
home page, `/robots.txt`, `/.well-known/security.txt`, DNS lookups and TLS handshakes. It
also queries the public crt.sh certificate log. There is no port scanning, no probing for
hidden paths and no exploitation.

## Which sites are scored

A domain is scored if it returned any HTTP response, whatever the status code. That is
84,014 domains. The other 15,973 are marked **Not assessed** and left out of every average
and percentage, because a site that did not answer has shown nothing about its security.

## Area scores

Each score runs from 0 (best) to 100 (worst).

| Area | Weight | Points |
|---|---|---|
| HTTP headers | 0.30 | Share of weighted headers that are missing (weights below) |
| TLS | 0.25 | Expired +60, or expiring within 30 days +20; self-signed +40; certificate fails strict verification +25; old TLS version +15 each, up to 30; weak cipher +25; no TLS connection 100 |
| DNS | 0.20 | No DMARC +30, or DMARC policy "none" +15; no SPF +25; no DNSSEC +25; no DKIM found +20 |
| Third-party scripts | 0.15 | External origins up to 30; scripts without SRI up to 30; trackers up to 25; known libraries up to 15; page not retrieved 50 |
| Attack surface | 0.10 | Subdomains up to 50; no `security.txt` +20; CMS detected +20; no `robots.txt` +10 |

Points add up within an area and stop at 100. An expired or self-signed certificate also
fails strict verification, so it gets both penalties.

Header weights: 2.0 for Content-Security-Policy and Strict-Transport-Security; 1.5 for
X-Frame-Options, X-Content-Type-Options and Permissions-Policy; 1.0 for Referrer-Policy,
Cache-Control and the three Cross-Origin policies.

## Combined score and tiers

The combined score is the weighted average of the five areas.

| Tier | Score |
|---|---|
| Elite | below 20 |
| Proactive | 20 to below 40 |
| Basic | 40 to below 60 |
| At Risk | 60 to below 80 |
| Critical | 80 and above |

The weights and cut-offs are the author's judgement, inspired by CVSS severity levels.
Different weights would move sites between tiers.

## Published data

`results/scores_anonymised.csv` holds the scores without domain or rank. The raw database
names individual sites and stays private.
