# EU AI Act Art. 50, Withdrawal & DNS Email Trust Auditor

Scans public B2B websites and deduplicated domains for heuristic indicators under **Regulation (EU) 2024/1689 Art. 50** (interactive AI widget transparency disclosures — heuristic keyword match only, may emit false positives/negatives), **Directive (EU) 2023/2673** (electronic withdrawal links), cookie consent gates, privacy links, and live **DNS `MX` / `SPF` / `DMARC`** authentication records (multi-part public-suffix aware). Collects zero PII.

> **Scope & Accuracy Disclosure:** Returns deterministic heuristic indicators (`methodology: "heuristic_public_html_and_dns_indicators"`). Widget script or keyword matches are technical screening signals only, not formal legal compliance determinations.

## Pay-Per-Event (PPE) Pricing & Bounded Caps
- **Event `domain-audited`:** **$0.04 USD per completed `HTTP 2xx` public domain evaluation** (reachable 2xx HTML pages with missing `MX`/`SPF`/`DMARC` records are billed diagnostic findings; HTTP 4xx/5xx/WAF-challenge responses, private/blocked hosts, >2048-char inputs, host A/AAAA DNS failures, SSRF redirects, timeouts, and >1.5 MB responses incur **$0.00 / 0 events** and push uncharged diagnostic rows).
- **Atomic Budget Enforcement:** Calls `Actor.charge()` and delivers billed dataset output only for HTTP 2xx pages when `chargedCount > 0`, breaking immediately on `eventChargeLimitReached`.
- **Hard Execution Ceiling & Throughput:** Bounded to **1 to 100 deduplicated domains per run** (`maxDomains` capped at `100`, subject to the `180s` run-level wall-clock cap + `11s` active tail bound `<= 191s`, HTML fetch combined DNS+HTTP deadline `8s` + post-fetch MX/SPF/DMARC lookup up to `3s` = `~11s` max paid item, and max `5` uncharged failures per run).
- **Unit Margin Disclosure (`98.61%` item / `~90.8%` worst-case paid batch at `$0.40/CU-hr`):** At Apify Starter `$0.40/CU-hr` and `512 MB` max memory, an `8s` fetch costs `$0.000444` (`98.61%` of `$0.032` net payout) and an `11s` worst-case paid item (`8s` fetch + `3s` DNS) costs `$0.000611` (`98.09%`); a worst-case batch of `1` paid item (`8s`–`11s`) + `5` uncharged `8s` timeouts + cold start (`42s` = `92.71%`; `53s` incl. DNS + buffer = `~90.8%`, always well above the `75%` floor).

## IP-Pinned Socket & IPv6-Embedded SSRF Protection
Uses `redirect: "manual"` (max 4 hops, blocking `https -> http` downgrades, destroying 3xx sockets immediately) and is **IP-pinned to the validated DNS result** on `node:http`/`node:https` sockets (`80/443/8080/8443` web ports only, userinfo rejected). Blocks loopback, RFC1918, CGNAT, `169.254.0.0/16`, special-purpose ranges, Teredo (`2001::/32`), NAT64 (`64:ff9b:1::/48`), IPv6 ULA/link-local/site-local, and hex IPv4-embedded forms (`::ffff:0:0/96`, `::ffff:0:0:0/96`, `::/96`, `64:ff9b::/96`, `2002::/16`).

Published by **Toxic Dreams (d/b/a DynoNode)** · Deurne, NL · KvK `74716344` · EU VAT `NL002407479B40` · Support: `info@dynonode.com`.
