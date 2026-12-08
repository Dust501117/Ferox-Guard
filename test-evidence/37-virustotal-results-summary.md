# VirusTotal API results (real, 2026-11-18)

Files 35 and 36 are the full responses from `GET /api/v3/domains/{domain}`. Only the domain was sent.

| | google.com | wicar.org |
| --- | --- | --- |
| Engines that looked | 92 | 92 |
| malicious / suspicious | 0 / 0 | 1 / 1 |
| harmless / undetected | 60 / 32 | 56 / 34 |
| Who flagged it | nobody | Chong Lua Dao (malicious), Gridinsoft (suspicious) |
| VirusTotal `reputation` | 737 | 0 |
| Community votes (harmless / malicious) | 551 / 83 | 0 / 0 |
| Registered | 1997-09-15 | 2012-11-07 |
| Ferox Guard result | `clean` | `unknown` (+1 Q4 point) |

**Finding:** wicar.org is a safe test site built to look like malware, yet only 1 of 92 engines calls it malicious. Ferox Guard's rule needs 3 or more to call a source `known_bad`, so it would not be blocked on reputation alone. That is a real false-negative example for the limitations section: domain reputation is weak for a single test or new site, which is why Ferox Guard also scores how the download started and what the file is.

Google's 83 "malicious" community votes against 551 harmless also shows why community votes are not used in the decision.
