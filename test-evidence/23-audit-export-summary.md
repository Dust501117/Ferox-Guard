# Audit log export summary (file 22)

Exported 2026-11-18 17:12:23 UTC from your Chrome. Five records, two heartbeats. Times are UTC (Chicago is 6 hours behind).

| # | Time (UTC) | File | Decision | Q1 score | Notes |
| --- | --- | --- | --- | --- | --- |
| 1 | 17:10:15 | CSIS4385_001-Schmidt-FL26.docx.pdf | `cancel` (you cancelled) | 8, drive-by | 0 tries |
| 2 | 17:10:29 | CSIS4385_001-Schmidt-FL26.docx | `lockout_cancel` | 8, drive-by | 5 wrong tries |
| 3 | 17:10:42 | CSIS4385_001-Schmidt-FL26.docx.pdf | `override_pass` (password accepted 17:10:49) | 8, drive-by | 1 try; restarted download `complete` |
| 4 | 17:10:55 | CSIS4385_001-Schmidt-FL26.docx.epub | `cancel` (you cancelled) | 8, drive-by | 0 tries |
| 5 | 17:11:09 | page-made PNG from adblock.turtlecute.org | `cancel` (you cancelled) | 1, likely user-initiated | `refetch: false` (cannot be restarted) |

Stats in the export: blocked 4, cancelled 4, overrides 1, paused 1.

## What the log shows

- **The gate held every time.** No record says `completed_before_gate`, and the only download that completed was the one you approved with the password (record 3, `restart_state: complete`).
- **VirusTotal lookups worked.** Every record has `reputation: "clean"` and an empty `vt_issue`. A key is set, and the lookups answered without hitting a rate limit.
- **Lockout is recorded.** Record 2 has `lockout_cancel` with `attempts: 5` and `pass_time: null`.
- **The page-made download (record 5) was held, then cancelled by you.** It scored 1 because your click was seen. The only point was `unrelated_referrer`.
- **Heartbeats:** two `worker_start` entries, at 17:09:12 and 17:12:13. The second matches the extension restarting before the export.

## Google Docs scoring problem (since fixed, see file 26)

Records 1 to 4 list the reasons `no_gesture`, `auto_redirect`, `hidden_origin` and `cross_domain`. `no_gesture` means Ferox Guard did not see a click for these Google Docs exports, even though you started them. The click is seen on other pages (record 5). Why Docs differs is not yet known. The next build records how old the last click was, so one more export can tell whether there was no click or the click was too old.

**Update (you reported it fixed):** a later audit log (screenshot, file 26) shows the same Google Docs exports now scoring `1 user initiated` (before: 8, `likely_drive_by`). The earlier record stays above as the "before" evidence. The cause is not confirmed yet; a new JSON export with the click diagnostics (`click_seen`, `click_age_ms`) would show it.
