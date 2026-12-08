# Audit export 2 (18:01 UTC): what it shows

Export: file 32. Six records plus 32 heartbeats. This is real data from your Chrome.

| # | File | Q1 | Q2 `deceptive` | Decision | Meaning |
| --- | --- | --- | --- | --- | --- |
| 1 | Google Docs .pdf | **1**, user initiated (`cross_domain`) | false | pass, 1 try, restarted: complete | **Google Docs false positive is fixed** (was 8). `click_seen` true, click 1.5 s before |
| 2 | Google Docs .odt | **1**, user initiated | false | lockout_cancel, 5 tries | Lockout still works |
| 3 | Google Docs .epub | 1, user initiated | **true** | cancel (user) | **New false positive in Q2** (see below) |
| 4 | video_player_setup.zip (fake Watch button) | 0, user initiated | false | pass, restarted: complete | Made by the build BEFORE the Q2 fix: `att_frame` is null, so the disguised button was not detected |
| 5 | fox-test.png (drive-by) | **5**, likely drive-by (`no_gesture`, `hidden_origin`) | false | **override_pass**, restarted: complete | Drive-by blocked, then allowed once by password |
| 6 | fox-test.png (drive-by, again) | **5**, likely drive-by | false | cancel (user) | Drive-by blocked, cancelled |

## Findings

1. **Google Docs fix confirmed.** Records 1 to 3 score 1. The click is now seen (`click_seen: true`, `click_age_ms` 588 to 5306).
2. **New false positive (record 3).** The .epub export was marked "disguised download". Cause: the page label for that menu item is like "EPUB Publication (.epub)", and the extension's list of file words did not include `.epub`, so it treated the label as not mentioning a file. **Fixed:** labels with a file extension in brackets, and more file types (.epub, .odt, .rtf, and others), now count as naming a file. The fake "Watch full video" button is still flagged because its label names no file.
3. **Record 4 shows the earlier Q2 bug in real data.** `att_frame: null` and `deceptive: false` for the fake Watch button. That is the build before the fix.
4. **Drive-by evidence.** Records 5 and 6 have the same score (5) and the same two indicators. `click_age_ms` was 18,671 and 171,107: a click was seen, but too long ago (the window is 10 seconds), so it was correctly not counted.
5. **`reputation: unavailable` on localhost is by design** (records 4 to 6, `vt_issue` empty): private hosts are never sent to VirusTotal. Q4 gives 1 point for an archive in record 4, still "low".
6. **Trap 2 evidence:** `stats.overlays` is 3: three clicks on the invisible layer were blocked.
7. **Heartbeats:** 32 records from 17:23 to 18:01, with an `alarm` every 5 minutes (17:28:41, 17:33:41, 17:38:41, and so on). No gap longer than 5 minutes, so the extension was running the whole time (Q3 coverage). The many `worker_start` entries are Chrome restarting the extension's background process.
