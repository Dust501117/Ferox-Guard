# Ferox Guard test screenshots

| File | What it shows |
| --- | --- |
| 01-download-cancelled-window-google-doc.png | Early version: "Download cancelled" window for a Google Doc PDF export (drive-by score 8) |
| 02-audit-log-five-records.png | Audit log table with five records (override_pass, cancel, blocked) |
| 03-chrome-download-history-first-before-password.png | Chrome download history, first screenshot (before password, per your note) |
| 04-chrome-download-history-second-after-password.png | Chrome download history, second screenshot (after password, per your note) |
| 05-chrome-download-history-not-paused.png | A file showing as finished while the password was still pending (old pause method, later fixed) |
| 06-settings-page-password-change.png | Settings page with fox logo and the "Your password" change section |
| 07-password-window-waiting-no-file-saved-yet.png | Password window waiting; Chrome download history is empty |
| 08-wrong-password-4-tries-left.png | Wrong password entered: "4 tries left"; first file already in history |
| 09-after-right-password-both-files-saved.png | After the right password: both files in history, "Downloaded by extension: Ferox Guard" |
| 10-lockout-too-many-wrong-passwords.png | Lockout: "Too many wrong passwords. The download was cancelled." |
| 11-popup-on-acc-course-page-zero-ads.png | Toolbar popup on the ACC course page: 0 ads blocked (that page has no ads) |
| 12-audit-log-lockouts-override-and-chrome-result.png | Your audit log: 3 lockout_cancel rows (5 tries), 1 override_pass (restarted: complete), 1 cancel |
| 13-ad-blocker-test-results.md | Ad blocker tests: controlled on/off test, plus the live adblock.turtlecute.org result |
| 24-ad-blocker-v2-test-results.md | UPGRADE NOTE: ad blocker upgraded (440 domains, 30 patterns, about 130 hide rules). Controlled test plus live before and after: 15% to 47% |
| 14-ad-blocker-test-adblock-turtlecute-org.png | Live ad blocker test: 15% blocked (19 of 130); popup shows 11 ads blocked |
| 15-download-went-through-without-password-blob.png | A blob download (image made by the page) finished without the password; the window had warned it could |
| 16-note-download-went-through-without-password.md | Explains what happened, why, and that it is still open |
| 17-virustotal-scan-of-downloaded-png.png | Manual VirusTotal scan of the downloaded PNG: 0 of 61 vendors flagged it |
| 18-popup-test-popupcheck-score-100.png | PopupCheck result: 100 of 100, "Outstanding" (toolbar badge shows 6) |
| 19-popup-test-ferox-popup-6-blocked.png | Ferox Guard popup during the PopupCheck test: 6 popups blocked on this page |
| 20-popup-blocker-test-results.md | Popup blocker results table for the PopupCheck test |
| 21-blob-download-now-held-until-password.png | New build, your Chrome: the page-made download is held, no image in download history, window shows the site name. Your note: "Guard does not allow download through, success" |
| 22-ferox-guard-audit-2026-11-18-17-12-23.json | Your audit log export (5 records, 2 heartbeats), exported 17:12:23 UTC |
| 23-audit-export-summary.md | Summary of the export: what each record shows, and the open Google Docs scoring problem |
| lockout-audit-record-SAMPLE-from-test-run.json | Sample lockout record from my test run (not your log) |
| 25-adblock-turtlecute-AFTER-upgrade-47-percent.png | UPGRADED ad blocker, live test on adblock.turtlecute.org: 47% blocked (61 of 130), up from 15% before the upgrade. Ferox popup shows 52 ads blocked. |
| 26-google-docs-downloads-now-scored-user-initiated.png | AFTER the fix: Google Docs downloads (.pdf, .odt, .epub) now score Q1 "1 user initiated", Q4 low. Pass in 1 try, lockout after 5 wrong tries, cancel. Before the fix the same exports scored 8 (likely drive-by), see file 22. |
| 27-q2-fake-watch-button-warning.png | Q2 TEST on the fake "StreamNow HD" test page (localhost:8765): the "Watch full video" button, which is really a file download, has the red dashed Ferox Guard outline (Check 1). The toolbar badge and popup show 2 warnings on this page. |
| 28-q2-invisible-layer-click-blocked.png | Q2 TEST, Trap 2 on the test page: clicking Play, which has an invisible link layer over it, was blocked. The dark Ferox Guard message reads "blocked a click on an invisible link layer that leads to example.com." The page did not leave. |
| 29-q2-fake-watch-button-download-held.png | Q2 TEST, Trap 1: clicking the fake "Watch full video" button held the download. Password window open ("The download is on hold"); Chrome's download history is empty, so nothing was saved. The window did NOT yet name the disguised element, which was then fixed (file 30). |
| 30-note-disguised-button-not-named-and-fix.md | Note on the bug found in file 29, its cause, the fix and the before/after re-test |
| 31-drive-by-fox-download-blocked.png | DRIVE-BY TEST (Trap 3): the test page started a download of fox-test.png by itself, with no click. Ferox Guard stopped it: "Download blocked", score "Likely drive-by (5)", Low-risk file, "How you got here" chain (page, then navigation to fox-test.png), reason "The page started this download by itself, with no click from you." Chrome's download history is empty, so nothing was saved. Override with password is offered. |
| 32-ferox-guard-audit-2026-11-18-18-01-43.json | Your 2nd audit export (6 records, 32 heartbeats): Google Docs now score 1, drive-by fox score 5 with override, fake Watch button before the fix |
| 33-audit-export-2-findings.md | What export 2 shows: the Docs fix confirmed, a new .epub false positive (fixed), drive-by evidence, heartbeat coverage |
| 34-virustotal-url-report-google-com-0-of-93.png | Real VirusTotal website report for http://google.com/ (redirects to https://www.google.com/), 2026-11-18 17:38:20 UTC: 0 of 93 security vendors flag it, status 200, community score 2740. Shows the Detection tab. Use for the clean-source example (Q4). |
| 35-virustotal-api-response-google-com.json | REAL VirusTotal API v3 response for google.com (0 of 92 engines flag it). Full response, 2026-11-18. |
| 36-virustotal-api-response-wicar-org.json | REAL VirusTotal API v3 response for wicar.org, a safe antivirus test site: 1 malicious, 1 suspicious of 92 engines. |
| 37-virustotal-results-summary.md | Side by side summary of files 35 and 36, and what Ferox Guard does with them (clean vs unknown; wicar.org is below the 3-engine threshold) |
| 38-incognito-no-ferox-guard-no-warning.png | LIMITATION TEST (Q3 gap): the same test page opened in an Incognito window, where Ferox Guard is not running. The "Watch full video" button has NO red outline and no warning. A download from here is not gated and leaves no audit record. |
| 39-incognito-download-completed-instantly-no-gate.png | LIMITATION TEST (Q3 gap): in the Incognito window, clicking "Watch full video" downloaded video_player_setup (1).zip instantly from http://localhost:8765 with no password prompt and no wait. Chrome's download history shows it complete (with the Incognito icon). Ferox Guard did not gate it, so there should be no audit record. |
| 40-incognito-drive-by-fox-downloaded-instantly.png | LIMITATION TEST (Q3 gap), drive-by: in the Incognito window the test page's automatic fox-test (1).png download (no click) completed instantly, next to video_player_setup (1).zip. Both show the Incognito icon. In a normal window Ferox Guard blocks the same drive-by (file 31). |
| 41-ferox-guard-audit-2026-11-18-18-16-05-after-incognito.json | Your 3rd audit export, taken after the two Incognito downloads: still the same 6 records, no new ones, with heartbeats continuing (alarm 18:13:41). Proves the Incognito files have no audit record. |
| 42-incognito-gap-audit-side.md | What export 3 shows for the Incognito gap and how it classifies under Q3 (`missed_or_unsupported_path`) |
| 43-downloads-evidence-file-side.json | FILE-SIDE EVIDENCE (Q3), real: PowerShell output for the 5 test files in A:\ (creation time UTC, bytes, SHA-256, Zone.Identifier). Used instead of Sysmon. |
| 44-file-side-match-findings.md | Joins file 43 to the audit log: 2 gated files matched within 5 ms of pass_time, 2 Incognito files with no audit record, the Docs PDF made after the last export. Also notes identical hashes and the missing Mark of the Web on gated files. |

Captions come from your notes in chat. Check 03 and 04 against what you saw.
