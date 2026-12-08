# File-side evidence (Q3), matched to the audit log

Source: file 43 (PowerShell: creation time, SHA-256, Zone.Identifier of each test download in A:\), joined to audit export 3 (file 41). Sysmon was not used; Windows file properties give the same file-side check for this test run.

| File on disk | Created (UTC) | Audit record | Result |
|---|---|---|---|
| video_player_setup.zip | 17:56:28.4689 | download_id 54, pass, pass_time 17:56:28.470 | Matched. File created 1.1 ms before pass_time was logged. |
| fox-test.png | 17:59:23.6306 | download_id 56, override_pass, pass_time 17:59:23.635 | Matched. File created 4.4 ms before pass_time was logged. |
| video_player_setup (1).zip | 18:13:59.7025 | none | Gap. Incognito download (files 38 to 40). Heartbeat at 18:13:41 shows the extension was running. missed_or_unsupported_path |
| fox-test (1).png | 18:14:54.1448 | none | Gap. Incognito drive-by. missed_or_unsupported_path |
| CSIS4385_001-Schmidt-FL26.docx.pdf | 18:20:23.7523 | none in export 3 | Not matched yet. Created after export 3 (18:16:05). The 17:40:41 pass was an earlier download of the same name. Needs a new audit export. |

## What the data shows
1. The pass_time is logged a few milliseconds AFTER the file appears (1.1 ms and 4.4 ms), so the join rule must allow a few seconds either side, not "file after pass".
2. Same bytes: the gated copy and the Incognito copy have identical SHA-256 (zip CFEF5EF5...C862, png 97D0E3CD...7FDC). The gate did not change the files.
3. Mark of the Web: the two gated files have an EMPTY Zone.Identifier. The two Incognito copies have "[ZoneTransfer] ZoneId=3 HostUrl=about:internet". So files released by Ferox Guard are not tagged as downloaded from the Internet, and Windows SmartScreen may not check them. Seen on 2 files only; cause not yet tested.
4. The Docs PDF has a full Zone.Identifier (HostUrl = the googleusercontent export link). It was created after export 3, so it cannot be tied to a gate decision from the data I have.
