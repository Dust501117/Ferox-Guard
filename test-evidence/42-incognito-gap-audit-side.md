# Incognito gap: what the audit log shows (export 3, file 41)

**Test:** at about 12:14 Chicago time (18:14 UTC) two files were downloaded in an Incognito window: `video_player_setup (1).zip` and `fox-test (1).png` (screenshots 39 and 40).

**What export 3 (taken at 18:16:05 UTC) shows:**

| Check | Result |
| --- | --- |
| New audit records after the 18:01 export | **0**. Still the same 6 records, the last at 18:01:11 |
| `stats` counters | unchanged (blocked 2, cancelled 3, overrides 1, passed 2, paused 4) |
| Heartbeats in the window | **alarm at 18:13:41**, then `worker_start` at 18:15:41 (previous alarm 18:08:41, 18:03:41). The extension was running |
| Q3 classification (Assignment 4 logic) | Files exist, no audit record, heartbeat within 60 minutes: **`missed_or_unsupported_path`** (Incognito is a known unsupported path) |

**Still needed to complete the Q3 join:** the file side, from the PowerShell command (`downloads-evidence.json`): file creation time, size, SHA-256 and the Zone.Identifier (source URL) of each downloaded file.

**Matched files for comparison (pass time in the audit log, then file creation must be later):**
- `CSIS4385_001-Schmidt-FL26.docx.pdf`, passed 17:40:41.240Z
- `video_player_setup.zip`, passed 17:56:28.470Z
- `fox-test.png`, passed 17:59:23.635Z
