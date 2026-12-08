# Ad blocker v2 (stronger blocker) test results

**What changed:** the blocker grew from about 50 ad domains to **440 ad, popup and tracker domains**, plus **30 URL patterns** for third-party ad servers (for example `ads.` hostnames and `/pagead/` or `/adserver/` paths). The box-hiding list grew from 18 to about 130 selectors (Google, Taboola, Outbrain, MGID, Carbon, Mediavine, AdThrive, Ezoic and generic ad class names). Total: 33 Chrome network rules.

**How it was tested:** a Chromium browser with Ferox Guard loaded and a local test page. Real ad-network hostnames were pointed at a local test server so the test could see whether any request got through. This was a controlled test, not live ad sites.

The page loaded 16 ad/tracker scripts, 4 normal scripts (including a first-party `/pagead/` path and a neutral third-party library, to check for wrongful blocking), 8 ad boxes and 4 real-content boxes.

| | Blocker ON | Blocker OFF |
| --- | --- | --- |
| Ad and tracker scripts that ran | **0 of 16** | 16 of 16 |
| Normal scripts that ran | **4 of 4** | 4 of 4 |
| Ad boxes hidden | **8 of 8** | 0 of 8 |
| Real content kept | **4 of 4** | 4 of 4 |
| Requests counted as blocked (Chrome rule counter) | **16** | n/a |

**Result:** every ad and tracker request was blocked, every ad box was hidden, and nothing normal was blocked, including a first-party `/pagead/` file (the URL patterns only apply to third-party requests).

**Limits (be honest in the write-up):**
- The list was written by hand because this workspace cannot download community lists such as EasyList. It is far smaller than EasyList (tens of thousands of rules), so a live score on adblock.turtlecute.org will be higher than the 15% from v1 but not near 100%.
- It does not block ads served from a site's own domain or video ads such as YouTube's.
- Blocking trackers can break rare features. Facebook's login script is deliberately not blocked.

**Next step to measure:** reload adblock.turtlecute.org in your Chrome with the new version and send a screenshot. That live score is the number to record.

---

## Live test after the upgrade: adblock.turtlecute.org (your screenshot, file 25)

**Note: Ferox Guard's ad blocking capabilities were upgraded (v1 to v2) between these two tests.**

| Measure | Before upgrade (v1, file 14) | After upgrade (v2, file 25) |
| --- | --- | --- |
| Site score | 15% blocked | **47% blocked** |
| Total resources tested | 130 | 130 |
| Blocked | 19 | **61** |
| Not blocked | 111 | 69 |
| Ferox Guard popup, "Ads blocked" on this page | 11 | **52** |
| Block list size | about 50 domains | 440 domains plus 30 URL patterns |

**Result:** the live score rose from 15% to 47%, about 3 times as many resources blocked (19 to 61), with no other change to the test.

**Remaining gap:** 69 of 130 resources still get through. The list is hand-written, not a community list such as EasyList, so it does not know every ad and tracker domain. Attaching a downloaded filter list would raise the score further.

Caption for the write-up: "Ad Blocker Test on adblock.turtlecute.org after the Ferox Guard ad blocker upgrade: 47% blocked (61 of 130), up from 15% before the upgrade."
