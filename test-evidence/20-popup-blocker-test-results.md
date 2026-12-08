# Popup blocker test results (popupcheck.com)

**Test:** PopupCheck's popup blocker test, run in Chrome with Ferox Guard's popup blocker switched on. The test opens a series of windows and tabs and scores whether the blocker handled each one correctly.

**Score: 100 of 100, rated "Outstanding"** (screenshot 18).

| Test item | What should happen | Result | Points |
| --- | --- | --- | --- |
| Popup you asked for (you clicked) | Opens | Opened | +15 |
| Popup you never asked for | Blocked | Blocked | +20 |
| Timed popup | Blocked | Blocked | +15 |
| Fake-click popup | Blocked | Blocked | +15 |
| Pop-under attempt | Blocked | Blocked | +15 |
| New tab from a link you clicked | Opens | Opened | +10 |
| Late popup after your click | Blocked | Blocked | +10 |

The unscored extra (a popup tries to open when the mouse only hovers) was also **blocked**, as the page says it should be.

**Ferox Guard's own counters (screenshot 19):**
- Toolbar badge: **6**.
- "This page": **6 popups blocked**, 0 warnings, 0 ads blocked.
- My reading, not checked against the code: 5 scored blocked items plus the unscored hover popup add up to 6.
- The "All time" boxes (Passed 0, Cancelled 5, Auto-blocked 5) count downloads, not popups. They are unrelated to this test.

**What it shows:** popups you ask for still open, and the ones a page opens on its own are blocked. This covers the main popup tricks the test uses, but it is one test page, not every site.
