# Note: the password window did not name the disguised button (found and fixed)

**What your screenshot (file 29) showed:** clicking the fake "Watch full video" button held the download and opened the password window ("The download is on hold"), and Chrome's download history was empty, so nothing was saved. But the window said "Looks like you started it (0)" and did **not** name the disguised element, which the test page says it should (Assignment 4, Q2 Check 3).

**Cause:** Ferox Guard only recorded "this response is a file download" for page and frame requests. A button with a `download` attribute makes a different kind of request, so the extension never linked the click to the file.

**Fix:** it now also records that kind of request.

**Re-test (real Chromium, real mouse click on the button), before and after the fix:**

| | Before fix | After fix |
| --- | --- | --- |
| Download held, nothing saved | yes | yes |
| Q1 score | 0 (user initiated) | 0 (user initiated) |
| Disguised element detected (Check 3) | **no** | **yes** (label "Watch full video") |
| Password window shows a red "disguised download" band | no | yes |

Q1 staying at 0 is correct: it was a real click. Only Q2 can catch this (the click is real, so Q1 sees a legitimate gesture).

**To re-confirm in your Chrome:** reload Ferox Guard from the new zip, click "Watch full video" again, and screenshot the password window. It should now say "This download may be disguised" and name "Watch full video".
