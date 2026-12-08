# Note: a download went through without the password (open issue)

**What happened (your note):** on adblock.turtlecute.org you clicked a button to download the result image (`adblocktest-15-landscape.png`). The Ferox Guard window opened and was waiting for the password. You did not enter it. The file still appeared in Chrome's download history (screenshot 15).

**What the screenshot shows:**
- The Ferox Guard window says "This download looks suspicious" and "Suspicious start (4)".
- From and Download both say "(unknown)", and the file name is a random ID (`12a8f120-f167-...`). That is how a **blob download** looks: the page builds the image itself in the browser instead of fetching it from a web address.
- The window warns: "This kind of download cannot be restarted, so Chrome may finish it on its own if you wait longer than about 10 seconds."
- Chrome's history shows the PNG as finished.

**Why it happened:** Ferox Guard normally cancels a web download the moment it starts and asks Chrome to download it again after the password. A blob download has no web address to ask for again, so Ferox Guard can only hold it. Chrome stops waiting on an extension after about 10 to 15 seconds (measured in testing), and a small file can finish by itself, so the file was saved without the password. This is the limit described in the README ("Downloads that cannot be requested again are paused instead").

**Status:** was open when this was written; see the fix note below. It affects only downloads with no web address (blob:, data:) and form-post downloads. Normal web downloads, including Google Docs exports, stay blocked until the password (tested).

**Also seen in this window (cosmetic):** the From and Download lines say "(unknown)", and the "How you got here" line repeats the site name twice.

---

## Follow-up: VirusTotal scan of the file that got through (screenshot 17)

You scanned the saved file on virustotal.com by hand.

| Item | Result |
| --- | --- |
| File | `adblocktest-15-landscape.png` |
| Size | 139.41 KB |
| Type | PNG |
| Detections | **0 of 61** security vendors flagged it |
| Scan age | 2 minutes old when the screenshot was taken |

**Reading it:** the file that slipped past the password was a harmless image from a legitimate test site. The gap itself is still a gap, though. The same hole would let through a harmful file if a page made it in the browser.

**Note:** this scan is separate from Ferox Guard's built-in VirusTotal check. Ferox Guard looks up only the website's name, never the file. It had no website to look up here, because a page-made (blob) download has none. Checking a file's fingerprint (hash) against VirusTotal would be a different feature.


---

## Fix (new build)

Every download is now cancelled the moment it starts, including page-made (blob:, data:) and form-post downloads. After a correct password, the next download from that site is let through once, for 2 minutes, and you click the download button on the page again.

**Tested in a test browser (not yet in your Chrome):**

| Test | Result |
| --- | --- |
| Page-made download, 25 seconds with no password (longer than Chrome's cutoff) | Nothing saved, one password window |
| Wrong password, then right password | "Approved, click the download button again" |
| Click download again | Saved with no new prompt (audit: `pass_retry`) |
| A third download straight after | Held again (the pass is single use) |
| Normal web download with a single-use redirect link | Still blocked until the password, then saved |

The From and Download lines now show the site name for these downloads instead of "(unknown)", and the "How you got here" line no longer repeats the site name.

---

## Confirmed in your Chrome (screenshot 21)

Your note: "Guard does not allow download through, success."

The same turtlecute image download was repeated with the new build:
- The password window stayed open and waiting.
- Chrome's download history shows **only the earlier Google Docs PDF**. The image is not there, so nothing was saved without the password.
- The window now reads "The download was stopped. After you enter your password, click the download button on the page again."
- From and Download now show **adblock.turtlecute.org** instead of "(unknown)".
- Checks show "Looks like you started it (1)" and "Low-risk file", so the click was recognised on this page.

**Not yet shown:** entering the password and clicking download again, to confirm the image then saves. The test browser run covered that step. A screenshot of it from your Chrome would finish the set.
