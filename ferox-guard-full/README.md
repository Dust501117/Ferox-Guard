# Ferox Guard

A Chrome extension that:

1. **Pauses downloads** until you type your own password (drive-by protection, Assignment 4 Q1 and Q4).
2. **Warns about disguised downloads** such as fake Play buttons and invisible click layers (Q2).
3. **Blocks popups** that a page opens on its own.
4. **Blocks ads and trackers** using Chrome's built-in rules engine (440 ad, popup and tracker domains plus 30 third-party URL patterns) and hides about 130 kinds of leftover ad boxes.
5. **Writes an audit log** (with a heartbeat) you can export for the Q3 and Q5 tests.

## Install (developer mode)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick this `ferox-guard` folder.
4. A settings tab opens. Create your password.

## Files

| File | Job |
| --- | --- |
| `manifest.json` | The extension's ID card and permissions |
| `background.js` | Download gate, Q1 score, Q4 risk, decision matrix, audit log, heartbeat |
| `content.js` | Records real clicks, finds disguised elements, blocks hidden click layers, hides ad boxes |
| `main.js` | Replaces `window.open` inside the page to stop popups |
| `rules.json` | Ad, tracker and popup block list (33 rules) |
| `prompt.*` | The password window |
| `popup.*` | The toolbar popup |
| `options.*` | Settings, audit log, export |

## How the hold works

- Plain web downloads are cancelled the moment they start and requested again from the original link after you enter your password. Nothing is saved while you wait, however long that takes. In `chrome://downloads` you will see a "Canceled" entry, then a new download after the password.
- Downloads that cannot be requested again (blob: and data: files a page makes itself, and form posts) are cancelled the same way. After a correct password, the next download from that site is let through once, for 2 minutes, so you click the download button on the page again. Nothing is saved while you wait.

## VirusTotal

- Your key lives in `config.js`. **Do not share the zip or that file.** Clear the key before sharing.
- Only the website's main domain is sent (for example `example.com`). Never the file, file name, path, query string, IP address, cookies or the page you were on. Private hosts and IP addresses are never sent.
- If VirusTotal is rate-limited, slow, or rejects the key, Ferox Guard carries on as normal and the password window says VirusTotal is unavailable. Lookups pause for 30 seconds to 5 minutes before trying again.

## Not included

- VPN (needs a server; a separate project).
- Safe Browsing / VirusTotal lookups. `lookupReputation()` in `background.js` is the hook; for now only your own blocked-sites list counts, and "unavailable" is never treated as safe.

## Ad blocker notes

- Rules only apply to third-party requests when they match a URL pattern, so a site's own files are not blocked.
- The list is hand-written, not EasyList. To use a bigger list, convert it to Chrome rules and replace `rules.json` (limit: 30,000 rules).
- Turn it off per browser with the toggle in the toolbar popup.

## Fix log

- Disguised-download detection (Q2 Check 3) now also sees downloads started by a button with a `download` attribute.
- Labels such as "EPUB Publication (.epub)" now count as naming a file, so a normal Google Docs .epub export is no longer flagged as a disguised download.
