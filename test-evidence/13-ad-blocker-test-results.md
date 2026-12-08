# Ad blocker test results

**How it was tested:** a Chromium browser with Ferox Guard loaded and a local test page. The page loaded resources from real ad-network hostnames (doubleclick.net, googlesyndication.com, taboola.com), which were pointed at a local test server so the test could see whether any request got through. This was a controlled test, not live ad sites.

The page contained: 3 ad scripts, 1 tracking pixel, 1 `adsbygoogle` ad box, 1 `ad-banner` box, 1 normal script and normal page text.

| | Blocker ON | Blocker OFF |
| --- | --- | --- |
| Ad-network requests that reached the server | **0** | 4 of 4 |
| Requests counted as blocked (Chrome rule counter) | **4** | n/a |
| Ad scripts that ran | **0** | 3 |
| Ad box (`adsbygoogle`) | hidden | visible |
| Ad banner box | hidden | visible |
| Normal script and page content | loaded | loaded |

**Result:** with the blocker on, every ad-network request was blocked, both ad boxes were hidden, and the normal page still worked. Turning the blocker off in the toolbar popup let all of them through.

**Real-world check:** the ACC course page (screenshot 11) showed "Ads blocked: 0" because that page loads no ad-network requests.

**Limits:** the rule list covers about 50 well-known ad and popup networks. It does not block ads served from a site's own domain or video ads such as YouTube's. Only blocked network requests are counted. Hidden ad boxes are not.

---

## Live test: adblock.turtlecute.org (your screenshot, number 14)

This site loads 130 ad, tracker and analytics resources and reports how many your browser blocked.

| Measure | Result |
| --- | --- |
| Site score | **15%** blocked |
| Total resources tested | 130 |
| Blocked | 19 |
| Not blocked | 111 |
| Ferox Guard popup, "Ads blocked" on this page | 11 |

**What this shows:** the blocker works on real ad networks, but its list is small (about 50 well-known ad and popup networks), so it stops only a small share of what a full test page throws at it. A blocker that ships a large community filter list would score much higher. The site's count (19) and the popup's count (11) measure different things, and I have not investigated the gap.

**Fair reading for the write-up:** Ferox Guard's main job is the download gate. The ad and popup blocking is a basic add-on, and this test documents its limits.
