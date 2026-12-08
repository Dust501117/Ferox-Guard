/*
 * Ferox Guard - page watcher (isolated content script)
 *
 *  1. Records real user actions (trusted clicks) so the background can tell
 *     "user did this" from "page did this by itself" (Q1).
 *  2. Looks for disguised download elements (Q2, checks 1 and 2).
 *  3. Blocks clicks on invisible link layers that point to other sites.
 *  4. Hides common ad boxes (cosmetic ad blocking).
 */
(() => {
  'use strict';
  if (window.__feroxContent) return;
  window.__feroxContent = true;

  const FILE_WORDS = /download|save|export|install|setup|attachment|\bfile\b|\bpdf\b|\(\.[a-z0-9]{2,5}\)|\.(exe|msi|zip|rar|7z|docx?|xlsx?|pptx?|apk|dmg|iso|bat|js|scr|hta|csv|tsv|txt|rtf|odt|ods|odp|epub|html?|png|jpe?g|svg)\b/i;   // a label like "EPUB Publication (.epub)" names a file
  const MEDIA = /play|watch|stream|video|continue/i;
  const BAD_EXT = /\.(exe|msi|scr|bat|js|hta|iso|apk|zip|rar|7z|dmg|jar|cmd|ps1|vbs|msix|pkg)(?:[?#]|$)/i;

  let settings = { popupBlock: true, adBlock: true };

  function send(msg) {
    try { chrome.runtime.sendMessage(msg).catch(() => {}); } catch (e) { /* extension reloaded */ }
  }

  function regDomain(host) {
    if (!host) return '';
    if (/^[\d.]+$/.test(host) || host.includes(':')) return host;
    const p = host.split('.');
    if (p.length <= 2) return host;
    const last = p[p.length - 1];
    const prev = p[p.length - 2];
    if (last.length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac'].includes(prev)) return p.slice(-3).join('.');
    return p.slice(-2).join('.');
  }

  function labelText(el) {
    const raw = (el.getAttribute && el.getAttribute('aria-label')) || el.innerText || el.value || el.title || el.alt || '';
    return String(raw).trim().replace(/\s+/g, ' ');
  }

  function labelOf(el) {
    if (!(el instanceof Element)) return '';
    const t = el.closest('a,button,[role="button"],input,summary,label') || el;
    return labelText(t).slice(0, 80);
  }

  function hrefOf(el) {
    const a = el.closest ? el.closest('a[href]') : null;
    return a && typeof a.href === 'string' ? a.href : '';
  }

  function stripHref(u) {
    try { const x = new URL(u); return x.origin + x.pathname; } catch (e) { return ''; }
  }

  /* ---------------- tiny toast (info only) ---------------- */
  function toast(text) {
    const host = document.createElement('div');
    host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;right:16px;bottom:16px;';
    const root = host.attachShadow({ mode: 'closed' });
    const box = document.createElement('div');
    box.setAttribute('style', 'font:14px/1.4 system-ui,Segoe UI,sans-serif;background:#111;color:#fff;border-left:6px solid #C8102E;padding:12px 14px;border-radius:6px;max-width:320px;box-shadow:0 4px 18px rgba(0,0,0,.45)');
    box.textContent = text;
    root.append(box);
    (document.body || document.documentElement).appendChild(host);
    setTimeout(() => host.remove(), 6000);
  }

  /* ---------------- hidden click layers ---------------- */
  function bgAlpha(c) {
    if (!c || c === 'transparent') return 0;
    const m = /rgba?\(([^)]+)\)/.exec(c);
    if (!m) return 1;
    const parts = m[1].split(/[,\s/]+/).filter(Boolean);
    return parts.length >= 4 ? parseFloat(parts[3]) : 1;
  }

  function isInvisibleLayer(node) {
    const cs = getComputedStyle(node);
    if (cs.visibility === 'hidden' || cs.display === 'none') return false;
    if (parseFloat(cs.opacity) < 0.05) return true;
    if (bgAlpha(cs.backgroundColor) > 0.05 || cs.backgroundImage !== 'none') return false;
    if ((node.textContent || '').trim().length > 0) return false;
    if (node.querySelector('img,svg,video,canvas,picture,iframe')) return false;
    return cs.position === 'fixed' || cs.position === 'absolute';
  }

  // Returns true when the click was blocked.
  function blockHiddenLayer(e) {
    const el = (e.composedPath && e.composedPath()[0]) || e.target;
    if (!(el instanceof Element)) return false;
    const a = el.closest('a[href]');
    if (!a || typeof a.href !== 'string') return false;
    let target;
    try { target = new URL(a.href); } catch (err) { return false; }
    if (!/^https?:$/.test(target.protocol)) return false;
    if (regDomain(target.hostname) === regDomain(location.hostname)) return false;
    if (!isInvisibleLayer(a) && !isInvisibleLayer(el)) return false;
    e.preventDefault();
    e.stopImmediatePropagation();
    send({ type: 'overlayClick', href: stripHref(a.href) });
    toast('Ferox Guard blocked a click on an invisible link layer that leads to ' + target.hostname + '.');
    return true;
  }

  /* ---------------- real user actions ---------------- */
  function onGesture(e) {
    if (!e.isTrusted) return;
    if (e.type === 'keydown' && !(e.key === 'Enter' || e.key === ' ')) return;
    const el = (e.composedPath && e.composedPath()[0]) || e.target;
    if (e.type === 'click' && settings.popupBlock) blockHiddenLayer(e);
    const label = labelOf(el);
    send({ type: 'click', ts: Date.now(), label, mentionsFile: FILE_WORDS.test(label), kind: e.type });
  }
  for (const t of ['pointerdown', 'mousedown', 'mouseup', 'click', 'auxclick', 'contextmenu', 'keydown']) window.addEventListener(t, onGesture, true);

  /* ---------------- Q2: disguised elements ---------------- */
  const seen = new WeakSet();
  let flagCount = 0;

  /* Warning frame: a bright orange border striped with black, drawn on top of the page (so it also shows around
     invisible elements). It flashes; with "reduce motion" it stays steady. A plain orange outline on the element
     itself is kept as a back-up in case the frame cannot be drawn. */
  const frames = [];
  let frameTimer = 0;
  function placeFrame(rec) {
    const { el, f } = rec;
    const r = el.getBoundingClientRect();
    const vis = el.isConnected && r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
    f.style.visibility = vis ? 'visible' : 'hidden';
    if (!vis) return;
    f.style.left = (r.left - 6) + 'px';
    f.style.top = (r.top - 6) + 'px';
    f.style.width = (r.width + 12) + 'px';
    f.style.height = (r.height + 12) + 'px';
  }
  function placeAll() { for (const rec of frames) { try { placeFrame(rec); } catch (e) { /* ignore */ } } }
  function addWarningFrame(el) {
    try { el.style.setProperty('outline', '3px solid #FF9F00', 'important'); el.style.setProperty('outline-offset', '2px', 'important'); } catch (e) { /* ignore */ }
    const f = document.createElement('div');
    f.setAttribute('data-ferox-frame', '1');
    f.style.cssText = 'position:fixed;left:0;top:0;width:0;height:0;box-sizing:border-box;pointer-events:none;' +
      'z-index:2147483647;border:6px solid #FF9F00;' +
      'border-image:repeating-linear-gradient(45deg,#FF9F00 0,#FF9F00 9px,#000 9px,#000 18px) 6;visibility:hidden;margin:0;padding:0;';
    (document.body || document.documentElement).appendChild(f);
    try {
      const still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (!still && typeof f.animate === 'function') {
        f.animate(
          [{ opacity: 1, offset: 0, easing: 'step-end' }, { opacity: 0.25, offset: 0.5, easing: 'step-end' }, { opacity: 1, offset: 1 }],
          { duration: 800, iterations: Infinity }
        );
      }
    } catch (e) { /* ignore */ }
    const rec = { el, f };
    frames.push(rec);
    placeFrame(rec);
    if (!frameTimer) {
      frameTimer = setInterval(placeAll, 120);
      window.addEventListener('scroll', placeAll, true);
      window.addEventListener('resize', placeAll, true);
    }
  }

  function flag(el, check, label) {
    if (flagCount >= 15) return;
    flagCount++;
    try {
      addWarningFrame(el);
      el.setAttribute('data-ferox-flag', String(check));
      el.title = 'Ferox Guard warning: this looks like "' + label.slice(0, 30) + '" but it may start a file download or steal your click.';
    } catch (e) { /* ignore */ }
    send({ type: 'flag', check, label: label.slice(0, 60), href: stripHref(hrefOf(el)) });
  }

  function scan() {
    if (!document.body) return;
    const els = document.querySelectorAll('a[href],button,[role="button"],input[type="button"],input[type="submit"],[download],video,[class*="play" i],[id*="play" i]');
    let n = 0;
    for (const el of els) {
      if (++n > 600) break;
      if (seen.has(el)) continue;
      seen.add(el);
      const label = labelText(el).slice(0, 100);
      const href = (typeof el.href === 'string' && el.href) || hrefOf(el);
      const cls = typeof el.className === 'string' ? el.className : '';
      const mediaLike = MEDIA.test(label) || el.tagName === 'VIDEO' || /play/i.test(cls);

      // Check 1: media label, but the target is a file.
      if (label && label.length <= 60 && MEDIA.test(label) && (el.hasAttribute('download') || BAD_EXT.test(href))) {
        flag(el, 1, label);
        continue;
      }

      // Check 2: something invisible (or pointing elsewhere) sits on top of a play control.
      if (mediaLike) {
        const r = el.getBoundingClientRect();
        const onScreen = r.width > 10 && r.height > 10 && r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth;
        if (!onScreen) { seen.delete(el); continue; }
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        if (top && top !== el && !el.contains(top) && !top.contains(el)) {
          const o = parseFloat(getComputedStyle(top).opacity);
          const hTop = hrefOf(top);
          const hEl = hrefOf(el);
          // Only a LINK that leads to another site counts. Plain invisible overlays are normal on
          // video sites such as YouTube, so they are not flagged.
          let crossLink = false;
          try { crossLink = !!hTop && new URL(hTop).host !== location.host && hTop !== hEl; } catch (e) { /* ignore */ }
          if (crossLink && (o < 0.05 || isInvisibleLayer(top) || hTop !== hEl)) flag(top, 2, label || 'media control');
        }
      }
    }
  }

  let scanTimer = null;
  function scheduleScan(delay) {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => { try { scan(); } catch (e) { /* ignore */ } }, delay);
  }

  function startWatching() {
    scheduleScan(400);
    setTimeout(scan, 1500);
    new MutationObserver(() => scheduleScan(600)).observe(document.documentElement, { childList: true, subtree: true });
    window.addEventListener('scroll', () => scheduleScan(700), { passive: true });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startWatching, { once: true });
  else startWatching();

  /* ---------------- ad hiding + settings ---------------- */
  // Cosmetic rules: hide the empty boxes that blocked ads leave behind.
  // Kept to names that are almost always ads, so normal page content is not hidden.
  const AD_SELECTORS = [
    // Google / GPT / AdSense
    'ins.adsbygoogle', '.adsbygoogle', '[id^="google_ads_iframe"]', '[id^="div-gpt-ad"]', '[id^="gpt-ad"]', '[data-ad-slot]',
    '[data-ad-client]', '[data-google-query-id]', '[id^="aswift_"]', 'amp-ad', 'amp-embed[type="taboola"]', 'amp-sticky-ad',
    // Ad network frames and widgets
    'iframe[src*="doubleclick.net"]', 'iframe[src*="googlesyndication.com"]', 'iframe[src*="adnxs.com"]',
    'iframe[src*="amazon-adsystem.com"]', 'iframe[src*="popads"]', 'iframe[src*="taboola.com"]', 'iframe[src*="outbrain.com"]',
    'iframe[src*="criteo."]', 'iframe[src*="adsterra"]', 'iframe[src*="exoclick"]', 'iframe[src*="mgid.com"]',
    'iframe[id^="google_ads"]', 'iframe[title="Advertisement" i]', 'iframe[title="3rd party ad content" i]', 'iframe[aria-label="Advertisement" i]',
    '[id^="taboola-"]', '.trc_rbox_container', '.trc_related_container', '[id^="outbrain"]', '.OUTBRAIN', '.ob-widget', '[data-widget-id^="AR_"]',
    '[id^="mgid_"]', '[id^="mgid"]', '.mgbox', '[data-mg-id]', '[id^="rc-widget"]', '.rc-widget', '[id^="revcontent"]',
    '#carbonads', '.carbonads', '#carbon-block', '.carbon-wrap', '[id^="bsa-zone"]', '.bsa-cpc', '#BuySellAds',
    '.dfp-ad', '.dfp-tag-wrapper', '.gpt-ad', '.gpt-slot', '.adthrive-ad', '[id^="adthrive-"]', '.mediavine-ad', '[id^="mv-ad"]', '.ezoic-ad', '[id^="ezoic-pub-ad"]',
    // Generic names that are almost always ads
    '.ad-container', '.ad-slot', '.ad-banner', '.ad-box', '.ad-block', '.ad-unit', '.ad-wrapper', '.ad-placeholder', '.ad-holder',
    '.ad-leaderboard', '.ad-sidebar', '.ad-top', '.ad-bottom', '.ad-inline', '.ad-sticky', '.sticky-ad', '.adsbox', '.adbox', '.adunit',
    '.advert', '.advertisement', '.advertising', '.advertisement-wrapper', '.advertisment', '.top-ad', '.header-ad', '.footer-ad', '.sidebar-ad', '.inline-ad',
    '.banner-ad', '.banner-ads', '.bannerAd', '.display-ad', '.native-ad', '.nativead', '.sponsored-ad', '.sponsored-content', '.sponsored-post',
    '.promoted-content', '.promoted-post', '.ad_slot', '.ad_unit', '.ad_container', '.ad_wrapper', '.ad_box', '.ad_banner', '.ad_block',
    '#ad-container', '#ad_banner', '#ad-banner', '#ad-wrapper', '#ad_wrapper', '#ad-slot', '#ad-top', '#ad-bottom', '#ads', '#ads-top', '#adsense',
    '#advert', '#advertisement', '#top-ad', '#header-ad', '#footer-ad', '#sidebar-ad', '#banner-ad', '#google_ads', '#adbox',
    '[class^="ad-"][class$="-wrapper"]', '[id^="ad_"][id$="_wrapper"]', '[class*="AdSlot"]', '[class*="adSlot"]', '[class*="AdContainer"]', '[class*="adContainer"]',
    '[data-testid="ad"]', '[data-testid="ad-slot"]', '[data-ad]', '[data-adunit]', '[data-ad-unit]', '[data-ad-placement]', '[data-ad-wrapper]',
    '[aria-label="Advertisement" i]', '[aria-label="Sponsored" i][role="complementary"]',
    // Pop-over nags that sit on top of pages
    '.adblock-notice', '.adblock-warning', '.adblock-overlay', '#adblock-notice', '#adblock-modal', '.fc-ab-root'
  ];
  const AD_CSS = AD_SELECTORS.join(',') + '{display:none !important;}';

  function applyCss(on) {
    let s = document.getElementById('ferox-ad-css');
    if (on && !s) {
      s = document.createElement('style');
      s.id = 'ferox-ad-css';
      s.textContent = AD_CSS;
      (document.head || document.documentElement).appendChild(s);
    } else if (!on && s) s.remove();
  }

  function applySettings() {
    applyCss(settings.adBlock);
    document.dispatchEvent(new CustomEvent('ferox-settings', { detail: JSON.stringify({ popupBlock: settings.popupBlock }) }));
  }

  try {
    chrome.storage.local.get('settings').then(o => {
      settings = { ...settings, ...(o.settings || {}) };
      applySettings();
    }).catch(() => {});
    chrome.storage.onChanged.addListener((ch, area) => {
      if (area === 'local' && ch.settings) {
        settings = { ...settings, ...(ch.settings.newValue || {}) };
        applySettings();
      }
    });
  } catch (e) { /* ignore */ }

  document.addEventListener('DOMContentLoaded', applySettings, { once: true });

  // Popup counts reported by main.js (which cannot talk to the extension itself).
  document.addEventListener('ferox-blocked', e => {
    try { const d = JSON.parse(e.detail); if (d && d.kind === 'popup') send({ type: 'blocked', kind: 'popup' }); } catch (err) { /* ignore */ }
  });
})();
