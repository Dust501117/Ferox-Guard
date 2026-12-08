/*
 * Ferox Guard - popup guard (runs inside the page itself, "MAIN" world)
 *
 * Replaces window.open so a page cannot spawn popups on its own.
 * A popup is allowed only if the user just clicked AND it goes to the same
 * site (or a well-known sign-in site). Everything else is blocked, and a small
 * "Open anyway" box lets you override it.
 */
(() => {
  'use strict';
  if (window.__feroxMain) return;
  window.__feroxMain = true;

  const nativeOpen = window.open;
  let enabled = true;

  const AUTH = /(^|\.)(accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|appleid\.apple\.com|github\.com|facebook\.com|paypal\.com|stripe\.com|okta\.com|auth0\.com|discord\.com|linkedin\.com|zoom\.us|slack\.com)$/i;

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

  function toUrl(u) {
    try { return new URL(String(u), location.href); } catch (e) { return null; }
  }

  document.addEventListener('ferox-settings', e => {
    try { enabled = JSON.parse(e.detail).popupBlock !== false; } catch (err) { /* ignore */ }
  });

  let host = null;
  let timer = null;

  function toast(u, args) {
    if (host) host.remove();
    clearTimeout(timer);
    host = document.createElement('div');
    host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;right:16px;bottom:16px;';
    const root = host.attachShadow({ mode: 'closed' });
    const box = document.createElement('div');
    box.setAttribute('style', 'font:14px/1.4 system-ui,Segoe UI,sans-serif;background:#111;color:#fff;border-left:6px solid #C8102E;padding:12px 14px;border-radius:6px;max-width:340px;box-shadow:0 4px 18px rgba(0,0,0,.45)');
    const title = document.createElement('div');
    title.setAttribute('style', 'font-weight:700;margin-bottom:4px');
    title.textContent = 'Ferox Guard blocked a popup';
    const where = document.createElement('div');
    where.setAttribute('style', 'color:#bdbdbd;font-size:12px;margin-bottom:10px;word-break:break-all');
    where.textContent = u ? 'It wanted to open ' + u.hostname : 'It wanted to open a blank window';
    const btnCss = 'font:inherit;font-size:12px;border:0;border-radius:4px;padding:6px 10px;margin-right:8px;cursor:pointer;';
    const open = document.createElement('button');
    open.setAttribute('style', btnCss + 'background:#e3e3e3;color:#111');
    open.textContent = 'Open anyway';
    open.addEventListener('click', () => { host.remove(); nativeOpen.apply(window, args); });
    const close = document.createElement('button');
    close.setAttribute('style', btnCss + 'background:#C8102E;color:#fff');
    close.textContent = 'Keep blocked';
    close.addEventListener('click', () => host.remove());
    box.append(title, where, open, close);
    root.append(box);
    (document.body || document.documentElement).appendChild(host);
    timer = setTimeout(() => { if (host) host.remove(); }, 9000);
  }

  function report(u, args) {
    try { document.dispatchEvent(new CustomEvent('ferox-blocked', { detail: JSON.stringify({ kind: 'popup' }) })); } catch (e) { /* ignore */ }
    try { toast(u, args); } catch (e) { /* ignore */ }
  }

  const guarded = function open(url, target, features) {
    if (!enabled) return nativeOpen.apply(window, arguments);
    const active = !!(navigator.userActivation && navigator.userActivation.isActive);
    const u = (url === undefined || url === null || url === '') ? null : toUrl(url);
    if (!u) {
      if (active) return nativeOpen.apply(window, arguments);
      report(null, arguments);
      return null;
    }
    const web = u.protocol === 'http:' || u.protocol === 'https:';
    if (active && (!web || regDomain(u.hostname) === regDomain(location.hostname) || AUTH.test(u.hostname))) {
      return nativeOpen.apply(window, arguments);
    }
    report(u, arguments);
    return null;
  };

  try {
    Object.defineProperty(window, 'open', { value: guarded, writable: true, configurable: true });
  } catch (e) { /* page locked it; nothing to do */ }
})();
