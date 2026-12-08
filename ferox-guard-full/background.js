'use strict';
/*
 * Ferox Guard - background service worker
 *
 * Implements the Assignment 4 logic:
 *   Q1  drive-by scoring (5 indicators, 30 s rolling window per tab)
 *   Q2  deceptive-element evidence (flags from content.js + "check 3" here)
 *   Q4  file and source risk
 *   Q1 x Q4 decision matrix, password gate, audit log, heartbeat
 * Plus: popup tab closer and ad-rule switch.
 */

importScripts('config.js'); // holds FEROX_VT_KEY (your VirusTotal key)

const EXT_ID = chrome.runtime.id;
const S = chrome.storage.session;
const L = chrome.storage.local;
const WINDOW_MS = 30000;

const DEFAULTS = { popupBlock: true, adBlock: true, scenario: '', blocklist: [], maxAttempts: 5 };

const EXEC_EXT = new Set(['exe', 'msi', 'scr', 'bat', 'js', 'hta', 'iso', 'apk', 'cmd', 'ps1', 'vbs', 'jar', 'dmg']);
const ARCHIVE_EXT = new Set(['zip', 'rar', '7z']);
const DOC_MIME = /^(application\/(pdf|msword|rtf|vnd\.openxmlformats-officedocument\.[a-z.]+|vnd\.ms-(excel|powerpoint|word)[a-z.-]*)|text\/|image\/)/;
const AUTH_HOSTS = /(^|\.)(accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|appleid\.apple\.com|github\.com|facebook\.com|paypal\.com|stripe\.com|okta\.com|auth0\.com|discord\.com|linkedin\.com|zoom\.us|slack\.com)$/i;

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

function safeUrl(u) {
  try { return new URL(u); } catch (e) { return null; }
}

// Keep origin + path only (drops query strings, which can hold tokens).
function stripQuery(u) {
  const x = safeUrl(u);
  if (!x) return String(u || '').split(/[?#]/)[0];
  if (x.protocol === 'data:') return 'data:' + String(u).slice(5, 30);
  if (x.protocol === 'blob:') return 'blob:' + x.pathname;   // pathname already holds the site and id
  return x.origin + x.pathname;
}

// Website name of a link. A blob: link belongs to the page that made it.
function hostOfUrl(u) {
  const x = safeUrl(u);
  if (!x) return '';
  if (x.protocol === 'blob:') { const y = safeUrl(x.pathname); return y ? y.hostname : ''; }
  return x.hostname || '';
}

// Site a download belongs to: its own web address, the page behind a blob: link, or the referrer.
function originOf(item) {
  const x = safeUrl(item.url);
  if (x && x.protocol === 'blob:') { const y = safeUrl(x.pathname); if (y && /^https?:$/.test(y.protocol)) return y.origin; }
  if (x && /^https?:$/.test(x.protocol)) return x.origin;
  const r = safeUrl(item.referrer);
  return r && /^https?:$/.test(r.protocol) ? r.origin : null;
}

// Rough "registrable domain" (no public-suffix list; good enough here).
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

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function getSettings() {
  const { settings } = await L.get('settings');
  return { ...DEFAULTS, ...(settings || {}) };
}

// One-at-a-time queue per key, so read-modify-write on storage never races.
const locks = new Map();
function withLock(key, fn) {
  const prev = locks.get(key) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  locks.set(key, next);
  next.catch(() => {}).finally(() => { if (locks.get(key) === next) locks.delete(key); });
  return next;
}

function mutate(area, key, init, fn) {
  const lockKey = (area === S ? 's:' : 'l:') + key;
  return withLock(lockKey, async () => {
    const o = await area.get(key);
    const cur = o[key] === undefined ? init() : o[key];
    const res = fn(cur);
    const val = res === undefined ? cur : res;
    await area.set({ [key]: val });
    return val;
  });
}

/* ------------------------------------------------------------------ */
/* Audit log, heartbeat, stats                                         */
/* ------------------------------------------------------------------ */

/* Tamper evidence: every audit change is also written to a hash chain (see chainverify.js). */
importScripts('chainverify.js');
const { canon: chainCanon, entryText: chainEntryText } = self.FeroxChain;
const CHAIN_MAX = 8000, CHAIN_DROP = 4000;
let pendingAnchor = null, anchorTimer = null;

function queueAnchor(e) {
  pendingAnchor = { seq: e.seq, hash: e.hash, ts: e.ts };
  if (anchorTimer) return;
  anchorTimer = setTimeout(() => {
    anchorTimer = null;
    const a = pendingAnchor;
    chrome.storage.sync.set({ ferox_anchor: a }).catch(() => {});
  }, 5000);
}

function chainAdd(op, id, snap, trimmed, extra) {
  return withLock('c:chain', async () => {
    const o = await L.get(['chain', 'chain_base']);
    const chain = o.chain || [];
    let base = o.chain_base || null;
    const last = chain.length ? chain[chain.length - 1] : null;
    const e = Object.assign({
      seq: last ? last.seq + 1 : (base ? base.seq + 1 : 1),
      ts: new Date().toISOString(), op, id: id || '',
      rec_hash: snap ? await sha256Hex(snap) : '', trimmed: trimmed || [],
      prev: last ? last.hash : (base ? base.hash : '0'.repeat(64))
    }, extra || {});
    e.hash = await sha256Hex(chainEntryText(e));
    chain.push(e);
    if (chain.length > CHAIN_MAX) {
      const dropped = chain.splice(0, CHAIN_DROP);
      base = { seq: dropped[dropped.length - 1].seq, hash: dropped[dropped.length - 1].hash };
    }
    await L.set({ chain, chain_base: base, chain_head: { seq: e.seq, hash: e.hash } });
    queueAnchor(e);
  }).catch(console.error);
}

// First run (or first run after upgrading): record what is already in the log as the starting point.
function chainGenesis() {
  return withLock('c:genesis', async () => {
    const o = await L.get(['chain', 'chain_base', 'audit']);
    if ((o.chain && o.chain.length) || o.chain_base) return;
    const baseline = [];
    for (const [i, r] of (o.audit || []).entries()) baseline.push({ id: r.event_id || ('legacy-' + i), h: await sha256Hex(chainCanon(r)) });
    await chainAdd('genesis', '', '', [], { baseline });
  }).catch(console.error);
}

async function appendAudit(rec) {
  let snap = '';
  let trimmedIds = [];
  try {
    await mutate(L, 'audit', () => [], arr => {
      arr.push(rec);
      snap = chainCanon(rec);
      if (arr.length > 3000) trimmedIds = arr.splice(0, arr.length - 3000).map((r, i) => r.event_id || '');
    });
    await chainAdd('add', rec.event_id, snap, trimmedIds.filter(Boolean));
  } catch (e) { console.error(e); }
}

async function updateAudit(pred, patch) {
  let snap = '', id = '';
  try {
    await mutate(L, 'audit', () => [], arr => {
      for (let i = arr.length - 1; i >= 0; i--) {
        if (pred(arr[i])) { Object.assign(arr[i], patch); snap = chainCanon(arr[i]); id = arr[i].event_id || ''; break; }
      }
    });
    if (id) await chainAdd('patch', id, snap, []);
  } catch (e) { console.error(e); }
}

const updateAuditEvent = (eventId, patch) => updateAudit(r => r.event_id === eventId, patch);

function bump(name) {
  return mutate(L, 'stats', () => ({}), s => { s[name] = (s[name] || 0) + 1; }).catch(console.error);
}

function heartbeat(reason) {
  return mutate(L, 'heartbeats', () => [], arr => {
    arr.push({ timestamp_utc: new Date().toISOString(), reason });
    if (arr.length > 1000) arr.splice(0, arr.length - 1000);
  }).catch(console.error);
}

/* ------------------------------------------------------------------ */
/* Password (salted PBKDF2 hash, never the password itself)            */
/* ------------------------------------------------------------------ */

const b64 = u8 => btoa(String.fromCharCode(...u8));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function derive(pw, salt, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, key, 256);
  return new Uint8Array(bits);
}

async function storePassword(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iter = 150000;
  const hash = await derive(pw, salt, iter);
  await L.set({ pw: { salt: b64(salt), hash: b64(hash), iter } });
}

async function checkPassword(pw) {
  const { pw: rec } = await L.get('pw');
  if (!rec || typeof pw !== 'string') return false;
  const got = await derive(pw, unb64(rec.salt), rec.iter);
  const want = unb64(rec.hash);
  if (got.length !== want.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got[i] ^ want[i];
  return diff === 0;
}

const hasPassword = async () => !!(await L.get('pw')).pw;

/* ------------------------------------------------------------------ */
/* Per-tab rolling window (chrome.storage.session)                     */
/* ------------------------------------------------------------------ */

const newTab = () => ({ recent: [], top: null, click: null, overlayTs: 0, flags: [], popups: 0 });

function updateTab(tabId, fn) {
  return mutate(S, 't' + tabId, newTab, st => {
    fn(st);
    const cut = Date.now() - WINDOW_MS;
    st.recent = st.recent.filter(e => e.ts >= cut);
  }).catch(console.error);
}

async function getTab(tabId) {
  if (tabId == null || tabId < 0) return newTab();
  await (locks.get('s:t' + tabId) || Promise.resolve()).catch(() => {});
  const o = await S.get('t' + tabId);
  return o['t' + tabId] || newTab();
}

function badge(tabId, st) {
  const n = (st.flags ? st.flags.length : 0) + (st.popups || 0);
  chrome.action.setBadgeText({ tabId, text: n ? String(n) : '' }).catch(() => {});
  if (n) chrome.action.setBadgeBackgroundColor({ tabId, color: '#C8102E' }).catch(() => {});
}

chrome.webNavigation.onBeforeNavigate.addListener(d => {
  if (d.tabId < 0) return;
  updateTab(d.tabId, st => {
    st.recent.push({ kind: 'nav', ts: d.timeStamp || Date.now(), url: stripQuery(d.url), frameId: d.frameId });
  });
});

chrome.webNavigation.onCommitted.addListener(d => {
  if (d.tabId < 0) return;
  const q = d.transitionQualifiers || [];
  updateTab(d.tabId, st => {
    st.recent.push({
      kind: 'commit', ts: d.timeStamp || Date.now(), url: stripQuery(d.url), frameId: d.frameId,
      type: d.transitionType, redirect: q.includes('client_redirect') || q.includes('server_redirect')
    });
    if (d.frameId === 0) {
      st.top = stripQuery(d.url);
      st.flags = [];
      st.popups = 0;
      badge(d.tabId, st);
    }
  });
});

chrome.webRequest.onBeforeRedirect.addListener(d => {
  if (d.tabId < 0) return;
  updateTab(d.tabId, st => {
    st.recent.push({ kind: 'redirect', ts: d.timeStamp || Date.now(), url: stripQuery(d.url), to: stripQuery(d.redirectUrl), frameId: d.frameId });
  });
}, { urls: ['<all_urls>'], types: ['main_frame', 'sub_frame'] });

function parseCdName(cd) {
  let m = /filename\*\s*=\s*[^']*'[^']*'([^;]+)/i.exec(cd);
  if (m) { try { return decodeURIComponent(m[1].trim()); } catch (e) { /* fall through */ } }
  m = /filename\s*=\s*"?([^";]+)"?/i.exec(cd);
  return m ? m[1].trim() : '';
}

// Remember responses that look like file downloads, so a download event can be
// tied back to a tab and frame (DownloadItem has no tabId).
chrome.webRequest.onHeadersReceived.addListener(d => {
  if (d.tabId < 0) return;
  let cd = '';
  let ct = '';
  for (const h of d.responseHeaders || []) {
    const n = h.name.toLowerCase();
    if (n === 'content-disposition') cd = h.value || '';
    else if (n === 'content-type') ct = (h.value || '').toLowerCase();
  }
  const attach = /^\s*attachment/i.test(cd);
  const ctMain = ct.split(';')[0].trim();
  const nonRender = ctMain && !/^(text\/|image\/|video\/|audio\/|font\/|application\/(json|javascript|x-javascript|xml|xhtml\+xml|wasm|ld\+json|manifest\+json))/.test(ctMain);
  if (!attach && !nonRender) return;
  const rec = { tabId: d.tabId, frameId: d.frameId, type: d.type, method: d.method, url: d.url, ts: d.timeStamp || Date.now(), cdName: parseCdName(cd), ct: ctMain, attach };
  mutate(S, 'atts', () => [], arr => {
    arr.push(rec);
    const cut = Date.now() - 60000;
    while (arr.length && arr[0].ts < cut) arr.shift();
    if (arr.length > 40) arr.splice(0, arr.length - 40);
  }).catch(console.error);
}, { urls: ['<all_urls>'], types: ['main_frame', 'sub_frame', 'other'] }, ['responseHeaders']);

chrome.tabs.onRemoved.addListener(tabId => { S.remove('t' + tabId).catch(() => {}); });

/* ------------------------------------------------------------------ */
/* Q1 - drive-by score                                                 */
/* ------------------------------------------------------------------ */

function hasAutoRedirect(st, start) {
  const click = st.click;
  const evs = st.recent.filter(e => e.ts >= start - 3000 && e.ts <= start + 300);
  if (evs.some(e => e.kind === 'redirect' || (e.kind === 'commit' && e.redirect))) return true;
  // A script-driven navigation soon after a page loaded, with no click in between.
  for (const n of evs.filter(e => e.kind === 'nav')) {
    const prev = st.recent.filter(e => e.kind === 'commit' && e.frameId === n.frameId && e.ts < n.ts).pop();
    if (prev && n.ts - prev.ts <= 3000 && !(click && click.ts >= prev.ts && click.ts <= n.ts)) return true;
  }
  return false;
}

function evalQ1(item, ctx, st, tabInfo) {
  const start = Date.parse(item.startTime) || Date.now();
  const ind = [];
  let score = 0;
  const click = st.click;

  // A real click shortly before the download is how apps like Google Docs work: they redirect and
  // use a hidden frame behind the scenes. So with a click the redirect and hidden-frame points are
  // skipped. With no click they still count in full (that is the drive-by pattern).
  const clickOk = click && click.ts <= start + 500 && start - click.ts <= 10000;
  if (!clickOk) {
    score += 3; ind.push('no_gesture');
    if (hasAutoRedirect(st, start)) { score += 2; ind.push('auto_redirect'); }
    const hidden = (ctx.att && ctx.att.frameId !== 0) || (tabInfo && tabInfo.active === false);
    if (hidden) { score += 2; ind.push('hidden_origin'); }
  }

  const fin = safeUrl(item.finalUrl || '');
  const orig = safeUrl(item.url);
  if (fin && orig) {
    const fd = regDomain(fin.hostname);
    const od = regDomain(orig.hostname);
    const topHost = (safeUrl(st.top) || safeUrl(item.referrer) || {}).hostname || '';
    if (fd !== od && fd !== regDomain(topHost)) { score += 1; ind.push('cross_domain'); }
  }

  const refOrigin = (safeUrl(item.referrer) || {}).origin;
  let related = false;
  if (refOrigin) {
    const origins = new Set();
    if (st.top) origins.add((safeUrl(st.top) || {}).origin);
    for (const e of st.recent) { const o = (safeUrl(e.url) || {}).origin; if (o) origins.add(o); }
    related = origins.has(refOrigin);
  }
  if (!related) { score += 1; ind.push('unrelated_referrer'); }

  const cls = score <= 1 ? 'likely_user_initiated' : score <= 4 ? 'suspicious' : 'likely_drive_by';
  return { score, cls, indicators: ind, start };
}

// Q2 check 3: trusted click, then attachment response + download within 2 s,
// and the clicked label never mentioned a file.
function evalDeceptive(item, ctx, st, start) {
  const click = st.click;
  if (!click || !ctx.att || !ctx.att.attach) return null;
  if (click.ts > start + 300 || start - click.ts > 2000) return null;
  if (ctx.att.ts < click.ts - 100) return null;
  if (click.mentionsFile) return null;
  return { label: click.label || '(unlabelled element)' };
}

/* ------------------------------------------------------------------ */
/* Q4 - file and source risk                                           */
/* ------------------------------------------------------------------ */

function fileExt(name) {
  const m = /\.([a-z0-9]{1,8})$/i.exec(String(name || '').split(/[?#]/)[0]);
  return m ? m[1].toLowerCase() : '';
}

function guessName(item, att) {
  let n = '';
  if (item.filename) n = item.filename.split(/[\\/]/).pop();
  if (!n && att && att.cdName) n = att.cdName;
  if (!n) n = ((safeUrl(item.finalUrl) || {}).pathname || '').split('/').pop();
  if (!n) n = ((safeUrl(item.url) || {}).pathname || '').split('/').pop();
  try { return decodeURIComponent(n); } catch (e) { return n; }
}

// Reputation is optional context. Anything we cannot look up is "unavailable"
// and is NEVER treated as safe.
// Returns { rep, vtIssue }. vtIssue is set when a VirusTotal key exists but the
// lookup could not finish (rate_limit, timeout, bad_key, error), so the prompt can say so.
async function lookupReputation(item, settings) {
  const hosts = [item.url, item.finalUrl].map(hostOfUrl).filter(Boolean);
  for (const h of hosts) {
    for (const b of settings.blocklist || []) {
      const d = String(b).trim().toLowerCase();
      if (d && (h === d || h.endsWith('.' + d))) return { rep: 'known_bad', vtIssue: null };
    }
  }
  if (!settings.vtKey) return { rep: 'unavailable', vtIssue: null };

  // PRIVACY: only public website names are ever sent, reduced to the main domain.
  // Never sent: the file, its name, the path, the query string, your IP address,
  // local or private hosts, cookies, or the page you were on.
  const targets = [...new Set(hosts.map(vtTarget).filter(Boolean))];
  if (!targets.length) return { rep: 'unavailable', vtIssue: null };

  const results = await Promise.all(targets.map(t => vtDomain(t, settings.vtKey)));
  const issue = (results.find(r => r.why) || {}).why || null;
  const vals = results.map(r => r.v);
  if (vals.includes('known_bad')) return { rep: 'known_bad', vtIssue: issue };
  if (vals.includes('unknown')) return { rep: 'unknown', vtIssue: issue };
  if (vals.every(v => v === 'clean')) return { rep: 'clean', vtIssue: null };
  return { rep: 'unavailable', vtIssue: issue || 'error' };
}

// Returns the registrable domain to look up, or null when it should stay private.
function vtTarget(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!host || !host.includes('.')) return null;                 // single-label (localhost, intranet)
  if (/^[\d.]+$/.test(host) || host.includes(':')) return null;  // IP addresses
  if (/\.(local|localhost|internal|lan|home|corp|intranet|private|test|invalid|example)$/.test(host)) return null;
  return regDomain(host);
}

const VT_BACKOFF = { rate_limit: 60000, timeout: 30000, error: 30000, bad_key: 300000 };

// VirusTotal domain lookup. Results cached 24 h per domain to save the free quota.
// 3+ engines malicious -> known_bad; 1-2 malicious/suspicious or never seen -> unknown; else clean.
// Rate limit, timeout, bad key or error -> v:'unavailable' plus a reason in `why`.
// After a failure we pause lookups briefly so downloads are not slowed down again and again.
async function vtDomain(domain, key) {
  const { vtcache = {} } = await L.get('vtcache');
  const c = vtcache[domain];
  if (c && Date.now() - c.ts < 86400000) return { v: c.v, why: null };

  const bo = (await S.get('vtBackoff')).vtBackoff;
  if (bo && Date.now() < bo.until) return { v: 'unavailable', why: bo.why };

  let v = 'unavailable';
  let why = null;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 4000);
  try {
    const r = await fetch('https://www.virustotal.com/api/v3/domains/' + encodeURIComponent(domain), {
      headers: { 'x-apikey': key },
      signal: ctl.signal,
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store'
    });
    if (r.status === 404) v = 'unknown';
    else if (r.status === 429) why = 'rate_limit';
    else if (r.status === 401 || r.status === 403) why = 'bad_key';
    else if (r.ok) {
      const j = await r.json();
      const s = (j.data && j.data.attributes && j.data.attributes.last_analysis_stats) || {};
      const mal = s.malicious || 0;
      const sus = s.suspicious || 0;
      v = mal >= 3 ? 'known_bad' : (mal >= 1 || sus >= 1) ? 'unknown' : 'clean';
    } else why = 'error';
  } catch (e) {
    why = e && e.name === 'AbortError' ? 'timeout' : 'error';
  } finally {
    clearTimeout(timer);
  }

  if (why) {
    await S.set({ vtBackoff: { until: Date.now() + (VT_BACKOFF[why] || 30000), why } });
  } else {
    vtcache[domain] = { v, ts: Date.now() };
    const keys = Object.keys(vtcache);
    if (keys.length > 500) delete vtcache[keys[0]];
    await L.set({ vtcache });
  }
  return { v, why };
}

function evalQ4(item, att, rep) {
  const name = guessName(item, att);
  const ext = fileExt(name);
  const mime = String(item.mime || (att && att.ct) || '').toLowerCase();
  let pts = 0;
  const ind = [];
  if (rep === 'known_bad') { pts += 5; ind.push('known_bad'); }
  else if (rep === 'unknown') { pts += 1; ind.push('unknown_source'); }
  else if (rep === 'unavailable') ind.push('reputation_unavailable');
  if (EXEC_EXT.has(ext)) { pts += 3; ind.push('executable_type'); }
  else if (ARCHIVE_EXT.has(ext)) { pts += 1; ind.push('archive_type'); }
  if (EXEC_EXT.has(ext) && DOC_MIME.test(mime)) { pts += 3; ind.push('mime_mismatch'); }
  if (item.danger && item.danger !== 'safe') { pts += 3; ind.push('chrome_danger:' + item.danger); }
  const risk = (rep === 'known_bad' || pts >= 6) ? 'high' : pts >= 3 ? 'elevated' : 'low';
  return { risk, points: pts, indicators: ind, name, ext };
}

/* ------------------------------------------------------------------ */
/* Q1 x Q4 decision matrix                                             */
/* ------------------------------------------------------------------ */

function decide(cls, risk, knownBad, deceptive) {
  let d;
  if (knownBad) d = { action: 'cancel', override: false, banner: true, reason: 'known_bad' };
  else if (cls === 'likely_drive_by') d = { action: 'cancel', override: true, banner: true, reason: 'likely_drive_by' };
  else if (cls === 'suspicious') {
    if (risk === 'high') d = { action: 'cancel', override: true, banner: true, reason: 'suspicious_high_risk' };
    else d = { action: 'prompt', banner: true, typeWarning: risk === 'elevated', strong: false, delay: 0 };
  } else {
    d = { action: 'prompt', banner: false, typeWarning: risk !== 'low', strong: risk === 'high', delay: risk === 'high' ? 5000 : 0 };
  }
  if (deceptive && d.action === 'prompt') {
    d.strong = true;
    d.banner = true;
    d.delay = Math.max(d.delay || 0, 5000);
  }
  return d;
}

/* ------------------------------------------------------------------ */
/* Download gate                                                       */
/* ------------------------------------------------------------------ */

async function findContext(item) {
  const atts = (await S.get('atts')).atts || [];
  const cands = [item.finalUrl, item.url].filter(Boolean);
  const stripped = cands.map(stripQuery);
  let att = null;
  for (let i = atts.length - 1; i >= 0; i--) {
    const a = atts[i];
    if (cands.includes(a.url) || stripped.includes(stripQuery(a.url))) { att = a; break; }
  }
  let tabId = att ? att.tabId : null;
  if (tabId == null) {
    const refOrigin = (safeUrl(item.referrer) || {}).origin || originOf(item);
    if (refOrigin) {
      const tabs = await chrome.tabs.query({});
      for (const t of tabs) {
        const st = await getTab(t.id);
        if ((safeUrl(st.top) || {}).origin === refOrigin) { tabId = t.id; break; }
      }
    }
  }
  return { att, tabId };
}

function buildChain(st, item) {
  const out = [];
  const push = (kind, url) => { if (url && (!out.length || out[out.length - 1].url !== url)) out.push({ kind, url }); };
  if (st.top) push('page', st.top);
  for (const e of st.recent) {
    if (e.kind === 'redirect') { push('redirect', e.url); push('redirect', e.to); }
    else if (e.kind === 'commit') push(e.redirect ? 'redirect' : 'page', e.url);
    else if (e.kind === 'nav') push('navigation', e.url);
  }
  push('download', stripQuery(item.finalUrl || item.url));
  return out.slice(-8);
}


/* ------------------------------------------------------------------ */
/* 60-second limit, window cleanup, and cleanup when the browser closes */
/* ------------------------------------------------------------------ */

const PROMPT_LIFETIME_MS = 60000;   // a request that is not answered in 60 seconds is cancelled
const promptTimers = new Map();     // download id -> setTimeout handle (backup for the alarm)

function schedulePromptExpiry(id, when) {
  chrome.alarms.create('exp_' + id, { when });
  clearTimeout(promptTimers.get(id));
  promptTimers.set(id, setTimeout(() => { expirePrompt(id).catch(console.error); }, Math.max(0, when - Date.now()) + 500));
}

function clearPromptExpiry(id) {
  chrome.alarms.clear('exp_' + id).catch(() => {});
  clearTimeout(promptTimers.get(id));
  promptTimers.delete(id);
}

// Cancel a request for good: stop the download, close its window, forget the request.
async function expirePrompt(id) {
  clearPromptExpiry(id);
  const key = 'p_' + id;
  const p = (await S.get(key))[key];
  if (!p) return;
  await S.remove(key);
  await chrome.downloads.cancel(id).catch(() => {});
  chrome.downloads.removeFile(id).catch(() => {});
  release(id);
  if (p.held) { updateAuditEvent(p.eventId, { decision: 'cancel', reason: 'timeout_60s' }); bump('cancelled'); }
  else updateAuditEvent(p.eventId, { note: 'window_closed_after_60s' });
  if (p.windowId != null) chrome.windows.remove(p.windowId).catch(() => {});
}

// Empty the whole queue: cancel every held download, forget every request, close every Ferox Guard window,
// and cancel every unfinished download so nothing is left "pending". Used when the browser starts and when
// the last browser window closes (Chrome can keep running in the background, so "start" alone is not enough).
async function clearQueue(reason) {
  try {
    const wins = await chrome.windows.getAll({ populate: true });
    const base = chrome.runtime.getURL('prompt.html');
    for (const w of wins) {
      for (const t of w.tabs || []) {
        if (String(t.url || t.pendingUrl || '').startsWith(base)) await chrome.tabs.remove(t.id).catch(() => {});
      }
    }
  } catch (e) { console.error(e); }
  const all = await S.get(null);
  for (const [k, p] of Object.entries(all)) {
    if (!k.startsWith('p_') || !p) continue;
    clearPromptExpiry(p.id);
    if (p.held) {
      await chrome.downloads.cancel(p.id).catch(() => {});
      chrome.downloads.removeFile(p.id).catch(() => {});
      release(p.id);
      updateAuditEvent(p.eventId, { decision: 'cancel', reason });
      bump('cancelled');
    }
    await S.remove(k);
  }
  updateAudit(r => r.decision === 'pending', { decision: 'cancel', reason });
  for (const state of ['in_progress', 'interrupted']) {
    const list = await chrome.downloads.search({ state }).catch(() => []);
    for (const d of list) {
      if (d.state === 'complete') continue;
      await chrome.downloads.cancel(d.id).catch(() => {});
      chrome.downloads.removeFile(d.id).catch(() => {});
      chrome.downloads.erase({ id: d.id }).catch(() => {});   // also drop it from Chrome's list, so old ones cannot be resumed
    }
  }
}
const startupCleanup = () => clearQueue('browser_restarted');

async function openPrompt(id) {
  try {
    const w = await chrome.windows.create({
      url: chrome.runtime.getURL('prompt.html?id=' + id), type: 'popup', width: 500, height: 780, focused: true
    });
    return w.id;
  } catch (e) {
    console.error('Could not open prompt window', e);
    return null;
  }
}

/* ------------------------------------------------------------------ */
/* Hard hold: Chrome cannot finish a download until every extension    */
/* has answered onDeterminingFilename. We answer only after the user   */
/* decides, so even a tiny file cannot slip through while we think.    */
/* ------------------------------------------------------------------ */

const gated = new Set();      // download ids we are deciding on
const holds = new Map();      // download id -> function that lets Chrome continue
let keepAliveTimer = null;

function keepAlive() {
  if (keepAliveTimer) return;
  keepAliveTimer = setInterval(() => {
    if (!gated.size && !holds.size) { clearInterval(keepAliveTimer); keepAliveTimer = null; return; }
    chrome.runtime.getPlatformInfo().catch(() => {}); // any API call keeps the worker alive
  }, 20000);
}

function release(id) {
  gated.delete(id);
  const h = holds.get(id);
  if (h) { holds.delete(id); try { h(); } catch (e) { /* ignore */ } }
}

chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
  if (!gated.has(item.id)) return;      // not ours to hold: Chrome carries on
  holds.set(item.id, () => suggest());  // keep Chrome's default file name
  keepAlive();
  return true;                          // answer later
});

// Let a held download go ahead. If Chrome can no longer resume it, fetch it again as a last resort.
async function allow(id, fullUrl) {
  release(id);
  await chrome.downloads.resume(id).catch(() => {});
  const cur = (await chrome.downloads.search({ id }))[0];
  if (cur && cur.state === 'interrupted' && fullUrl) {
    await chrome.downloads.download({ url: fullUrl, conflictAction: 'uniquify' }).catch(console.error);
  }
}

// Let the user's approved download go ahead.
// Restartable downloads were cancelled up front, so Chrome is asked to fetch the ORIGINAL link again
// (not the temporary redirect target, which is often single-use). Others are simply released.
const selfStarted = new Map(); // links Ferox Guard itself is restarting -> expiry time

async function approve(p) {
  if (p.refetch) {
    // Chrome may not have filled in byExtensionId yet when onCreated fires, so remember our own restart.
    selfStarted.set(p.refetchUrl, Date.now() + 30000);
    let nid;
    try {
      nid = await chrome.downloads.download({ url: p.refetchUrl, conflictAction: 'uniquify' }); // throws if Chrome refuses
    } catch (e) { selfStarted.delete(p.refetchUrl); throw e; }
    const cur = (await chrome.downloads.search({ id: nid }))[0];
    updateAuditEvent(p.eventId, { restart_id: nid, restart_state: cur ? cur.state : 'in_progress' });
  } else {
    // Cannot be requested again: allow the next download from this site, once, for 2 minutes.
    await mutate(S, 'allow', () => [], arr => {
      const now = Date.now();
      const keep = arr.filter(g => g.until > now && g.origin !== p.origin);
      keep.push({ origin: p.origin, until: now + 120000 });
      return keep;
    });
    updateAuditEvent(p.eventId, { retry_granted: true });
  }
}

async function handleCreated(item) {
  if (item.byExtensionId === EXT_ID || String(item.url || '').startsWith('blob:chrome-extension://' + EXT_ID)) return;
  const own = selfStarted.get(item.url);
  if (own) { selfStarted.delete(item.url); if (Date.now() < own) return; }

  gated.add(item.id);   // must happen before any await, so the filename hold sees it

  // Web links are cancelled at once, before anything else is awaited: a small file can finish in the few
  // milliseconds it takes to pause it and look, and then it would be on the disk without a password.
  // (Page-made blob:/data: downloads cannot be requested again, so they keep the pause-and-allow-once path.)
  const earlyHttp = /^https?:\/\//i.test(item.url || '');
  const earlyCancel = earlyHttp ? chrome.downloads.cancel(item.id).then(() => true).catch(() => false) : null;

  // A download Chrome brings back by itself (resumed after the browser was closed and reopened) is not a new
  // request from a page: it is old. Cancel it quietly, with no window, and remove it from Chrome's list.
  const ageMs = Date.now() - Date.parse(item.startTime || '');
  const openedAtMs = (await S.get('openedAt')).openedAt || null;
  // "Old" means it started before this browser session began, or more than 30 seconds ago. A short age (a
  // second or two) is NOT old: a sleeping service worker can take that long to wake up, and a small file can
  // finish in that time. Treating those as old let a fresh drive-by download through.
  const startMs = Date.parse(item.startTime || '');
  const isOld = Number.isFinite(ageMs) && ((openedAtMs && Number.isFinite(startMs) && startMs < openedAtMs - 1000) || ageMs > 30000);
  if (isOld && item.state === 'complete') {
    // A finished download that Chrome lists again at startup (including files this extension saved after a
    // password). It is not a new request: leave the file and the Chrome list entry alone.
    release(item.id);
    return;
  }
  if (isOld) {
    await chrome.downloads.cancel(item.id).catch(() => {});
    chrome.downloads.removeFile(item.id).catch(() => {});
    chrome.downloads.erase({ id: item.id }).catch(() => {});
    release(item.id);
    appendAudit({
      event_id: crypto.randomUUID(), timestamp_utc: new Date().toISOString(), download_id: item.id,
      host: hostOfUrl(item.url), final_host: hostOfUrl(item.finalUrl), url_hash: await sha256Hex(stripQuery(item.url)),
      mime: item.mime || '', filename: '', decision: 'cancel', reason: 'resumed_old_download', attempts: 0, pass_time: null,
      scenario: ''
    });
    bump('cancelled');
    return;
  }
  keepAlive();

  // Hold the download immediately, then think.
  const paused = earlyHttp ? earlyCancel : chrome.downloads.pause(item.id).then(() => true).catch(() => false);

  const eventId = crypto.randomUUID();
  const settings = await getSettings();
  const urlHost = hostOfUrl(item.url);
  const finHost = hostOfUrl(item.finalUrl);
  appendAudit({
    event_id: eventId, timestamp_utc: new Date().toISOString(), download_id: item.id,
    host: urlHost, final_host: finHost, url_hash: await sha256Hex(stripQuery(item.url)),
    mime: item.mime || '', filename: '', decision: 'evaluating', attempts: 0, pass_time: null,
    scenario: settings.scenario || ''
  });

  await paused;
  const cur = (await chrome.downloads.search({ id: item.id }))[0];
  if (cur && cur.state === 'complete') {
    if (!earlyHttp) {
      updateAuditEvent(eventId, { decision: 'completed_before_gate', note: 'file finished before it could be paused' });
      release(item.id);
      return;
    }
    // A web link finished before the cancel landed: delete the file now and hold the download like any other.
    await chrome.downloads.removeFile(item.id).catch(() => {});
    updateAuditEvent(eventId, { note: 'finished_before_cancel_file_removed' });
  }

  const ctx = await findContext(item);
  const origin = originOf(item);

  // A page-made (blob:, data:) or form-post download cannot be requested again. After you typed your
  // password for one, the next download from the same site is let through once, for 2 minutes.
  let granted = false;
  await mutate(S, 'allow', () => [], arr => {
    const now = Date.now();
    const keep = arr.filter(g => g.until > now);
    const i = keep.findIndex(g => g.origin === origin);
    if (i >= 0 && !earlyHttp) { granted = true; keep.splice(i, 1); }
    return keep;
  }).catch(console.error);
  if (granted) {
    await allow(item.id, null);
    updateAuditEvent(eventId, { decision: 'pass_retry', pass_time: new Date().toISOString(), filename: guessName(item, ctx.att), note: 'allowed once after an earlier password' });
    bump('passed');
    return;
  }

  // Chrome only waits about 10 seconds for an extension, and a small file cannot be paused once its
  // bytes have arrived. So EVERY download is cancelled right now. Web links are requested again after
  // the password; page-made downloads are let through once when you click download again.
  // Nothing can finish while we wait, however long that takes.
  const refetch = /^https?:\/\//i.test(item.url || '') && (!ctx.att || !ctx.att.method || ctx.att.method === 'GET');
  await chrome.downloads.cancel(item.id).catch(() => {});
  chrome.downloads.removeFile(item.id).catch(() => {});
  release(item.id);

  const st = await getTab(ctx.tabId);
  const tabInfo = ctx.tabId != null ? await chrome.tabs.get(ctx.tabId).catch(() => null) : null;
  const q1 = evalQ1(item, ctx, st, tabInfo);
  // Chrome has just opened and nobody clicked anything: this is a restored tab or page re-starting an old
  // download by itself. Cancel it quietly, with no window.
  if (q1.indicators.includes('no_gesture') && await inStartupGrace()) {
    chrome.downloads.erase({ id: item.id }).catch(() => {});
    updateAuditEvent(eventId, { decision: 'cancel', reason: 'startup_no_click', q1_score: q1.score, q1_class: q1.cls, q1_indicators: q1.indicators, host: finHost || urlHost });
    bump('cancelled');
    return;
  }
  const { rep, vtIssue } = await lookupReputation(item, settings);
  const q4 = evalQ4(item, ctx.att, rep);
  const deceptive = evalDeceptive(item, ctx, st, q1.start);
  const dec = decide(q1.cls, q4.risk, rep === 'known_bad', deceptive);
  const pwSet = await hasPassword();

  let mode;
  if (dec.action === 'cancel') mode = 'blocked';
  else mode = pwSet ? 'prompt' : 'setup';
  const override = dec.action === 'cancel' && dec.override && pwSet;
  // 'held' = a decision is pending and a 'no' must cancel the download.
  const held = dec.action !== 'cancel' || override;

  const p = {
    id: item.id, eventId, mode, reason: dec.reason || null, override, held,
    refetch, refetchUrl: item.url, origin,
    vtIssue, banner: !!dec.banner, typeWarning: !!dec.typeWarning, strong: !!dec.strong, delayMs: dec.delay || 0,
    q1: { score: q1.score, cls: q1.cls, indicators: q1.indicators },
    q4: { risk: q4.risk, points: q4.points, indicators: q4.indicators },
    deceptive, chain: buildChain(st, item), sourceHost: (safeUrl(item.referrer) || {}).hostname || urlHost,
    host: finHost || urlHost, filename: q4.name, attempts: 0,
    fullUrl: item.finalUrl || item.url, createdAt: Date.now(), expiresAt: Date.now() + PROMPT_LIFETIME_MS
  };

  updateAuditEvent(eventId, {
    q1_score: q1.score, q1_class: q1.cls, q1_indicators: q1.indicators,
    q4_risk: q4.risk, q4_points: q4.points, q4_indicators: q4.indicators,
    reputation: rep, vt_issue: vtIssue || '', refetch, deceptive: !!deceptive, action: mode, filename: q4.name,
    // diagnostics: was a click seen, and how long before the download did it happen?
    click_seen: !!st.click, click_age_ms: st.click ? q1.start - st.click.ts : null, click_kind: st.click ? st.click.kind : null,
    tab_known: ctx.tabId != null, att_frame: ctx.att ? ctx.att.frameId : null,
    // diagnostics for the startup problem: how old the download was, and how long Chrome had been open
    start_age_ms: Number.isFinite(ageMs) ? ageMs : null, ms_since_browser_open: openedAtMs ? Date.now() - openedAtMs : null,
    decision: dec.action === 'cancel' ? 'blocked' : 'pending'
  });

  if (dec.action === 'cancel') {
    bump('blocked');
  } else {
    bump('paused');
  }

  // Same link asked about again while its window is still open: do not open another window.
  const open = await S.get(null);
  const twin = Object.entries(open).find(([k, q]) => k.startsWith('p_') && q && q.id !== item.id && q.refetchUrl === p.refetchUrl && q.expiresAt > Date.now());
  if (twin) {
    updateAuditEvent(eventId, { decision: 'cancel', reason: 'duplicate_request' });
    if (twin[1].windowId != null) chrome.windows.update(twin[1].windowId, { focused: true }).catch(() => {});
    return;
  }

  await S.set({ ['p_' + item.id]: p });
  schedulePromptExpiry(item.id, p.expiresAt);
  const wid = await openPrompt(item.id);
  if (wid != null) { p.windowId = wid; await S.set({ ['p_' + item.id]: p }); }
}

chrome.downloads.onCreated.addListener(item => { handleCreated(item).catch(console.error); });

chrome.downloads.onChanged.addListener(d => {
  const patch = {};
  if (d.filename && d.filename.current) patch.filename = d.filename.current.split(/[\\/]/).pop();
  if (d.state && d.state.current) {
    patch.final_state = d.state.current;
    if (d.state.current === 'complete') patch.completed_utc = new Date().toISOString();
  }
  if (Object.keys(patch).length) updateAudit(r => r.download_id === d.id, patch);
  if (d.state && d.state.current) updateAudit(r => r.restart_id === d.id, { restart_state: d.state.current });
});

chrome.windows.onRemoved.addListener(async wid => {
  const all = await S.get(null);
  for (const [k, p] of Object.entries(all)) {
    if (!k.startsWith('p_') || !p || p.windowId !== wid) continue;
    clearPromptExpiry(p.id);
    if (p.held) {
      await chrome.downloads.cancel(p.id).catch(() => {});
      chrome.downloads.removeFile(p.id).catch(() => {});
      release(p.id);
      updateAuditEvent(p.eventId, { decision: 'cancel', reason: 'window_closed' });
      bump('cancelled');
    }
    await S.remove(k);
  }
  // Last browser window gone: Chrome is closing. Empty the queue now, so nothing waits for the next start.
  const left = await chrome.windows.getAll().catch(() => []);
  if (!left.length) await clearQueue('browser_closed');
});


/* ------------------------------------------------------------------ */
/* Keep Ferox Guard pages from living on as stray tabs or a mini browser */
/* ------------------------------------------------------------------ */

async function guardPromptTab(tab) {
  try {
    const url = String(tab.pendingUrl || tab.url || '');
    const base = chrome.runtime.getURL('prompt.html');
    const all = await S.get(null);
    const live = Object.entries(all).filter(([k, p]) => k.startsWith('p_') && p);
    if (url.startsWith(base)) {
      const id = Number(new URL(url).searchParams.get('id'));
      const p = (all['p_' + id]) || null;
      if (!p) { await chrome.tabs.remove(tab.id).catch(() => {}); return; }   // old or finished request: close it
      if (p.windowId != null && p.windowId !== tab.windowId) {              // restored into another window: cancel it
        await cancelDownload(id);
        await chrome.tabs.remove(tab.id).catch(() => {});
      }
      return;
    }
    // Somebody opened or navigated to another page inside a Ferox Guard window: move it to a normal window.
    if (live.some(([, p]) => p.windowId === tab.windowId) && url && !url.startsWith('chrome://newtab')) {
      const normal = (await chrome.windows.getAll({ windowTypes: ['normal'] }).catch(() => []))[0];
      if (normal) await chrome.tabs.move(tab.id, { windowId: normal.id, index: -1 }).catch(() => chrome.tabs.remove(tab.id));
      else await chrome.tabs.remove(tab.id).catch(() => {});
    }
  } catch (e) { /* tab already gone */ }
}
chrome.tabs.onCreated.addListener(t => { guardPromptTab(t); });
chrome.tabs.onUpdated.addListener((id, ch, t) => { if (ch.url || ch.status === 'loading') guardPromptTab(t); });

// Chrome can keep running with no windows ("background apps"), so onStartup may never fire. The first normal
// window that opens after none were open means a fresh browsing session: wipe everything left from the last one.
chrome.windows.onCreated.addListener(async w => {
  try {
    if (w.type !== 'normal') return;
    const normals = await chrome.windows.getAll({ windowTypes: ['normal'] });
    if (normals.length === 1) { await S.set({ openedAt: Date.now() }); await clearQueue('browser_opened'); }
  } catch (e) { console.error(e); }
});

const STARTUP_GRACE_MS = 60000;   // first minute after Chrome opens: downloads nobody clicked are cancelled quietly
async function inStartupGrace() {
  const { openedAt } = await S.get('openedAt');
  return !!openedAt && Date.now() - openedAt < STARTUP_GRACE_MS;
}

async function verify(msg, sender) {
  const id = msg.id;
  return withLock('v' + id, async () => {
    const key = 'p_' + id;
    const p = (await S.get(key))[key];
    if (!p) return { ok: false, error: 'This request has expired.' };
    const now = Date.now();
    // Only the window Ferox Guard itself opened for this request may approve it. A tab Chrome restored
    // after a restart is a different window, so it can never approve an old request.
    if (!sender || !sender.tab || p.windowId == null || sender.tab.windowId !== p.windowId) {
      await expirePrompt(id);
      return { ok: false, error: 'This request belongs to an earlier window and was cancelled. Please download again.' };
    }
    if (p.expiresAt && now > p.expiresAt) { await expirePrompt(id); return { ok: false, error: 'This request timed out after 60 seconds and was cancelled.' }; }
    if (p.notBefore && now < p.notBefore) return { ok: false, wait: p.notBefore - now };
    if (!(p.mode === 'prompt' || (p.mode === 'blocked' && p.override))) return { ok: false, error: 'Not allowed.' };

    const good = await checkPassword(msg.password);
    p.attempts = (p.attempts || 0) + 1;

    if (good) {
      try { await approve(p); } catch (e) {
        updateAuditEvent(p.eventId, { refetch_error: String((e && e.message) || e) });
        return { ok: false, error: 'Chrome could not start this download again. Please download it again from the page.' };
      }
      await S.remove(key);
      clearPromptExpiry(id);
      const overrode = p.mode === 'blocked';
      updateAuditEvent(p.eventId, { decision: overrode ? 'override_pass' : 'pass', attempts: p.attempts, pass_time: new Date().toISOString() });
      bump(overrode ? 'overrides' : 'passed');
      return { ok: true, retry: !p.refetch };
    }

    const max = (await getSettings()).maxAttempts || 5;
    if (p.attempts >= max) {
      await S.remove(key);
      clearPromptExpiry(id);
      if (p.held) {
        await chrome.downloads.cancel(id).catch(() => {});
        chrome.downloads.removeFile(id).catch(() => {});
        release(id);
      }
      updateAuditEvent(p.eventId, { decision: 'lockout_cancel', attempts: p.attempts });
      bump('cancelled');
      return { ok: false, locked: true };
    }
    await S.set({ [key]: p });
    updateAuditEvent(p.eventId, { attempts: p.attempts });
    return { ok: false, remaining: max - p.attempts };
  });
}

async function cancelDownload(id) {
  const key = 'p_' + id;
  const p = (await S.get(key))[key];
  if (!p) return { ok: true };
  await S.remove(key);
  clearPromptExpiry(id);
  if (p.held) {
    await chrome.downloads.cancel(id).catch(() => {});
    chrome.downloads.removeFile(id).catch(() => {});
    release(id);
    updateAuditEvent(p.eventId, { decision: 'cancel', reason: 'user_cancelled' });
    bump('cancelled');
  }
  return { ok: true };
}

async function setPassword(msg, sender) {
  if (await hasPassword()) {
    if (!(await checkPassword(msg.oldPassword))) return { ok: false, error: 'Your current password is not right.' };
  }
  if (typeof msg.newPassword !== 'string' || msg.newPassword.length < 4) {
    return { ok: false, error: 'Please use at least 4 characters (a 4-digit PIN works).' };
  }
  await storePassword(msg.newPassword);
  let retry = false;
  if (msg.pendingId != null) {
    const key = 'p_' + msg.pendingId;
    const p = (await S.get(key))[key];
    const okWin = p && sender && sender.tab && p.windowId != null && sender.tab.windowId === p.windowId && (!p.expiresAt || Date.now() <= p.expiresAt);
    if (p && p.mode === 'setup' && !okWin) await expirePrompt(p.id);
    if (p && p.mode === 'setup' && okWin) {
      await S.remove(key);
      clearPromptExpiry(p.id);
      await approve(p).catch(e => updateAuditEvent(p.eventId, { refetch_error: String((e && e.message) || e) }));
      updateAuditEvent(p.eventId, { decision: 'pass_setup', attempts: 1, pass_time: new Date().toISOString() });
      bump('passed');
      retry = !p.refetch;
    }
  }
  return { ok: true, retry };
}

/* ------------------------------------------------------------------ */
/* Messages from content scripts and extension pages                   */
/* ------------------------------------------------------------------ */

async function route(msg, sender) {
  const fromExt = sender.id === EXT_ID && String(sender.url || '').startsWith(chrome.runtime.getURL(''));
  const tabId = sender.tab ? sender.tab.id : null;
  switch (msg && msg.type) {
    case 'click': {
      if (tabId == null) return {};
      const ts = Number.isFinite(msg.ts) ? msg.ts : Date.now();
      await updateTab(tabId, st => {
        st.click = { ts, label: String(msg.label || '').slice(0, 80), mentionsFile: !!msg.mentionsFile, kind: msg.kind || 'click' };
      });
      return { ok: true };
    }
    case 'flag': {
      if (tabId == null) return {};
      await updateTab(tabId, st => {
        if (st.flags.length < 20) st.flags.push({ check: msg.check, label: String(msg.label || '').slice(0, 60), href: String(msg.href || '').slice(0, 200) });
        badge(tabId, st);
      });
      return { ok: true };
    }
    case 'overlayClick': {
      if (tabId == null) return {};
      await updateTab(tabId, st => {
        st.overlayTs = Date.now();
        if (st.flags.length < 20) st.flags.push({ check: 2, label: 'hidden link layer (click blocked)', href: String(msg.href || '').slice(0, 200) });
        badge(tabId, st);
      });
      bump('overlays');
      return { ok: true };
    }
    case 'blocked': {
      if (tabId == null) return {};
      await updateTab(tabId, st => { st.popups = (st.popups || 0) + 1; badge(tabId, st); });
      bump('popups');
      return { ok: true };
    }
    case 'getPending': {
      if (!fromExt) return {};
      const key = 'p_' + msg.id;
      const p = (await S.get(key))[key];
      if (!p) return { ok: false };
      if (p.expiresAt && Date.now() > p.expiresAt) { await expirePrompt(msg.id); return { ok: false }; }
      if (!p.shownAt) {
        p.shownAt = Date.now();
        p.notBefore = p.shownAt + (p.delayMs || 0);
        await S.set({ [key]: p });
      }
      const { fullUrl, refetchUrl, ...pub } = p; // keep full URLs (may hold tokens) out of the page
      return { ok: true, pending: { ...pub, now: Date.now() } };
    }
    case 'verify': return fromExt ? verify(msg, sender) : {};
    case 'cancelDownload': return fromExt ? cancelDownload(msg.id) : {};
    case 'setPassword': return fromExt ? setPassword(msg, sender) : {};
    case 'getStatus': {
      if (!fromExt) return {};
      const settings = await getSettings();
      const st = await getTab(msg.tabId);
      let blockedRequests = null;
      try {
        const r = await chrome.declarativeNetRequest.getMatchedRules({ tabId: msg.tabId });
        blockedRequests = r.rulesMatchedInfo.length;
      } catch (e) { /* not available */ }
      return {
        ok: true, settings, hasPassword: await hasPassword(), stats: (await L.get('stats')).stats || {},
        tab: { flags: st.flags.length, popups: st.popups || 0, blockedRequests }
      };
    }
    default: return {};
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  route(msg, sender).then(sendResponse).catch(e => sendResponse({ ok: false, error: String(e) }));
  return true;
});

/* ------------------------------------------------------------------ */
/* Popup tab closer                                                    */
/* ------------------------------------------------------------------ */

chrome.tabs.onCreated.addListener(async tab => {
  try {
    if (tab.openerTabId == null) return;
    const s = await getSettings();
    if (!s.popupBlock) return;
    const u = safeUrl(tab.pendingUrl || tab.url || '');
    if (!u || !/^https?:$/.test(u.protocol)) return;
    const st = await getTab(tab.openerTabId);
    const opener = await chrome.tabs.get(tab.openerTabId).catch(() => null);
    const oHost = (safeUrl(opener && opener.url) || safeUrl(st.top) || {}).hostname || '';
    if (regDomain(u.hostname) === regDomain(oHost) || AUTH_HOSTS.test(u.hostname)) return;
    const now = Date.now();
    const click = st.click;
    const recentClick = click && (now - click.ts < 5000 || (click.kind === 'contextmenu' && now - click.ts < 60000));
    const hijacked = st.overlayTs && now - st.overlayTs < 3000;
    if (!recentClick || hijacked) {
      await chrome.tabs.remove(tab.id);
      updateTab(tab.openerTabId, t => { t.popups = (t.popups || 0) + 1; badge(tab.openerTabId, t); });
      bump('popups');
    }
  } catch (e) { /* tab may already be gone */ }
});

/* ------------------------------------------------------------------ */
/* Ads switch, heartbeat, install                                      */
/* ------------------------------------------------------------------ */

async function syncRulesets() {
  const s = await getSettings();
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets(s.adBlock ? { enableRulesetIds: ['ads'] } : { disableRulesetIds: ['ads'] });
  } catch (e) { console.error(e); }
}

chrome.storage.onChanged.addListener((ch, area) => { if (area === 'local' && ch.settings) syncRulesets(); });

chrome.runtime.onInstalled.addListener(async details => {
  const { settings } = await L.get('settings');
  if (!settings) await L.set({ settings: { ...DEFAULTS, vtKey: FEROX_VT_KEY } });
  else if (settings.vtKey === undefined) await L.set({ settings: { ...settings, vtKey: FEROX_VT_KEY } });
  await syncRulesets();
  chrome.alarms.create('hb', { periodInMinutes: 5 });
  if (details.reason === 'install') chrome.runtime.openOptionsPage();
});

chrome.runtime.onStartup.addListener(() => { S.set({ openedAt: Date.now() }); syncRulesets(); chrome.alarms.create('hb', { periodInMinutes: 5 }); startupCleanup().catch(console.error); });
chrome.alarms.onAlarm.addListener(a => {
  if (a.name === 'hb') heartbeat('alarm');
  else if (a.name.startsWith('exp_')) expirePrompt(Number(a.name.slice(4))).catch(console.error);
});

// A heartbeat every time the service worker loads (Q3: shows where coverage was lost).
chainGenesis();
heartbeat('worker_start');
syncRulesets();
