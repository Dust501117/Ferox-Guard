'use strict';
// Everything is built with textContent (never innerHTML), because page-controlled
// text such as file names and element labels is shown here.

const id = Number(new URLSearchParams(location.search).get('id'));
const app = document.getElementById('app');

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined) continue;
    e.append(k.nodeType ? k : document.createTextNode(String(k)));
  }
  return e;
}

const START_LABEL = {
  likely_user_initiated: 'Looks like you started it',
  suspicious: 'Suspicious start',
  likely_drive_by: 'Likely drive-by'
};
const RISK_LABEL = { low: 'Low-risk file', elevated: 'Elevated-risk file', high: 'High-risk file' };
const REASON_TEXT = {
  known_bad: 'The source is on your blocked list.',
  likely_drive_by: 'The page started this download by itself, with no click from you.',
  suspicious_high_risk: 'The download started in a suspicious way and the file is high-risk.'
};

// window.close() is ignored for a tab Chrome restored, so remove the tab through the tabs API.
function closeMe() {
  try { chrome.tabs.getCurrent(t => { if (t) chrome.tabs.remove(t.id); else window.close(); }); } catch (e) { window.close(); }
}

function send(msg) { return chrome.runtime.sendMessage(msg); }

function band(kind, title, sub) {
  return h('div', { class: 'band ' + kind }, h('h1', {}, title), h('p', {}, sub));
}

const VT_WHY = {
  rate_limit: 'its request limit was reached',
  timeout: 'it did not answer in time',
  bad_key: 'it did not accept the API key',
  error: 'it could not be reached'
};

function vtNote(p) {
  if (!p.vtIssue) return null;
  return h('div', { class: 'warnbox' },
    'VirusTotal is currently unavailable (' + (VT_WHY[p.vtIssue] || VT_WHY.error) + '). ' +
    'This download was checked without it. The password gate and all other Ferox Guard checks still ran.');
}

function infoCard(p) {
  return h('div', { class: 'card' },
    h('dl', { class: 'kv' },
      h('dt', {}, 'From'), h('dd', {}, p.sourceHost || '(unknown)'),
      h('dt', {}, 'Download'), h('dd', {}, p.host || '(unknown)'),
      h('dt', {}, 'File'), h('dd', {}, p.filename || '(name not known yet)'),
      h('dt', {}, 'Checks'), h('dd', {},
        h('span', { class: 'pill ' + (p.q1.cls === 'likely_user_initiated' ? '' : 'red') }, START_LABEL[p.q1.cls] + ' (' + p.q1.score + ')'),
        ' ',
        h('span', { class: 'pill ' + (p.q4.risk === 'low' ? '' : p.q4.risk === 'high' ? 'dark' : 'red') }, RISK_LABEL[p.q4.risk])
      )
    ),
    vtNote(p)
  );
}

function chainCard(p) {
  if (!p.banner || !p.chain || !p.chain.length) return null;
  return h('div', { class: 'card' },
    h('h2', {}, 'How you got here'),
    h('ul', { class: 'chain' }, p.chain.map(c => h('li', { class: c.kind === 'redirect' ? 'redirect' : '' }, c.kind + ': ' + c.url)))
  );
}

function warnings(p) {
  const out = [];
  if (p.deceptive) {
    out.push(h('div', { class: 'warnbox strong' },
      'A page element labelled "' + p.deceptive.label + '" started this file download. It never said it was a file. This may be a disguised download.'));
  }
  if (p.typeWarning) {
    out.push(h('div', { class: 'warnbox' }, 'This kind of file can run programs on your computer. Only continue if you were expecting it.'));
  }
  if (p.strong) {
    out.push(h('div', { class: 'warnbox strong' }, 'Strong warning: the file or its source looks dangerous. The button unlocks after a short wait so you have time to think.'));
  }
  return out;
}

function msgBox() { return h('div', { class: 'msg', id: 'msg' }); }
function setMsg(text, cls) {
  const m = document.getElementById('msg');
  m.textContent = text;
  m.className = 'msg ' + (cls || '');
}

function passwordForm(p, label) {
  const pw = h('input', { type: 'password', id: 'pw', autocomplete: 'off', placeholder: 'Your Ferox Guard password' });
  const go = h('button', { class: 'btn-red', id: 'go' }, label);
  const cancel = h('button', { class: 'btn-gray', id: 'cancel' }, p.mode === 'blocked' && !p.override ? 'Close' : 'Cancel download');

  let unlockAt = p.notBefore ? Date.now() + (p.notBefore - p.now) : 0;
  const tick = () => {
    const left = Math.ceil((unlockAt - Date.now()) / 1000);
    if (left > 0) { go.disabled = true; go.textContent = label + ' (' + left + ')'; setTimeout(tick, 250); }
    else { go.disabled = false; go.textContent = label; }
  };
  tick();

  async function submit() {
    if (go.disabled) return;
    go.disabled = true;
    const r = await send({ type: 'verify', id, password: pw.value });
    pw.value = '';
    if (r.ok && r.retry) { setMsg('Approved. Go back to the page and click the download button again within 2 minutes. This window will close in a few seconds.', 'ok'); setTimeout(() => closeMe(), 8000); return; }
    if (r.ok) { setMsg('Done. Thank you!', 'ok'); setTimeout(() => closeMe(), 400); return; }
    if (r.locked) { setMsg('Too many wrong passwords. The download was cancelled.', 'err'); setTimeout(() => closeMe(), 2500); return; }
    if (r.wait) { unlockAt = Date.now() + r.wait; tick(); setMsg('Please wait a moment first.', 'err'); return; }
    if (r.remaining !== undefined) setMsg('That password is not right. ' + r.remaining + ' tries left.', 'err');
    else setMsg(r.error || 'Something went wrong.', 'err');
    tick();
    pw.focus();
  }
  go.addEventListener('click', submit);
  pw.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
  cancel.addEventListener('click', async () => { await send({ type: 'cancelDownload', id }); closeMe(); });

  setTimeout(() => pw.focus(), 50);
  return h('div', {}, pw, h('div', { class: 'buttons' }, go, cancel), msgBox());
}

function setupForm(p) {
  const a = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'New password or 4-digit PIN' });
  const b = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Type it again' });
  const go = h('button', { class: 'btn-red' }, 'Save password and download');
  const cancel = h('button', { class: 'btn-gray' }, 'Cancel download');
  go.addEventListener('click', async () => {
    if (a.value !== b.value) { setMsg('The two passwords are different.', 'err'); return; }
    const r = await send({ type: 'setPassword', newPassword: a.value, pendingId: id });
    if (r.ok && r.retry) { setMsg('Saved and approved. Go back to the page and click the download button again within 2 minutes.', 'ok'); setTimeout(() => closeMe(), 8000); }
    else if (r.ok) { setMsg('Saved!', 'ok'); setTimeout(() => closeMe(), 400); }
    else setMsg(r.error || 'Could not save.', 'err');
  });
  cancel.addEventListener('click', async () => { await send({ type: 'cancelDownload', id }); closeMe(); });
  return h('div', {}, h('div', { class: 'card' }, h('p', {}, 'Pick a password or a 4-digit PIN you will remember. A longer password is stronger.')),
    a, h('div', { style: 'height:8px' }), b, h('div', { class: 'buttons' }, go, cancel), msgBox());
}

function render(p) {
  app.textContent = '';
  if (p.mode === 'setup') {
    app.append(band('warn', 'Create your Ferox password', 'This download is paused until you set a password.'),
      h('div', { class: 'wrap' }, infoCard(p), setupForm(p)));
    return;
  }
  if (p.mode === 'blocked') {
    const kids = [infoCard(p), chainCard(p), ...warnings(p)];
    kids.push(h('div', { class: 'warnbox' }, REASON_TEXT[p.reason] || 'Ferox Guard cancelled this download.'));
    if (p.override) {
      kids.push(h('p', { class: 'muted' }, 'If you are sure, you can override once. ' + (p.refetch ? 'Chrome will start the download again. ' : 'You then click download again on the page. ') + 'The override is written to the audit log.'));
      kids.push(passwordForm(p, 'Allow this download'));
    } else {
      kids.push(h('div', { class: 'warnbox strong' }, p.reason === 'known_bad'
        ? 'No override is possible for a blocked source.'
        : 'Create a password in Ferox Guard settings to enable overrides.'));
      const close = h('button', { class: 'btn-gray' }, 'Close');
      close.addEventListener('click', async () => { await send({ type: 'cancelDownload', id }); closeMe(); });
      kids.push(h('div', { class: 'buttons' }, close));
    }
    app.append(band('danger', p.override ? 'Download blocked' : 'Download cancelled', p.override ? p.refetch ? 'Ferox Guard stopped it. Enter your password and Chrome will start it again, or cancel.' : 'Ferox Guard stopped it. Enter your password, then click the download button on the page again, or cancel.' : 'Ferox Guard stopped it before it finished.'), h('div', { class: 'wrap' }, kids));
    return;
  }
  const kind = (p.strong || p.deceptive) ? 'danger' : p.banner ? 'warn' : 'calm';
  const title = p.deceptive ? 'This download may be disguised' : p.banner ? 'This download looks suspicious' : 'Type your password to download';
  app.append(band(kind, title, p.refetch ? 'The download is on hold. After you enter your password, Chrome starts it again.' : 'The download was stopped. After you enter your password, click the download button on the page again.'),
    h('div', { class: 'wrap' }, infoCard(p), chainCard(p), ...warnings(p), passwordForm(p, 'Allow download')));
}

(async () => {
  const r = await send({ type: 'getPending', id });
  if (!r || !r.ok) {
    closeMe();   // old or already-handled request (for example a window Chrome restored): close at once
    return;
  }
  // A window Chrome restored after a restart has a different window id than the one we opened: cancel it.
  const me = await chrome.windows.getCurrent().catch(() => null);
  if (r.pending.windowId != null && me && me.id !== r.pending.windowId) {
    await send({ type: 'cancelDownload', id });
    closeMe();
    return;
  }
  render(r.pending);
  // Whenever this window goes away for any reason (including the browser closing), cancel the request.
  window.addEventListener('pagehide', () => { try { chrome.runtime.sendMessage({ type: 'cancelDownload', id }); } catch (e) { /* closing */ } });
  const until = r.pending.expiresAt;
  if (until) {
    const note = h('div', { class: 'muted', id: 'cd', style: 'text-align:center;margin:8px 0' });
    app.append(note);
    const t = setInterval(() => {
      const left = Math.ceil((until - Date.now()) / 1000);
      if (left <= 0) { clearInterval(t); closeMe(); return; }
      note.textContent = 'Cancels by itself in ' + left + ' seconds.';
    }, 500);
  }
})();
