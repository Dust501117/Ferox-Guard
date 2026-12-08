'use strict';
const $ = id => document.getElementById(id);
const L = chrome.storage.local;

function cell(tr, text) {
  const td = document.createElement('td');
  td.textContent = text === undefined || text === null ? '' : String(text);
  tr.append(td);
}

function setMsg(id, text, cls) {
  $(id).textContent = text;
  $(id).className = 'msg ' + (cls || '');
}

async function loadPasswordSection() {
  const { pw } = await L.get('pw');
  $('old-wrap').style.display = pw ? '' : 'none';
  $('pw-note').textContent = pw
    ? 'A password is set. Enter it to change it.'
    : 'No password yet. Create one now. Until you do, downloads stay paused and ask you to create it.';
}

$('pw-save').addEventListener('click', async () => {
  if ($('pw-new').value !== $('pw-new2').value) { setMsg('pw-msg', 'The two new passwords are different.', 'err'); return; }
  const r = await chrome.runtime.sendMessage({ type: 'setPassword', oldPassword: $('pw-old').value, newPassword: $('pw-new').value });
  if (r && r.ok) {
    setMsg('pw-msg', 'Password saved.', 'ok');
    $('pw-old').value = $('pw-new').value = $('pw-new2').value = '';
    loadPasswordSection();
  } else setMsg('pw-msg', (r && r.error) || 'Could not save.', 'err');
});

async function loadSettings() {
  const { settings } = await L.get('settings');
  const s = settings || {};
  $('scenario').value = s.scenario || '';
  $('blocklist').value = (s.blocklist || []).join('\n');
  $('vtkey').value = s.vtKey || '';
}

$('save-settings').addEventListener('click', async () => {
  const { settings } = await L.get('settings');
  const blocklist = $('blocklist').value.split('\n').map(x => x.trim().toLowerCase()).filter(Boolean);
  await L.set({ settings: { ...(settings || {}), scenario: $('scenario').value.trim(), blocklist, vtKey: $('vtkey').value.trim() } });
  setMsg('set-msg', 'Saved.', 'ok');
});

function fillTable(table, head, rows) {
  table.textContent = '';
  const tr = document.createElement('tr');
  for (const t of head) { const th = document.createElement('th'); th.textContent = t; tr.append(th); }
  table.append(tr);
  for (const r of rows) {
    const row = document.createElement('tr');
    for (const c of r) cell(row, c);
    table.append(row);
  }
}

async function loadLog() {
  const { audit = [], heartbeats = [] } = await L.get(['audit', 'heartbeats']);
  $('count').textContent = audit.length + ' records, ' + heartbeats.length + ' heartbeats';

  const latest = audit.slice(-100).reverse();
  fillTable($('log'), ['Time (UTC)', 'Decision', 'Chrome result', 'Host', 'File', 'Q1', 'Q4', 'Tries', 'Label'],
    latest.map(r => [
      (r.timestamp_utc || '').replace('T', ' ').slice(0, 19), r.decision,
      r.restart_id ? 'restarted: ' + (r.restart_state || 'in progress') : (r.final_state || ''),
      r.final_host || r.host, r.filename,
      r.q1_score === undefined ? '' : r.q1_score + ' ' + (r.q1_class || '').replace('likely_', '').replace('_', ' '),
      r.q4_risk || '', r.attempts, r.scenario
    ]));

  const groups = {};
  for (const r of audit) {
    if (r.decision === 'pending' || r.decision === 'evaluating') continue;
    const k = r.scenario || '(no label)';
    const g = groups[k] || (groups[k] = { runs: 0, pass1: 0, stopped: 0, override: 0 });
    g.runs++;
    if ((r.decision === 'pass' || r.decision === 'pass_setup') && r.attempts === 1) g.pass1++;
    if (['blocked', 'cancel', 'lockout_cancel'].includes(r.decision)) g.stopped++;
    if (r.decision === 'override_pass') g.override++;
  }
  fillTable($('summary'), ['Scenario label', 'Runs', 'Passed with 1 try', 'Stopped / cancelled', 'Overrides'],
    Object.entries(groups).map(([k, g]) => [k, g.runs, g.pass1, g.stopped, g.override]));
}

$('export').addEventListener('click', async () => {
  const data = await L.get(['audit', 'heartbeats', 'stats', 'settings', 'chain', 'chain_base', 'chain_head']);
  const out = {
    exported_utc: new Date().toISOString(),
    audit: data.audit || [], heartbeats: data.heartbeats || [], stats: data.stats || {},
    settings: { scenario: (data.settings || {}).scenario || '' },
    chain_head: data.chain_head || null, chain_base: data.chain_base || null, chain: data.chain || []
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = 'ferox-guard-audit-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
});

$('verify').addEventListener('click', async () => {
  const msg = $('verify-msg');
  msg.textContent = 'Checking...';
  const d = await L.get(['audit', 'chain', 'chain_base']);
  const sync = await chrome.storage.sync.get('ferox_anchor').catch(() => ({}));
  const r = await FeroxChain.verifyChain({ chain: d.chain || [], chain_base: d.chain_base || null, audit: d.audit || [], anchor: sync.ferox_anchor || null });
  msg.className = 'msg ' + (r.ok ? 'ok' : 'err');
  msg.textContent = (r.ok ? 'LOG OK: ' + r.verified + ' of ' + r.records + ' records match the chain (' + r.entries + ' chain entries).'
    : 'LOG TAMPERED OR DAMAGED:\n- ' + r.problems.join('\n- ')) + (r.notes.length ? '\nNote: ' + r.notes.join(' ') : '');
});

chrome.storage.onChanged.addListener((ch, area) => { if (area === 'local' && (ch.audit || ch.heartbeats)) loadLog(); });

loadPasswordSection();
loadSettings();
loadLog();
