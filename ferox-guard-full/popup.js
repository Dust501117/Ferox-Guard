'use strict';
const $ = id => document.getElementById(id);

async function saveSetting(key, value) {
  const { settings } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...(settings || {}), [key]: value } });
}

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const r = await chrome.runtime.sendMessage({ type: 'getStatus', tabId: tab ? tab.id : -1 });
  if (!r || !r.ok) { $('sub').textContent = 'Could not load status.'; return; }

  $('sub').textContent = 'Guarding your downloads';
  $('gate').textContent = r.hasPassword ? 'Active' : 'Set a password';
  $('gate').className = 'pill ' + (r.hasPassword ? 'dark' : 'red');
  $('popup').checked = r.settings.popupBlock !== false;
  $('ads').checked = r.settings.adBlock !== false;
  $('s-flags').textContent = r.tab.flags;
  $('s-popups').textContent = r.tab.popups;
  $('s-reqs').textContent = r.tab.blockedRequests === null ? '-' : r.tab.blockedRequests;
  $('t-passed').textContent = r.stats.passed || 0;
  $('t-cancelled').textContent = r.stats.cancelled || 0;
  $('t-blocked').textContent = r.stats.blocked || 0;
})();

$('popup').addEventListener('change', e => saveSetting('popupBlock', e.target.checked));
$('ads').addEventListener('change', e => saveSetting('adBlock', e.target.checked));
$('open').addEventListener('click', () => { chrome.runtime.openOptionsPage(); window.close(); });
