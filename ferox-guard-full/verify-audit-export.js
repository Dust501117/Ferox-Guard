// Offline check of an exported Ferox Guard audit file.  Usage:  node verify-audit-export.js ferox-guard-audit-....json
const fs = require('fs');
const { verifyChain } = require('./chainverify.js');
const f = process.argv[2];
if (!f) { console.log('Usage: node verify-audit-export.js <export.json>'); process.exit(2); }
const d = JSON.parse(fs.readFileSync(f, 'utf8'));
verifyChain({ chain: d.chain || [], chain_base: d.chain_base || null, audit: d.audit || [], anchor: d.chain_head || null }).then(r => {
  console.log(r.ok ? 'LOG OK: ' + r.verified + ' of ' + r.records + ' records match the chain (' + r.entries + ' entries).' : 'LOG TAMPERED OR DAMAGED:\n- ' + r.problems.join('\n- '));
  if (r.notes.length) console.log('Note: ' + r.notes.join(' '));
  process.exit(r.ok ? 0 : 1);
});
