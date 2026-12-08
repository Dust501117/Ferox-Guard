'use strict';
/*
 * Ferox Guard - audit log hash chain (shared by the extension and the offline verifier).
 * Every audit change (add or patch) becomes a chain entry whose hash covers the previous entry.
 * Editing, deleting or inserting a record, or editing the chain, breaks the check.
 */
(function (root) {
  const ZERO = '0'.repeat(64);

  function canon(v) {
    if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
    if (v && typeof v === 'object') {
      return '{' + Object.keys(v).filter(k => v[k] !== undefined).sort()
        .map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
    }
    return JSON.stringify(v === undefined ? null : v);
  }

  async function sha256Hex(str) {
    const subtle = (root.crypto && root.crypto.subtle) || require('crypto').webcrypto.subtle;
    const buf = await subtle.digest('SHA-256', new TextEncoder().encode(str));
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  }

  function entryText(e) {
    return [e.prev, e.seq, e.ts, e.op, e.id || '', e.rec_hash || '', (e.trimmed || []).join(','),
      e.baseline ? canon(e.baseline) : ''].join('|');
  }

  async function verifyChain({ chain = [], chain_base = null, audit = [], anchor = null }) {
    const problems = [];
    const notes = [];
    if (!chain.length && !chain_base) {
      return { ok: false, problems: ['No chain found. The log has no tamper protection yet (older version or chain deleted).'], notes, entries: 0, records: audit.length };
    }
    // 1. Links and hashes.
    let prev = chain_base ? chain_base.hash : ZERO;
    let seq = chain_base ? chain_base.seq : 0;
    let linkBroken = false;
    for (const e of chain) {
      if (e.seq !== seq + 1) { problems.push('Entry numbering jumps at #' + e.seq + ' (expected #' + (seq + 1) + '): an entry was removed or inserted.'); linkBroken = true; }
      if (e.prev !== prev) { problems.push('Entry #' + e.seq + ' does not link to the one before it.'); linkBroken = true; }
      const h = await sha256Hex(entryText(e));
      if (h !== e.hash) { problems.push('Entry #' + e.seq + ' was edited (its hash does not match its content).'); linkBroken = true; }
      prev = e.hash; seq = e.seq;
      if (linkBroken && problems.length > 5) break;
    }
    // 2. What the chain says each record should look like.
    const state = new Map();   // id -> { h, first }
    const trimmed = new Set();
    for (const e of chain) {
      if (e.op === 'genesis') {
        for (const b of e.baseline || []) state.set(b.id, { h: b.h, first: 'genesis' });
      } else if (e.op === 'add') {
        state.set(e.id, { h: e.rec_hash, first: 'add' });
      } else if (e.op === 'patch') {
        const s = state.get(e.id);
        state.set(e.id, { h: e.rec_hash, first: s ? s.first : 'patch' });
      }
      for (const t of e.trimmed || []) { state.delete(t); trimmed.add(t); }
    }
    // 3. Compare with the stored audit records.
    const seen = new Set();
    let verified = 0, unverified = 0;
    for (let i = 0; i < audit.length; i++) {
      const r = audit[i];
      const id = r.event_id || ('legacy-' + i);
      seen.add(id);
      const s = state.get(id);
      if (!s) {
        if (chain_base) unverified++;
        else problems.push('Record "' + (r.filename || id) + '" is not in the chain (added outside Ferox Guard).');
        continue;
      }
      const h = await sha256Hex(canon(r));
      if (h !== s.h) problems.push('Record "' + (r.filename || id) + '" (' + (r.timestamp_utc || '') + ') was edited after it was logged.');
      else verified++;
    }
    for (const [id, s] of state) {
      if (!seen.has(id) && s.first !== 'patch') problems.push('A record the chain knows about is missing from the log (deleted): ' + id);
    }
    if (unverified) notes.push(unverified + ' older record(s) fall before the retained chain window and could not be checked.');
    // 4. Outside anchor (copy of the newest entry kept in a different storage area).
    if (anchor && anchor.seq) {
      const last = chain.length ? chain[chain.length - 1].seq : (chain_base ? chain_base.seq : 0);
      const first = chain.length ? chain[0].seq : last + 1;
      if (anchor.seq > last) problems.push('The chain ends at #' + last + ' but the outside anchor says #' + anchor.seq + ': the chain was cut short or rolled back.');
      else if (anchor.seq >= first) {
        const e = chain.find(x => x.seq === anchor.seq);
        if (!e || e.hash !== anchor.hash) problems.push('Entry #' + anchor.seq + ' does not match the outside anchor: the chain was rewritten.');
      }
    } else {
      notes.push('No outside anchor available, so a full rewrite of the chain could not be ruled out.');
    }
    return { ok: problems.length === 0, problems, notes, entries: chain.length, records: audit.length, verified };
  }

  const api = { canon, sha256Hex, entryText, verifyChain, ZERO };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.FeroxChain = api;
})(typeof self !== 'undefined' ? self : globalThis);
