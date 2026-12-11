(function () {
'use strict';
var S = { state: null, selected: {}, page: 'home', seen: {}, first: true, cache: {}, timer: null, autoAlerts: null, logPos: 0, ui: {}, uiPatch: {}, uiTimer: null, alertSeq: null };
var NAVICON = {"undo": "<path d=\"M9 14L4 9l5-5\"/><path d=\"M4 9h10.5a5.5 5.5 0 0 1 0 11H11\"/>", "home": "<path d=\"M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z\"/>", "dashboard": "<path d=\"M3 3h8v8H3zM13 3h8v5h-8zM13 10h8v11h-8zM3 13h8v8H3z\"/>", "customers": "<path d=\"M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2\"/><circle cx=\"9\" cy=\"7\" r=\"4\"/><path d=\"M22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8\"/>", "assessment": "<path d=\"M9 11l3 3 8-8\"/><path d=\"M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9\"/>", "reports": "<path d=\"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z\"/><path d=\"M14 2v6h6M8 13h8M8 17h8\"/>", "docs": "<path d=\"M4 19.5A2.5 2.5 0 0 1 6.5 17H20\"/><path d=\"M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z\"/>", "alerts": "<path d=\"M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9\"/><path d=\"M13.7 21a2 2 0 0 1-3.4 0\"/>", "incidents": "<path d=\"M12 3l9 16H3z\"/><path d=\"M12 10v4M12 17h.01\"/>", "vulns": "<path d=\"M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z\"/><path d=\"M12 8v4M12 16h.01\"/>", "packages": "<path d=\"M21 16V8l-9-5-9 5v8l9 5z\"/><path d=\"M3.3 7L12 12l8.7-5M12 22V12\"/>", "clone": "<rect x=\"9\" y=\"9\" width=\"11\" height=\"11\"/><path d=\"M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1\"/>", "security": "<rect x=\"5\" y=\"11\" width=\"14\" height=\"10\"/><path d=\"M8 11V7a4 4 0 0 1 8 0v4\"/>", "settings": "<path d=\"M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6\"/>"};
var PAGES = [['home', 'Home'], ['dashboard', 'Dashboard'], ['customers', 'Customers'], ['docs', 'Documentation'], ['alerts', 'Security Alerts'], ['incidents', 'Security Incidents'], ['packages', 'Remediation / Deployment'], ['clone', 'Clone & Backup'], ['undo', 'Undo / Delete'], ['activity', 'Activity log'], ['settings', 'Settings'], ['security', 'Security info']];
NAVICON.activity = NAVICON.reports;
NAVICON.msp = NAVICON.docs;
PAGES.splice(PAGES.findIndex(function (p) { return p[0] === 'docs'; }) + 1, 0, ['msp', 'MSP playbooks']);

/* ---------- helpers ---------- */
function $(s, r) { return (r || document).querySelector(s); }
function el(tag, attrs, kids) {
  var e = document.createElement(tag); attrs = attrs || {};
  Object.keys(attrs).forEach(function (k) {
    var v = attrs[k];
    if (k === 'class') { e.className = v; } else if (k === 'text') { e.textContent = v; }
    else if (k.slice(0, 2) === 'on') { e.addEventListener(k.slice(2), v); }
    else if (v === true) { e.setAttribute(k, ''); } else if (v !== false && v !== null && v !== undefined) { e.setAttribute(k, v); }
  });
  (kids || []).forEach(function (c) { if (c === null || c === undefined) { return; } e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
  return e;
}
function badgeClass(v) {
  v = String(v === null || v === undefined ? '' : v).toLowerCase();
  var c0 = v.charAt(0); if (c0 === '\u2705') { return 'badge b-ok'; } if (c0 === '\u26a0') { return 'badge b-warn'; } if (c0 === '\u274c') { return 'badge b-bad'; }   // licence support marks of the ALSO guides
  if (/^(notapplicable|not applicable|n\/a)$/.test(v)) { return 'badge'; }
  if (v === 'microsoft default') { return 'badge b-warn'; }
  if (/^(critical|high|bad|failed|expired|gap|non-compliant|noncompliant|drifted|missing|error|unreadable|sign-in needed|re-auth|partner|gdap|no)/.test(v)) { return 'badge b-bad'; }
  if (/^(medium|warn|partial|limited|expiring|stale|inactive|report-only|unsupported|needsmapping|new|inprogress)/.test(v)) { return 'badge b-warn'; }
  if (/^(low|ok|covered|on|compliant|full|indesiredstate|signed in|yes|done|resolved)/.test(v)) { return 'badge b-ok'; }
  return 'badge';
}
/* plain-language first, technical detail second: the full original text always stays in the message centre */
var ERRMAP = [
  [/GdapInactive|GDAP (relationship )?(is )?not active/i, 'The GDAP relationship with this customer is not active.', 'Check the relationship in Partner Center (approved, not expired), then run Partner sign-in again.'],
  [/CustomerSignInBlocked|refused by (the )?customer/i, 'The customer refused the sign-in.', 'Ask the customer admin to allow it, or remove the customer; ALSecuro waits before trying again.'],
  [/ConsentRequired|AADSTS65001|needs approval|admin (has )?not (yet )?approved/i, 'The ALSecuro app is not approved in this tenant yet.', 'Use "Grant access" on the Customers page and sign in with an administrator of the customer.'],
  [/AADSTS50173|AADSTS700082|AADSTS70043|partner.{0,20}(re-?auth|sign-?in)/i, 'The saved sign-in has expired or was revoked.', 'Re-authenticate the customer on the Customers page (for GDAP customers: Partner sign-in again).'],
  [/NeedsReauth|NotSignedIn|not signed in|HTTP 401|\b401\b|InvalidAuthenticationToken|AADSTS50076|AADSTS50079|AADSTS50078/i, 'The sign-in for this customer has expired or is missing.', 'Select the customer and use Re-authenticate on the Customers page.'],
  [/HTTP 403|\b403\b|Authorization_RequestDenied|Forbidden|insufficient privileges|role is required|AccessDenied/i, 'Microsoft refused the request: a permission or admin role is missing.', 'Check the missing permissions on the Customers page; for GDAP customers check the GDAP roles of the security group.'],
  [/HTTP 429|\b429\b|TooManyRequests|throttl/i, 'Microsoft is limiting the number of requests right now.', 'ALSecuro retries automatically; try again in a few minutes if it still fails.'],
  [/timed? ?out|timeout|ECONN|Failed to fetch|NetworkError|No such host|name resolution|HTTP 50[234]/i, 'The connection to Microsoft (or to the local ALSecuro server) failed or timed out.', 'Check the network connection and try again.']
];
function explainError(text) {
  var t = String(text || ''); for (var i = 0; i < ERRMAP.length; i++) { if (ERRMAP[i][0].test(t)) { return { what: ERRMAP[i][1], next: ERRMAP[i][2] }; } }
  return null;
}
function toast(msg, err) {
  try { logMessage(err ? 'error' : 'ok', 'message', '', msg); } catch (e) { }
  var x = err ? explainError(msg) : null, t;
  if (x) { var det = String(msg).replace(/\s+/g, ' '); t = el('div', { class: 'toast err' }, [el('div', { class: 'tmain', text: x.what + ' ' + x.next }), el('div', { class: 'tdet', text: 'Details: ' + (det.length > 220 ? det.slice(0, 220) + '... (full text in the message centre)' : det) })]); }
  else { t = el('div', { class: 'toast' + (err ? ' err' : ''), text: msg }); } $('#toasts').appendChild(t); setTimeout(function () { t.remove(); }, err ? 9000 : 5500); }
// Purview areas the Delete window can read (keys = server allowlist in Purview.ps1, $script:AsoPurviewListAreas)
var PV_AREAS = [['dlp', 'DLP policies'], ['autolabel', 'Auto-labeling policies'], ['labelpolicy', 'Label policies'], ['label', 'Sensitivity labels'], ['retention', 'Retention policies'], ['retentionlabel', 'Retention labels'], ['insiderrisk', 'Insider Risk policies'], ['commcompliance', 'Communication compliance policies']];
function api(method, path, body) {
  var o = { method: method, credentials: 'same-origin', headers: { 'X-ALSecuro': '1', 'Content-Type': 'application/json' } };
  if (method !== 'GET') { o.body = JSON.stringify(body || {}); }
  return fetch('/api/' + path, o).then(function (r) { return r.json().catch(function () { return { ok: false, error: 'HTTP ' + r.status }; }); });
}
function modal(title, text, opts) {
  opts = opts || {};
  return new Promise(function (resolve) {
    var m = $('#modal'); $('#mtitle').textContent = title; var p = $('#mtext'); p.textContent = text;
    var old = $('#minput'); if (old) { old.remove(); }
    var inp = null; if (opts.input) { inp = el('input', { type: 'text', id: 'minput', value: opts.value || '', style: 'width:100%;margin-top:10px' }); p.parentNode.insertBefore(inp, $('.mactions', m)); }
    $('#mok').textContent = opts.ok || 'Continue'; $('#mcancel').textContent = opts.cancel || 'Cancel'; $('#mcancel').style.display = opts.noCancel ? 'none' : '';
    m.classList.remove('hidden'); if (inp) { inp.focus(); }
    function done(v) { m.classList.add('hidden'); $('#mok').onclick = null; $('#mcancel').onclick = null; resolve(v); }
    $('#mok').onclick = function () { done(inp ? inp.value : true); }; $('#mcancel').onclick = function () { done(inp ? null : false); };
  });
}
// names of the ticked customers for a confirmation text ("Contoso, Fabrikam and 3 more")
function custNames(ids) { var all = customerRows(), n = (ids || []).map(function (id) { var c = all.filter(function (x) { return x.tenantId === id; })[0]; return c ? c.name : id; }); return n.length > 3 ? n.slice(0, 3).join(', ') + ' and ' + (n.length - 3) + ' more' : n.join(', '); }
function typedConfirm(word, title, text) {
  return modal(title, text + '\n\nType ' + word + ' (capital letters) to confirm.', { input: true, ok: 'Confirm ' + word.toLowerCase() }).then(function (v) {
    if (v === null || v === undefined || v === false) { return null; }
    if (String(v).trim() !== word) { toast('Not confirmed: you have to type ' + word + ' exactly. Nothing was changed.', true); return null; }
    return word;
  });
}
// Wait loops: a lost connection to the local server is retried with backoff; after 2 minutes the caller is told (never shown as success).
var NET_LOST_MS = 120000;
function netOk(st) { st.since = 0; st.n = 0; st.warned = false; }
function netRetry(st, again, onLost) {
  if (!st.since) { st.since = Date.now(); } st.n = (st.n || 0) + 1;
  if (Date.now() - st.since > NET_LOST_MS && onLost && onLost() === false) { return; }
  setTimeout(again, Math.min(15000, 1000 * Math.pow(2, Math.min(st.n, 4))));
}
var LOST_TEXT = 'ALSecuro lost contact with its local server (is it still running?).';
// The main poller's state is reused when it is fresher than 1.5 s, so wait loops do not double the requests.
function freshState() {
  if (S.state && S.stateAt && Date.now() - S.stateAt < 1500) { return Promise.resolve(S.state); }
  return api('GET', 'state').then(function (s) { if (!s || s.ok === false) { throw new Error((s && s.error) || 'no state'); } S.state = s; S.stateAt = Date.now(); return s; });
}
function waitJobs(prefix, minMs, maxMs) {
  return new Promise(function (resolve) {
    var t0 = Date.now(), seen = false, net = {};
    (function wait() {
      freshState().then(function (s) {
        netOk(net); var run = (s.jobs || []).filter(function (j) { return j.name.indexOf(prefix) === 0 && (j.state === 'running' || j.state === 'queued'); }).length;
        if (run) { seen = true; }
        if ((!run && (seen || Date.now() - t0 > (minMs || 4000))) || Date.now() - t0 > (maxMs || 300000)) { resolve(!run); } else { setTimeout(wait, 1500); }
      }).catch(function () { netRetry(net, wait, function () { toast(LOST_TEXT + ' Check the result before you try again.', true); resolve(false); return false; }); });
    })();
  });
}
function ensureWrite(ids, scopes) {
  toast('A Microsoft sign-in window opens - sign in to allow this change (GDAP customers: with your partner account; other customers: with an admin of the customer).');
  var t0 = Date.now();
  return api('POST', 'writesignin', { tenantIds: ids, scopes: scopes || [], confirmed: true }).then(function (w) {
    if (w && w.ok === false) { S.lastWriteError = w.error || ''; return false; }
    return waitJobs('Enable changes', 4000, 300000 * Math.max(1, (ids || []).length)).then(function () {   // several customers sign in one after the other: five minutes each
      return api('GET', 'state').then(function (s) {
        S.state = s; S.lastWriteError = '';
        var okAll = (s.customers || []).filter(function (c) { return ids.indexOf(c.tenantId) >= 0; }).every(function (c) { return c.write; });
        // a sign-in of THIS request that failed or was cancelled is never a success - an older write sign-in of the customer (with fewer permissions) does not count
        if ((s.jobs || []).some(function (j) { return j.name.indexOf('Enable changes') === 0 && j.state === 'failed' && Date.parse(j.finished || j.started || '') >= t0 - 2000; })) { okAll = false; }
        if (!okAll) { var fj = (s.jobs || []).filter(function (j) { return j.name.indexOf('Enable changes') === 0 && j.state === 'failed'; }).sort(function (a, b) { return b.id - a.id; })[0]; if (fj && fj.error && !/cancelled/i.test(fj.error)) { S.lastWriteError = fj.error; } }
        return okAll;
      });
    });
  });
}
/* ----- changes for many customers: readiness, then one customer first (pilot), then the rest ----- */
var MANY_STATE = { ready: 'Ready', partly: 'Partly ready', partner: 'Not ready: GDAP sign-in', approve: 'Not ready: approval', signin: 'Not ready: sign-in' };
function manyGate(ids, types, verb, opts) {
  // resolves with { pilot: tenantId, rest: [tenantIds], left: [rows not ready] } or null when cancelled. Nothing is changed here.
  return new Promise(function (resolve) {
    var box = el('div', { class: 'modalbox wide manybox' }), ov = el('div', { class: 'modal', style: 'z-index:150' }, [box]); document.body.appendChild(ov);
    var rows = [], pilot = '', busy = '', err = '', gone = false; var noPilot = !!(opts && opts.noPilot);   // noPilot: this run repeats one whose pilot already ran in this wizard
    function close(v) { gone = true; ov.remove(); resolve(v); }
    function by(st) { return rows.filter(function (r) { return st.indexOf(r.state) >= 0; }); }
    function load() { busy = 'Checking the customers...'; draw(); return api('POST', 'changes/readiness', { tenantIds: ids, types: types }).then(function (r) { busy = ''; err = (r && r.ok === false) ? (r.error || 'The check failed.') : ''; rows = (r && r.rows) || []; draw(); }).catch(function (e) { busy = ''; err = 'No answer from ALSecuro (' + ((e && e.message) || 'connection lost') + ').'; draw(); }); }
    function signIn(list, text) {
      var t = list.map(function (r) { return r.tenantId; }); busy = text; draw();
      return api('GET', 'writeneed?tenants=' + encodeURIComponent(t.join(',')) + '&types=' + encodeURIComponent(types.join(','))).then(function (r) { return ensureWrite(t, (r && r.scopes) || []); }).then(function (ok) { if (gone) { return; } if (!ok && S.lastWriteError) { toast(writeFailText(), true); } return load(); }).catch(function () { if (!gone) { load(); } });
    }
    function draw() {
      if (gone) { return; } box.textContent = '';
      box.appendChild(el('h3', { text: verb + ' for ' + ids.length + ' customers' }));
      box.appendChild(el('p', { class: 'muted', text: 'Customers that are ready run now; the others are left out with the reason and can be done later. ' + (noPilot ? 'The pilot for this run was already done, so all ready customers run now.' : 'The change first runs on ONE customer (the pilot). You see its result and decide whether to continue with the rest.') }));
      var rd = by(['ready', 'partly']), ap = by(['approve']), pa = by(['partner']), si = by(['signin']);
      box.appendChild(note(rd.length + ' ready' + (pa.length ? ', ' + pa.length + ' covered by one GDAP sign-in' : '') + (ap.length ? ', ' + ap.length + ' need the write app approved' : '') + (si.length ? ', ' + si.length + ' need their own sign-in' : '') + '.', rd.length === rows.length && rows.length ? 'ok' : ''));
      if (err) { box.appendChild(note(err, 'warn')); }
      var tb = makeTable({ key: 'tenantId', max: 340, columns: [{ k: 'name', l: 'Customer' }, { k: 'route', l: 'Route' }, { k: 'stateText', l: 'Status', t: 'badge' }, { k: 'reason', l: 'Details', pre: true }], empty: busy || 'No customers.' });
      tb.set(rows.map(function (r) { return { tenantId: r.tenantId, name: r.name, route: r.route, stateText: MANY_STATE[r.state] || r.state, reason: r.reason }; }));
      box.appendChild(el('div', { class: 'wzscroll' }, [tb.el]));
      var bar = el('div', { class: 'toolbar' });
      if (pa.length) { bar.appendChild(btn('Sign in once for the GDAP customers (' + pa.length + ')', 'primary', function () { signIn(pa, 'Sign in with your partner account in the browser tab...'); }, { disabled: !!busy })); }
      if (ap.length) { bar.appendChild(btn('Approve the write app in ' + ap.length + ' customer(s)', '', function () { busy = 'Approving the write app (Partner Center)...'; draw(); act('gdap/consentwrite', { tenantIds: ap.map(function (r) { return r.tenantId; }) }).then(function (r) { if (!r || r.ok === false) { return; } return waitJobs('Approve ALSecuro write app', 4000, 900000); }).then(function () { if (!gone) { load(); } }).catch(function () { if (!gone) { load(); } }); }, { disabled: !!busy })); }
      if (si.length) { bar.appendChild(btn('Sign in for ' + si.length + ' customer(s), one at a time', '', function () { signIn(si, 'Sign-in tabs open one after the other - sign in with an admin of each customer...'); }, { disabled: !!busy })); }
      bar.appendChild(btn('Check again', 'sm', function () { load(); }, { disabled: !!busy }));
      box.appendChild(bar);
      if (busy) { box.appendChild(el('p', { class: 'muted', text: busy })); }
      if (rd.length && !noPilot) {
        if (!rd.some(function (r) { return r.tenantId === pilot; })) { pilot = rd[0].tenantId; }
        var sel = el('select', { id: 'manypilot' }, rd.map(function (r) { var o = el('option', { value: r.tenantId, text: r.name }); if (r.tenantId === pilot) { o.selected = true; } return o; })); sel.onchange = function () { pilot = sel.value; draw(); };
        box.appendChild(el('p', {}, [el('label', { for: 'manypilot', text: 'Pilot customer (runs first): ' }), sel]));
      }
      var left = rows.length - rd.length, pn = (rd.filter(function (r) { return r.tenantId === pilot; })[0] || {}).name || '';
      box.appendChild(el('div', { class: 'mactions' }, [
        btn('Cancel', 'ghost', function () { close(null); }),
        btn(!rd.length ? 'No customer is ready' : noPilot ? 'Run for ' + rd.length + ' customer(s)' + (left ? ' (' + left + ' left out)' : '') : 'Start with ' + pn + (rd.length > 1 ? ', then ' + (rd.length - 1) + ' more' : '') + (left ? ' (' + left + ' left out)' : ''), 'primary', function () { if (noPilot) { pilot = ''; } close({ pilot: pilot, rest: rd.filter(function (r) { return r.tenantId !== pilot; }).map(function (r) { return r.tenantId; }), left: rows.filter(function (r) { return r.state !== 'ready' && r.state !== 'partly'; }) }); }, { disabled: !rd.length || !!busy })]));
    }
    load();
  });
}
function manyPilotAsk(rows, g, verb) {
  // the pilot has run: show what happened and ask before the other customers are changed. Resolves true to continue.
  return new Promise(function (resolve) {
    var done = rows.filter(function (x) { return x.outcome !== 'Failed' && x.outcome !== 'Skipped'; }).length, failed = rows.filter(function (x) { return x.outcome === 'Failed'; }).length;
    var box = el('div', { class: 'modalbox wide manybox' }), ov = el('div', { class: 'modal', style: 'z-index:150' }, [box]); document.body.appendChild(ov);
    function close(v) { ov.remove(); resolve(v); }
    box.appendChild(el('h3', { text: 'Pilot finished: ' + custNames([g.pilot]) }));
    box.appendChild(note(done + ' done' + (failed ? ', ' + failed + ' failed' : '') + '.  (' + wzCounts(rows) + ')', failed ? 'warn' : 'ok'));
    if (!done) { box.appendChild(note('Nothing succeeded for the pilot customer, so the other customers are not started. Fix the cause and run it again.', 'warn')); }
    box.appendChild(el('div', { class: 'wzscroll' }, [wzResultTable(rows).el]));
    box.appendChild(el('p', { class: 'muted', text: 'Check the result (and the customer tenant if you want). ' + verb + ' then continues with the other ' + g.rest.length + ' customer(s), one after the other, and stops by itself when 3 customers in a row fail completely.' }));
    box.appendChild(el('div', { class: 'mactions' }, [btn('Stop here', 'ghost', function () { close(false); }), btn('Continue with the other ' + g.rest.length + ' customer(s)', 'primary', function () { close(true); }, { disabled: !done })]));
  });
}
function manyLeftRows(g) { return (g.left || []).map(function (r) { return { outcome: 'Skipped', tenant: r.name, tenantId: r.tenantId, type: 'Customer', name: 'Not started', detail: 'Customer not ready - ' + r.reason }; }); }
function manyRun(g, runFor, verb) {
  // runFor(tenantIds) -> Promise<{ job, rows }>. Pilot first, then (after the operator confirmed) the rest. Resolves { job, rows, pilotOnly }.
  if (!g.pilot) { return runFor(g.rest).then(function (b) { return { job: b.job, rows: b.rows.concat(manyLeftRows(g)) }; }); }
  return runFor([g.pilot]).then(function (a) {
    if (!g.rest.length) { return { job: a.job, rows: a.rows.concat(manyLeftRows(g)) }; }
    return manyPilotAsk(a.rows, g, verb).then(function (go) {
      if (!go) { return { job: a.job, rows: a.rows.concat(g.rest.map(function (id) { return { outcome: 'Skipped', tenant: custNames([id]), tenantId: id, type: 'Customer', name: 'Not started', detail: 'Stopped by you after the pilot.' }; }), manyLeftRows(g)), pilotOnly: true }; }
      return runFor(g.rest).then(function (b) { return { job: b.job, rows: a.rows.concat(b.rows, manyLeftRows(g)) }; });
    });
  });
}
// ----- a run over several customers: who is left (failed or not started), run again for them, remember them for later -----
function runNotStarted(x) { return x.outcome === 'Skipped' && (x.name === 'Not started' || /^Not started/.test(x.detail || '')); }
function runOpenCustomers(rows) {
  var all = customerRows(), by = {};
  (rows || []).forEach(function (x) {
    var ns = runNotStarted(x); if (x.outcome !== 'Failed' && x.outcome !== 'Partial' && !ns) { return; }
    var id = x.tenantId || (all.filter(function (c) { return c.name === x.tenant; })[0] || {}).tenantId; if (!id || !all.some(function (c) { return c.tenantId === id; })) { return; }
    var b = by[id] = by[id] || { tenantId: id, name: custNames([id]), failed: 0, notStarted: false }; if (ns) { b.notStarted = true; } else { b.failed++; }
  });
  return Object.keys(by).map(function (k) { return by[k]; });
}
function runRemember(kind, rows, extra) {
  // kept on this PC only (ui-state): which customers the last run left open, so it can be continued later. Nothing runs by itself.
  var o = runOpenCustomers(rows), p = {}; var v = o.length ? { when: new Date().toISOString(), ids: o.map(function (x) { return x.tenantId; }) } : null;
  if (v && extra) { Object.keys(extra).forEach(function (k) { v[k] = extra[k]; }); } p['lastRun_' + kind] = v; saveUi(p);
}
function runRetryBar(rows, verb, onRetry) {
  var o = runOpenCustomers(rows); if (!o.length) { return null; }
  var nf = o.filter(function (x) { return x.failed; }).length, ns = o.filter(function (x) { return x.notStarted && !x.failed; }).length;
  var names = o.slice(0, 6).map(function (x) { return x.name; }).join(', ') + (o.length > 6 ? ' and ' + (o.length - 6) + ' more' : '');
  return el('div', { class: 'note warn retrybar' }, [el('span', { text: (nf ? nf + ' customer(s) with failed items' : '') + (nf && ns ? ', ' : '') + (ns ? ns + ' customer(s) not started' : '') + ': ' + names + '.  ' }),
    btn(verb + ' again for ' + (o.length === 1 ? 'this customer' : 'these ' + o.length + ' customers'), 'sm', function () { onRetry(o.map(function (x) { return x.tenantId; })); })]);
}
function lastRunNote(kind, text, open) {
  // on the page: "the last run left N customers open - continue". Customers that were removed since are dropped.
  var v = (S.ui || {})['lastRun_' + kind]; if (!v || !v.ids) { return null; }
  var ids = v.ids.filter(function (id) { return customerRows().some(function (c) { return c.tenantId === id; }); }); if (!ids.length) { return null; }
  var d = new Date(v.when), when = isNaN(d) ? '' : d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  var box = el('div', { class: 'note warn retrybar' }, [el('span', { text: text + (when ? ' (' + when + ')' : '') + ': ' + ids.length + ' customer(s) failed or were not started - ' + custNames(ids.slice(0, 5)) + (ids.length > 5 ? ' and ' + (ids.length - 5) + ' more' : '') + '.  ' }),
    btn('Continue with ' + (ids.length === 1 ? 'this customer' : 'these ' + ids.length + ' customers'), 'sm', function () { open(ids, v); }),
    btn('Dismiss', 'sm ghost', function () { var p = {}; p['lastRun_' + kind] = null; saveUi(p); box.remove(); })]);
  return box;
}
function writeFailText() { return S.lastWriteError ? 'The sign-in failed: ' + S.lastWriteError.replace(/\s+/g, ' ').slice(0, 300) + ' - nothing was changed. (Activity log > Diagnostics shows sign-in details.)' : 'The sign-in was cancelled or not completed - nothing was changed.'; }
function consentNotice(text, bad) {
  S.lastConsentMsg = bad ? text : ''; toast(text, !!bad);
  if (S.activeWz && S.activeWz.alive && S.activeWz.alive()) { S.activeWz.setStatus(text, bad ? 'warn' : ''); }
}
// The Microsoft sign-in page did not open, was closed, or is behind other windows: open it again (ALSecuro's local start page forwards to Microsoft; the same sign-in, no new request)
function signinAgainBtn(si) {
  var b = btn('Open the sign-in page again', 'sm', function () { var w = window.open(si.url, '_blank', 'noopener'); if (!w) { toast('The browser blocked the new tab - copy this address into the browser: ' + si.url, true); } });
  b.title = 'Use this when no Microsoft sign-in page is open, or it was closed. ' + (si.step || ''); return b;
}
function waitConsentJobs(prefix, t0) {
  // waits for the browser sign-in job(s) and returns what really happened: { errors: [...] }
  return new Promise(function (resolve) {
    var seen = false, start = Date.now(), net = {};
    (function wait() {
      freshState().then(function (st) {
        netOk(net); var js = (st.jobs || []).filter(function (j) { return j.name.indexOf(prefix) === 0 && Date.parse(j.started) >= t0 - 3000; });
        var run = js.filter(function (j) { return (j.state === 'running' || j.state === 'queued'); }).length; if (run) { seen = true; }
        if (S.activeWz && S.activeWz.alive && S.activeWz.alive() && run) { S.activeWz.setStatus('Waiting for you in the browser window: sign in and accept the permissions there. No Microsoft page open? Use \'Open the sign-in page again\' in the job list at the bottom. (Cancel stops waiting.)  ' + Math.round((Date.now() - start) / 1000) + ' s', 'busy'); }
        if ((!run && (seen || Date.now() - start > 8000)) || Date.now() - start > 600000) { resolve({ errors: js.filter(function (j) { return j.state === 'failed' && j.error; }).map(function (j) { return j.error; }), timedOut: !!run }); }
        else { setTimeout(wait, 1500); }
      }).catch(function () { netRetry(net, wait, function () { resolve({ errors: [LOST_TEXT + ' The sign-in result is unknown - check the customer before you try again.'], timedOut: true }); return false; }); });
    })();
  });
}
function ensureScopes(r) {
  var msg = 'To read ' + (r.sections || []).join(', ') + ' for ' + (r.names || []).join(', ') + ', ALSecuro needs these read-only permissions. They are asked once for all sections together and never change anything:\n\n' + (r.scopes || []).join('\n') + '\n\nA Microsoft sign-in window opens - an admin of the customer approves them once.';
  return modal('Read permissions needed', msg, { ok: 'Approve permissions', cancel: 'Not now' }).then(function (ok) {
    if (!ok) { return false; }
    var t0 = Date.now(); if (S.activeWz && S.activeWz.alive && S.activeWz.alive()) { S.activeWz.signingIn = true; S.activeWz.setStatus('Opening the Microsoft sign-in window...', 'busy'); }
    return api('POST', 'extend', { tenantIds: r.tenantIds, scopes: r.scopes }).then(function () { return waitConsentJobs('More permissions', t0); }).then(function (res) {
      if (S.activeWz) { S.activeWz.signingIn = false; }
      if (res.errors.length) { consentNotice('The permission request did not complete: ' + res.errors[0].replace(/\s+/g, ' ').slice(0, 420), true); return false; }
      if (res.timedOut) { consentNotice('No answer from the Microsoft window yet - press Try again when you have signed in.', true); return false; }
      return api('GET', 'consent/check?tenants=' + encodeURIComponent(r.tenantIds.join(',')) + '&scopes=' + encodeURIComponent((r.scopes || []).join(','))).then(function (c) {
        var still = (c.tenants || []).filter(function (x) { return (x.missing || []).length; });
        if (still.length) { consentNotice('Microsoft did not grant: ' + still.map(function (x) { return x.name + ' - ' + x.missing.join(', '); }).join('; ') + '. An administrator of the customer has to approve them (Global Administrator, or Privileged Role / Cloud Application Administrator). Nothing was changed.', true); return false; }
        return true;
      });
    });
  });
}
// ----- the customer's OWN break-glass group(s) for Conditional Access: one row per customer, several groups allowed -----
// W.bgOwn = { tenantId: [{ id, name }] }; tenants = [{ id, name }]; onChange() after every change
function bgOwnMissing(W, tenants) { return tenants.filter(function (c) { return !((W.bgOwn || {})[c.id] || []).length; }).map(function (c) { return c.name; }); }
function bgOwnMap(W, tenants) { return tenants.filter(function (c) { return ((W.bgOwn || {})[c.id] || []).length; }).map(function (c) { return { tenantId: c.id, groupIds: W.bgOwn[c.id].map(function (g) { return g.id; }) }; }); }
function bgOwnText(W, tenants) { return tenants.map(function (c) { var g = (W.bgOwn || {})[c.id] || []; return c.name + ': ' + (g.length ? g.map(function (x) { return '"' + x.name + '"'; }).join(', ') : 'NO group excluded'); }).join('\n'); }
function bgOwnPicker(sh, W, tenants, onChange) {
  W.bgOwn = W.bgOwn || {};
  var search = function (ids, q) { return api('POST', 'breakglass/groups', { tenantIds: ids, q: q }).then(awaitAsync); };
  var box = el('div', { class: 'bgown', style: 'margin-top:10px' }); var rowUi = {};
  var findIn = el('input', { type: 'text', value: W.bgOwnName || '', placeholder: 'for example: Emergency Access', maxlength: '120', style: 'min-width:260px' });
  var findSt = el('span', { class: 'muted' });
  var findBtn = btn('Find in all customers', 'sm', function () {
    var v = findIn.value.trim(); W.bgOwnName = v; if (v.length < 2) { toast('Type at least 2 characters of the group name.', true); return; }
    findBtn.disabled = true; findSt.textContent = ' Searching ' + tenants.length + ' customer(s)...';
    search(tenants.map(function (c) { return c.id; }), v).then(function (r) {
      if (!sh.alive()) { return; } findBtn.disabled = false;
      if (!r || r.ok === false) { findSt.textContent = ' The search failed: ' + ((r && r.error) || 'no answer') + '.'; return; }
      var hit = 0;
      (r.rows || []).forEach(function (x) {
        var ui = rowUi[x.tenantId]; if (!ui) { return; }
        var gs = x.groups || [], exact = gs.filter(function (g) { return g.name.toLowerCase() === v.toLowerCase(); }), one = exact.length === 1 ? exact[0] : (gs.length === 1 ? gs[0] : null);
        if (x.error) { ui.st.textContent = 'Could not be searched: ' + x.error; ui.hits([]); }
        else if (one) { W.bgOwn[x.tenantId] = [one]; hit++; ui.st.textContent = ''; ui.hits([]); ui.chips(); }
        else if (!gs.length) { ui.st.textContent = 'No security group with this name here - search below and choose one.'; ui.hits([]); }
        else { ui.st.textContent = gs.length + ' groups match - choose the right one:'; ui.hits(gs); }
      });
      findSt.textContent = ' Found in ' + hit + ' of ' + tenants.length + ' customer(s).'; onChange();
    }).catch(function (e) { if (sh.alive()) { findBtn.disabled = false; findSt.textContent = ' The search failed: ' + ((e && e.message) || 'no answer') + '.'; } });
  });
  findIn.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); findBtn.click(); } });
  box.appendChild(el('div', { class: 'toolbar' }, [el('span', { class: 'muted', text: 'Same group name in every customer? ' }), findIn, findBtn, findSt]));
  var t = el('table', { class: 'kvt' });
  tenants.forEach(function (c) {
    var chips = el('div', { class: 'chips' }), st = el('div', { class: 'muted' }), res = el('div', { class: 'chips', style: 'margin-top:4px' }), tok = 0, timer = null;
    var q = el('input', { type: 'text', placeholder: 'Search the security groups of this customer...', maxlength: '120', style: 'width:100%;margin-top:4px' });
    function drawChips() {
      chips.textContent = ''; var gs = W.bgOwn[c.id] || [];
      if (!gs.length) { chips.appendChild(el('span', { class: 'badge b-warn', text: 'No group chosen' })); }
      gs.forEach(function (g) { var x = el('b', { text: '×', title: 'Remove' }); x.onclick = function () { W.bgOwn[c.id] = (W.bgOwn[c.id] || []).filter(function (y) { return y.id !== g.id; }); drawChips(); onChange(); }; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode(g.name), x])); });
    }
    function drawHits(gs) {
      res.textContent = '';
      gs.forEach(function (g) { if ((W.bgOwn[c.id] || []).some(function (y) { return y.id === g.id; })) { return; } res.appendChild(btn('+ ' + g.name, 'sm', function () { W.bgOwn[c.id] = (W.bgOwn[c.id] || []).concat([g]); st.textContent = ''; drawChips(); drawHits(gs); onChange(); })); });
    }
    q.addEventListener('input', function () {
      clearTimeout(timer); var v = q.value.trim(), my = ++tok; res.textContent = ''; if (v.length < 2) { st.textContent = ''; return; }
      timer = setTimeout(function () {
        st.textContent = 'Searching...';
        search([c.id], v).then(function (r) {
          if (!sh.alive() || my !== tok) { return; } var x = ((r && r.rows) || [])[0];   // only the newest search of this row is shown
          if (!r || r.ok === false || !x) { st.textContent = 'The search failed: ' + ((r && r.error) || 'no answer') + '.'; return; }
          if (x.error) { st.textContent = 'Could not be searched: ' + x.error; return; }
          st.textContent = (x.groups || []).length ? '' : 'No security group contains "' + v + '".'; drawHits(x.groups || []);
        }).catch(function (e) { if (sh.alive() && my === tok) { st.textContent = 'The search failed: ' + ((e && e.message) || 'no answer') + '.'; } });
      }, 400);
    });
    rowUi[c.id] = { st: st, chips: drawChips, hits: drawHits }; drawChips();
    t.appendChild(el('tr', {}, [el('th', { text: c.name }), el('td', {}, [chips, q, st, res])]));
  });
  box.appendChild(t);
  var sk = check('Customers without a chosen group get NO exclusion (not recommended - a policy mistake can lock every administrator out)', !!W.bgOwnSkip); sk.input.onchange = function () { W.bgOwnSkip = sk.input.checked; onChange(); }; box.appendChild(sk.el);
  return box;
}
function bgState(ids) { return api('GET', 'breakglass?tenants=' + encodeURIComponent(ids.join(','))).then(awaitAsync).then(function (r) { return r || { rows: [] }; }); }
function awaitAsync(r) {
  // a slow server read runs in the background: poll until it is done (never blocks the app)
  if (!r || !r.pending || !r.key) { return Promise.resolve(r); }
  return new Promise(function (resolve) { var t0 = Date.now(); (function wait() { api('GET', 'async?key=' + r.key).then(function (x) { if (x && x.done) { var o = {}; Object.keys(r).forEach(function (k) { o[k] = r[k]; }); o.pending = false; o.rows = x.rows || []; if (x.failed) { o.ok = false; o.error = x.error || 'The background read failed.'; } resolve(o); } else if (!x || x.ok === false || Date.now() - t0 > 300000) { resolve({ ok: false, error: (x && x.error) || 'Timed out.' }); } else { setTimeout(wait, 1000); } }); })(); });
}
function act(path, body) {
  body = body || {};
  return api('POST', path, body).then(function (r) {
    if (r && r.needsApps) {
      return appsChoice().then(function (c) {
        if (c === 'manual') { return showAppSetup().then(function (ok) { return ok ? act(path, body) : null; }); }
        if (c !== 'auto') { return null; }
        toast('Registering the ALSecuro apps - sign in with an admin of your own tenant in the browser window.');
        return api('POST', 'apps/register', { confirmed: true }).then(function () {
          return new Promise(function (resolve) {
            var t0 = Date.now();
            (function wait() {
              Promise.all([api('GET', 'apps'), api('GET', 'state')]).then(function (x) {
                var st = x[0] && x[0].status, jobs = (x[1] && x[1].jobs) || []; var job = jobs.filter(function (j) { return j.name === 'Register ALSecuro apps'; })[0];
                if (job && job.state === 'failed') { resolve({ error: job.error || 'unknown error' }); }
                else if (st && (st.Registered || (r.gdap && st.GdapReady)) && !st.NeedsUpdate && (!job || (job.state !== 'running' && job.state !== 'queued'))) { resolve({ ok: true }); }
                else if (Date.now() - t0 > 420000) { resolve({ error: 'Timed out waiting for the registration.' }); }
                else { setTimeout(wait, 2000); }
              });
            })();
          });
        }).then(function (res) {
          if (res.error) { return modal('Registering the ALSecuro apps failed', res.error, { ok: 'Close', noCancel: true }).then(function () { return null; }); }
          toast('ALSecuro apps registered - continuing.'); return act(path, body);
        });
      });
    }
    if (r && r.needsAzureWrite) {
      toast('A Microsoft sign-in window opens - sign in to allow changes to Azure resources.');
      return api('POST', 'azurewritesignin', { tenantIds: r.tenantIds }).then(function () {
        return new Promise(function (resolve) { var t0 = Date.now(), net = {}; (function wait() { freshState().then(function (s) { netOk(net); var rows = (s.customers || []).filter(function (c) { return r.tenantIds.indexOf(c.tenantId) >= 0; }); if (rows.length && rows.every(function (c) { return c.azureWrite; })) { resolve(true); return; }
          var sj = (s.jobs || []).filter(function (j) { return /^Azure changes/.test(j.name); }); var busy = sj.some(function (j) { return j.state === 'running' || j.state === 'queued'; });
          if ((!busy && Date.now() - t0 > 6000) || Date.now() - t0 > 300000) { var fj = sj.filter(function (j) { return j.state === 'failed'; })[0]; toast('The sign-in for Azure changes did not complete' + (fj && fj.error ? ': ' + fj.error : '') + '. Nothing was changed.', true); resolve(false); } else { setTimeout(wait, 1500); } }).catch(function () { netRetry(net, wait, function () { toast(LOST_TEXT + ' The Azure sign-in result is unknown - nothing was changed.', true); resolve(false); return false; }); }); })(); });
      }).then(function (ok) { return ok ? act(path, body) : null; });
    }
    if (r && r.needsScopes) {
      body._sc = (body._sc || 0) + 1;
      if (body._sc > 2) { delete body._sc; consentNotice('Microsoft still reports missing permissions (' + (r.scopes || []).join(', ') + '). Nothing was changed. Check the sign-in account is an administrator of the customer, then try again.', true); return null; }
      return ensureScopes(r).then(function (ok) {
        if (ok) { return act(path, body); }
        if (path === 'assess' && !body.limitToGranted) { body.limitToGranted = true; toast('Sections that need more permissions are skipped.'); return act(path, body); }
        return null;
      });
    }
    if (r && r.needsMdeConsent) {
      body._md = (body._md || 0) + 1;
      if (body._md > 1) { delete body._md; toast('Defender for Endpoint was not approved ' + (r.mode === 'write' ? 'for changes' : 'for reading') + '. Nothing was changed.', true); return null; }
      toast('A Microsoft consent tab opens: an administrator of the customer approves Defender for Endpoint ' + (r.mode === 'write' ? 'for changes' : 'for reading') + '.');
      return api('POST', 'mde/consent', { tenantIds: r.tenantIds, mode: r.mode }).then(function (x) { if (!x || x.ok === false) { toast((x && x.error) || 'Could not start the approval.', true); return null; } return waitJobs('Defender for Endpoint approval', 8000).then(function () { return act(path, body); }); });
    }
    if (r && r.needsPurviewSignIn) {
      toast('A Microsoft sign-in tab opens for Purview (Security & Compliance) - sign in there.');
      return api('POST', 'purview/signin', { tenantIds: r.tenantIds }).then(function () { return waitJobs('Purview sign-in'); }).then(function () { return act(path, body); });
    }
    if (r && r.needsWrite) {
      body._wr = (body._wr || 0) + 1;
      if (body._wr > 1) { delete body._wr; toast('Microsoft did not grant the permission' + (r.missing && r.missing.length ? 's ' + r.missing.join(', ') : '') + '. An admin of the customer has to approve it (Global Administrator or the matching admin role). Nothing was changed.', true); return null; }
      return ensureWrite(r.tenantIds, r.scopes).then(function (ok) { if (!ok) { delete body._wr; toast(writeFailText(), true); return null; } return act(path, body); });
    }
    if (r && r.needsUnlock) { return unlockCustomer(r.tenantId, r.name).then(function (ok) { return ok ? act(path, body) : null; }); }
    if (r && r.needsConfirm) { var ask = r.typed ? typedConfirm(r.typed, 'Please confirm', r.message).then(function (v) { if (v) { body.typed = v; } return !!v; }) : modal('Please confirm', r.message); return ask.then(function (ok) { if (!ok) { return null; } body.confirmed = true; body._cf = (body._cf || 0) + 1; if (body._cf > 3) { return null; } return act(path, body); }); }
    return handle(r);
  });
}
// a protected customer: its name has to be typed, which opens it for changes for 15 minutes on this PC
function unlockCustomer(tenantId, name) {
  return modal('Protected customer', '"' + name + '" is a protected customer. Type its name exactly to allow changes for 15 minutes.', { ok: 'Unlock', input: true, value: '' }).then(function (v) {
    if (v === null || v === undefined || v === false) { return false; }
    return api('POST', 'protect/unlock', { tenantId: tenantId, typed: String(v) }).then(function (x) { handle(x); return !!(x && x.ok !== false); });
  });
}
function teamCard() {
  // team folder (status of every PC in one view) and protected customers
  var box = card([el('h2', { text: 'Team and protected customers' }), el('p', { class: 'muted', text: 'Loading...' })]); var shown = null;
  function load() {
    return api('GET', 'team').then(function (r) {
      var t = (r && r.team) || {}; box.textContent = ''; box.appendChild(el('h2', { text: 'Team and protected customers' }));
      box.appendChild(el('p', { class: 'muted', text: 'Team folder: every technician runs ALSecuro on an own PC. With a shared folder (for example a network share) each PC writes one file there every 15 minutes: baseline status, backup status and the fix queue as numbers, and its change log. The view below combines the files of all PCs. Never written there: sign-ins, tokens, backups, policy contents, passwords, webhook addresses. Limits: whoever can write to the folder can replace a file; the change log of each PC is verified on its own. What a technician may do in a customer is decided by the GDAP roles in Partner Center, not here.' }));
      var set = function () { modal('Team folder', 'Full path of a folder that every technician can read and write (it must exist). Leave empty and press Save to switch the team folder off.', { ok: 'Save', input: true, value: t.folder || '' }).then(function (v) { if (v === null || v === undefined || v === false) { return; } act('team/set', { folder: String(v).trim() }).then(function () { shown = null; setTimeout(load, 1500); }); }); };
      var lp = t.last ? (t.last.ok ? 'last written ' + new Date(t.last.utc).toLocaleString() : 'NOT written: ' + (t.last.error || 'unknown reason')) : 'not written yet';
      box.appendChild(el('div', { class: 'kv' }, [el('b', { text: 'Folder' }), el('span', { text: t.folder || 'not set' }), el('b', { text: 'This PC' }), el('span', { text: (t.id || '') + (t.folder ? ' - ' + lp : '') })]));
      box.appendChild(el('div', { class: 'toolbar' }, [btn(t.folder ? 'Change folder...' : 'Set team folder...', t.folder ? '' : 'primary', set), btn('Write this PC now', '', function () { act('team/publish', {}).then(function () { setTimeout(load, 2500); }); }, { disabled: !t.folder }), btn('Show team view', 'primary', function () { view(); }, { disabled: !t.folder })]));
      var tv = el('div', {}); box.appendChild(tv); if (shown) { draw(tv, shown); }
      box.appendChild(el('h3', { text: 'Protected customers' }));
      box.appendChild(el('p', { class: 'muted', text: 'Before anything is changed in a protected customer its name has to be typed; that opens it for 15 minutes on this PC. The approved fix rule never changes a protected customer. This guards against a wrong tick in a long list - it is not an access control.' }));
      var pl = el('div', { class: 'kv' });
      (t.protected || []).forEach(function (c) {
        pl.appendChild(el('b', { text: c.name })); pl.appendChild(el('span', {}, [document.createTextNode(c.unlocked ? 'open for changes (15 minutes)  ' : 'protected  '), btn('Unlock', 'sm', function () { unlockCustomer(c.tenantId, c.name).then(load); }, { disabled: !!c.unlocked }), document.createTextNode(' '),
          btn('Remove protection', 'sm', function () { modal('Remove protection', 'Type the name of the customer exactly to remove its protection: ' + c.name, { ok: 'Remove protection', input: true, value: '' }).then(function (v) { if (v === null || v === undefined || v === false) { return; } act('protect/set', { tenantId: c.tenantId, on: false, typed: String(v) }).then(load); }); })]));
      });
      if ((t.protected || []).length) { box.appendChild(pl); }
      var psel = el('select', {}, [el('option', { value: '', text: 'Choose a customer...' })].concat(customerRows().filter(function (c) { return !(t.protected || []).some(function (p) { return p.tenantId === c.tenantId; }); }).map(function (c) { return el('option', { value: c.tenantId, text: c.name }); })));
      box.appendChild(el('div', { class: 'toolbar' }, [psel, btn('Protect this customer', '', function () { if (!psel.value) { toast('Choose a customer first.', true); return; } act('protect/set', { tenantId: psel.value, on: true }).then(load); })]));
      function view() { tv.textContent = ''; tv.appendChild(el('p', { class: 'muted', text: 'Reading the team folder...' })); api('POST', 'team/view', {}).then(awaitAsync).then(function (x) { if (!x || x.ok === false) { tv.textContent = ''; tv.appendChild(note((x && x.error) || 'The team folder could not be read.', 'warn')); return; } shown = x.rows || []; draw(tv, shown); }); }
    });
  }
  function draw(tv, pcs) {
    tv.textContent = '';
    if (!pcs.length) { tv.appendChild(note('No PC has written to this folder yet.')); return; }
    var fmt = function (u) { return u ? new Date(u).toLocaleString() : ''; };
    var t1 = makeTable({ key: 'id', max: 240, columns: [{ k: 'pcn', l: 'PC' }, { k: 'user', l: 'Technician' }, { k: 'when', l: 'Written' }, { k: 'version', l: 'Version' }, { k: 'deviations', l: 'Customers with deviations', num: true }, { k: 'queueItems', l: 'Fix queue items', num: true }, { k: 'backupProblems', l: 'Failed backups', num: true }, { k: 'outside', l: 'Changed outside', num: true }, { k: 'entries', l: 'Change log entries', num: true }, { k: 'chain', l: 'Change log check' }], empty: 'No PC.' });
    t1.set(pcs.map(function (p) { return { id: p.id, pcn: (p.pc || p.id) + (p.mine ? ' (this PC)' : ''), user: p.user, when: fmt(p.publishedUtc), version: p.version, deviations: p.deviations, queueItems: p.queueItems, backupProblems: p.backupProblems, outside: p.outside, entries: p.entries, chain: p.error ? 'File not read: ' + p.error : p.chainOk ? 'intact' + (p.chainNote ? ' - ' + p.chainNote : '') : 'NOT intact - ' + p.chainNote }; }));
    tv.appendChild(el('h3', { text: 'PCs in the team folder' })); tv.appendChild(t1.el);
    var bad = pcs.filter(function (p) { return p.error || (!p.chainOk && p.entries); }); if (bad.length) { tv.appendChild(note('Check ' + bad.map(function (p) { return p.pc || p.id; }).join(', ') + ': the file could not be read or its change log does not match its hash chain.', 'warn')); }
    var cust = {}; pcs.forEach(function (p) {
      (p.baseline || []).forEach(function (b) { var c = cust[b.tenantId] = cust[b.tenantId] || { id: b.tenantId, name: b.name, pcs: [], open: 0, newest: '', queue: 0 }; c.pcs.push(p.pc || p.id); if (!c.newest || b.checkedUtc > c.newest) { c.newest = b.checkedUtc; c.open = b.open; c.by = p.pc || p.id; } });
      (p.queue || []).forEach(function (q) { var c = cust[q.tenantId] = cust[q.tenantId] || { id: q.tenantId, name: q.name, pcs: [p.pc || p.id], open: 0, newest: '', queue: 0 }; c.queue = Math.max(c.queue, q.policies + q.settings + q.azure + q.purview); });
    });
    var crow = Object.keys(cust).map(function (k) { var c = cust[k]; return { id: c.id, name: c.name, open: c.open, checked: fmt(c.newest), by: c.by || '', queue: c.queue, pcs: c.pcs.filter(function (x, i, a) { return a.indexOf(x) === i; }).join(', ') }; });
    var t2 = makeTable({ key: 'id', search: crow.length > 12, max: 300, columns: [{ k: 'name', l: 'Customer' }, { k: 'open', l: 'Open deviations (newest check)', num: true }, { k: 'checked', l: 'Checked' }, { k: 'by', l: 'Checked on' }, { k: 'queue', l: 'Fix queue items', num: true }, { k: 'pcs', l: 'Seen by' }], empty: 'No baseline check was published yet.' });
    t2.set(crow); tv.appendChild(el('h3', { text: 'Customers across the team' })); tv.appendChild(t2.el);
    var ch = []; pcs.forEach(function (p) { (p.changes || []).forEach(function (e) { var c = e.counts || {}; ch.push({ id: p.id + '#' + e.seq, utc: e.utc, when: fmt(e.utc), pc: p.pc || p.id, kind: e.kind, customer: e.customer, account: e.account || 'not recorded', route: e.route, result: Object.keys(c).map(function (k) { return k + ' ' + c[k]; }).join(', ') }); }); });
    ch.sort(function (a, b) { return a.utc < b.utc ? 1 : a.utc > b.utc ? -1 : 0; }); ch = ch.slice(0, 500);
    var t3 = makeTable({ key: 'id', search: ch.length > 12, max: 360, columns: [{ k: 'when', l: 'When' }, { k: 'pc', l: 'PC' }, { k: 'kind', l: 'Kind' }, { k: 'customer', l: 'Customer' }, { k: 'account', l: 'Done by' }, { k: 'route', l: 'Route' }, { k: 'result', l: 'Result' }], empty: 'No change was published yet.' });
    t3.set(ch); tv.appendChild(el('h3', { text: 'Changes across the team (newest first)' })); tv.appendChild(t3.el);
  }
  load(); return box;
}
function handle(r) { if (r && r.ok === false) { toast(r.error || 'The action failed.', true); } else if (r && r.message) { toast(r.message); } poll(); return r; }
function persistSelected() { saveUi({ selected: selIds() }); }
function selIds() { return Object.keys(S.selected).filter(function (k) { return S.selected[k]; }); }
function needSel() { var s = selIds(); if (!s.length) { toast('Select one or more customers on the Customers page first.', true); } return s; }
function btn(label, cls, fn, extra) { return el('button', { class: 'btn ' + (cls || ''), text: label, onclick: fn, type: 'button', disabled: !!(extra && extra.disabled) }); }
function check(label, checked, id) { var i = el('input', { type: 'checkbox', id: id || null }); i.checked = !!checked; return { input: i, el: el('label', {}, [i, document.createTextNode(label)]) }; }
function card(kids, cls) { return el('div', { class: 'card ' + (cls || '') }, kids); }
function heading(eyebrow, title, sub) { return el('div', { class: 'page-heading' }, [el('div', { class: 'eyebrow', text: eyebrow }), el('h1', { text: title }), sub ? el('p', { class: 'sub', text: sub }) : null]); }
function workspaceOverview(items) {
  return el('div', { class: 'workspace-overview' }, items.map(function (item) {
    var icon = el('span', { class: 'workspace-icon', 'aria-hidden': 'true' });
    icon.innerHTML = '<svg viewBox="0 0 24 24">' + (NAVICON[item[0]] || '') + '</svg>';
    return card([icon, el('div', {}, [el('div', { class: 'workspace-caption', text: item[1] }), el('div', { class: 'workspace-value', text: item[2] }), el('p', { class: 'muted', text: item[3] })])], 'workspace-summary');
  }));
}
function workspaceSections(parent, title) {
  var nodes = Array.prototype.slice.call(parent.childNodes), section;
  parent.textContent = '';
  nodes.forEach(function (node) {
    var startsSection = node.tagName === 'H2' || node.tagName === 'H3';
    if (!section || startsSection) {
      section = card([], 'workspace-section'); parent.appendChild(section);
      if (!startsSection && title) { section.appendChild(el('h2', { text: title })); }
    }
    // Move existing nodes so input state, callbacks and async table references survive.
    section.appendChild(node);
  });
  Array.prototype.forEach.call(parent.children, function (group) {
    if (group.querySelector('.tw')) { group.classList.add('workspace-wide'); }
  });
}
function saveUi(patch) {
  Object.keys(patch).forEach(function (k) { S.ui[k] = patch[k]; S.uiPatch[k] = patch[k]; });
  clearTimeout(S.uiTimer);
  S.uiTimer = setTimeout(function () { var p = S.uiPatch; S.uiPatch = {}; api('POST', 'uistate', p); }, 600);
}
// a change saved less than a moment before the tab is closed or reloaded (pins, hidden boxes) is sent right away, not lost
function flushUi() { if (!S.uiPatch || !Object.keys(S.uiPatch).length) { return; } clearTimeout(S.uiTimer); var p = S.uiPatch; S.uiPatch = {}; try { fetch('/api/uistate', { method: 'POST', credentials: 'same-origin', keepalive: true, headers: { 'X-ALSecuro': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(p) }); } catch (e) { /* page is closing */ } }
window.addEventListener('pagehide', flushUi);
document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'hidden') { flushUi(); } });
function uiField(key, input) { var f = S.ui.fields || {}; if (f[key]) { input.value = f[key]; } input.addEventListener('change', function () { var o = S.ui.fields || {}; o[key] = input.value; saveUi({ fields: o }); }); return input; }
function openLink(href) { return el('a', { href: href, target: '_blank', rel: 'noopener noreferrer' }); }
function note(text, cls) { return el('div', { class: 'note ' + (cls || ''), text: text }); }

/* ---------- table component (all cell text via textContent) ---------- */
var SEVRANK = { critical: 0, high: 1, medium: 2, moderate: 2, low: 3, informational: 4, info: 4, none: 5 };
function makeTable(o) {
  var st = { sort: null, dir: 1, q: '', sel: {}, rows: [] };
  var wrap = el('div', { class: 'card flush' });
  var bar = el('div', { class: 'tablebar' }); var search = el('input', { type: 'text', placeholder: 'Search...' }); var count = el('span', { class: 'muted' });
  if (o.search !== false) { bar.appendChild(search); bar.appendChild(count); wrap.appendChild(bar); }
  var tw = el('div', { class: 'tw' }); if (o.max && !o.fill) { tw.style.maxHeight = 'max(' + o.max + 'px, 38vh)'; } wrap.appendChild(tw);
  function visible() {
    var r = st.rows.filter(function (x) { if (!st.q) { return true; } return o.columns.some(function (c) { var v = x[c.k]; return v !== null && v !== undefined && String(v).toLowerCase().indexOf(st.q) >= 0; }); });
    if (st.sort) { var k = st.sort; r = r.slice().sort(function (a, b) { var x = a[k], y = b[k]; if (x === y) { return 0; } if (x === null || x === undefined || x === '') { return 1; } if (y === null || y === undefined || y === '') { return -1; } if (typeof x === 'number' && typeof y === 'number') { return (x - y) * st.dir; } var rx = SEVRANK[String(x).toLowerCase()], ry = SEVRANK[String(y).toLowerCase()]; if (/sever/i.test(k) && rx !== undefined && ry !== undefined) { return (rx - ry) * st.dir; } return String(x).localeCompare(String(y)) * st.dir; }); }
    return r;
  }
  function draw() {
    var rows = visible(); var gOrder = null;
    if (o.groupBy) { gOrder = (o.groups || []).slice(); rows.forEach(function (r) { var g = String(r[o.groupBy] || ''); if (gOrder.indexOf(g) < 0) { gOrder.push(g); } }); rows = rows.map(function (r, i) { return [r, i]; }).sort(function (a, b) { return (gOrder.indexOf(String(a[0][o.groupBy] || '')) - gOrder.indexOf(String(b[0][o.groupBy] || ''))) || (a[1] - b[1]); }).map(function (x) { return x[0]; }); }
    var sTop = tw.scrollTop, sLeft = tw.scrollLeft; tw.textContent = ''; setTimeout(function () { tw.scrollTop = sTop; tw.scrollLeft = sLeft; }, 0);
    count.textContent = rows.length + ' row(s)' + (o.select ? ' - ' + Object.keys(st.sel).length + ' selected' : '');
    if (!rows.length) { tw.appendChild(el('div', { class: 'empty', text: o.empty || 'Nothing to show yet.' })); return; }
    var nCols = o.columns.length + (o.select ? 1 : 0), lastG = null;
    function grpRow(g) {
      var mine = rows.filter(function (r) { return String(r[o.groupBy] || '') === g; }); var td = el('td', { colspan: String(nCols) });
      if (o.select === 'multi' && mine.length) { var ga = el('input', { type: 'checkbox', title: 'Tick or untick everything under this heading' }); ga.checked = mine.every(function (r) { return st.sel[r[o.key]]; }); ga.onclick = function (e) { e.stopPropagation(); }; ga.onchange = function () { mine.forEach(function (r) { if (ga.checked) { st.sel[r[o.key]] = true; } else { delete st.sel[r[o.key]]; } }); changed(); draw(); }; td.appendChild(ga); }
      td.appendChild(el('b', { text: g || 'Other' })); td.appendChild(el('span', { class: 'muted', text: mine.length ? '  ' + mine.length : '  none found' }));
      return el('tr', { class: 'grp' }, [td]);
    }
    var t = el('table'); var hr = el('tr');
    if (o.select) { var hc = el('th', { class: 'cb' }); if (o.select === 'multi') { var all = el('input', { type: 'checkbox' }); all.onclick = function (e) { e.stopPropagation(); rows.forEach(function (r) { if (all.checked) { st.sel[r[o.key]] = true; } else { delete st.sel[r[o.key]]; } }); changed(); draw(); }; hc.appendChild(all); } hr.appendChild(hc); }
    o.columns.forEach(function (c) { var th = el('th', { class: c.num ? 'num' : '', text: c.l + (st.sort === c.k ? (st.dir > 0 ? ' ▲' : ' ▼') : '') }); if (c.grp) { th.appendChild(el('div', { class: 'thgrp', text: c.grp })); } th.onclick = function () { if (st.sort === c.k) { st.dir = -st.dir; } else { st.sort = c.k; st.dir = 1; } draw(); }; hr.appendChild(th); });
    t.appendChild(el('thead', {}, [hr])); var tb = el('tbody');
    rows.slice(0, 1500).forEach(function (r) {
      if (o.groupBy) { var gNow = String(r[o.groupBy] || ''); if (gNow !== lastG) { if (!st.q) { gOrder.slice(lastG === null ? 0 : gOrder.indexOf(lastG) + 1, gOrder.indexOf(gNow)).forEach(function (g0) { tb.appendChild(grpRow(g0)); }); } lastG = gNow; tb.appendChild(grpRow(gNow)); } }
      var tr = el('tr', { class: st.sel[r[o.key]] ? 'sel' : '' });
      if (o.select) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!st.sel[r[o.key]]; cb.onclick = function (e) { e.stopPropagation(); }; cb.onchange = function () { if (o.select === 'single') { st.sel = {}; } if (cb.checked) { st.sel[r[o.key]] = true; } else { delete st.sel[r[o.key]]; } changed(); draw(); }; tr.appendChild(el('td', { class: 'cb' }, [cb])); }
      o.columns.forEach(function (c) {
        var td = el('td', { class: c.num ? 'num' : '' }); var v = r[c.k];
        var fin = function () { if (c.go && v !== null && v !== undefined && v !== '' && v !== '-') { td.classList.add('clickcell'); td.title = c.goTitle || 'Click for details'; td.onclick = function (e) { e.stopPropagation(); c.go(r); }; } tr.appendChild(td); };
        if (c.render) { c.render(td, r); v = r[c.k]; fin(); return; }
        if (c.f) { v = c.f(v, r); }
        if (c.t === 'badge') { if (v !== null && v !== undefined && v !== '') { td.appendChild(el('span', { class: badgeClass(v), text: String(v) })); } }
        else if (c.t === 'score') { if (v === null || v === undefined || v === '') { td.appendChild(el('span', { class: 'muted', text: 'not assessed' })); } else { td.appendChild(el('span', { class: 'score ' + (v >= 80 ? 'ok' : v >= 60 ? 'warn' : 'bad'), text: String(v) })); } }
        else if (c.pre) { td.className += ' pre'; td.textContent = v === null || v === undefined ? '' : String(v); }
        else if (c.t === 'link') { if (v && /^https:\/\//.test(v)) { td.appendChild(el('a', { href: v, target: '_blank', rel: 'noopener noreferrer', text: 'Open' })); } }
        else if (v === true) { td.textContent = 'Yes'; } else if (v === false) { td.textContent = 'No'; } else if (v !== null && v !== undefined) { var sv = String(v); var lk = /^https:\/\/(entra|intune|security|admin|portal)\.(microsoft|azure)\.com\//.exec(sv); if (lk) { var host = lk[1], lab = { entra: 'Open in Entra', intune: 'Open in Intune', security: 'Open in Defender', admin: 'Open in Microsoft 365 admin', portal: 'Open in Azure' }[host]; var an = el('a', { href: sv, class: 'cell-link', text: lab }); an.target = '_blank'; an.rel = 'noopener noreferrer'; td.appendChild(an); } else { td.textContent = fmtLocal(sv); } }
        fin();
      });
      tr.onclick = function () { if (!o.select) { return; } if (o.select === 'single') { st.sel = {}; st.sel[r[o.key]] = true; } else if (st.sel[r[o.key]]) { delete st.sel[r[o.key]]; } else { st.sel[r[o.key]] = true; } changed(); draw(); };
      tb.appendChild(tr);
    });
    if (o.groupBy && !st.q && lastG !== null) { gOrder.slice(gOrder.indexOf(lastG) + 1).forEach(function (g0) { tb.appendChild(grpRow(g0)); }); }
    t.appendChild(tb); tw.appendChild(t);
  }
  function changed() { if (o.onChange) { o.onChange(Object.keys(st.sel)); } }
  var qT = null; search.oninput = function () { clearTimeout(qT); qT = setTimeout(function () { st.q = search.value.toLowerCase(); draw(); }, (st.rows || []).length > 200 ? 150 : 0); };   // large tables: redraw once typing pauses
  var api2 = { el: wrap, set: function (rows) { st.rows = rows || []; var keep = {}; st.rows.forEach(function (r) { if (st.sel[r[o.key]]) { keep[r[o.key]] = true; } }); st.sel = keep; draw(); }, selected: function () { return Object.keys(st.sel); }, setSelected: function (ids) { var have = {}; st.rows.forEach(function (r) { have[r[o.key]] = true; }); st.sel = {}; ids.forEach(function (i) { if (!st.rows.length || have[i]) { st.sel[i] = true; } }); draw(); }, selectedRows: function () { return st.rows.filter(function (r) { return st.sel[r[o.key]]; }); }, selectWhere: function (fn) { st.sel = {}; visible().forEach(function (r) { if (fn(r)) { st.sel[r[o.key]] = true; } }); changed(); draw(); }, selectAll: function () { visible().forEach(function (r) { st.sel[r[o.key]] = true; }); changed(); draw(); } };
  if (o.rows) { api2.set(o.rows); } else { draw(); }
  return api2;
}

/* ---------- chrome ---------- */
function buildNav() {
  if (window.AsoDash && window.AsoDash.buildNav) { window.AsoDash.buildNav(); return; }
  var nav = $('#nav'); nav.textContent = '';
  var ORDER = [
    ['Workspace', ['home', 'customers', 'docs', 'msp']],
    ['Reports', ['dashboard']],
    ['Threat Detection', ['alerts', 'incidents']],
    ['Changes', ['packages', 'clone', 'undo', 'activity']]
  ];
  var byId = {}; PAGES.forEach(function (p) { byId[p[0]] = p; });
  ORDER.forEach(function (g) {
    nav.appendChild(el('div', { class: 'navgrp', 'aria-hidden': 'true', text: g[0] }));
    g[1].forEach(function (id) {
      var p = byId[id]; if (!p) { return; }
      var a = el('a', { href: '#' + p[0], 'data-p': p[0], title: p[1] });
      a.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true">' + (NAVICON[p[0]] || '') + '</svg>';
      a.appendChild(el('span', { text: p[1] }));
      nav.appendChild(a);
    });
  });
  ['settings', 'security'].forEach(function (id) {
    var p = byId[id]; if (!p) { return; }
    var a = el('a', { href: '#' + p[0], 'data-p': p[0], title: p[1] });
    a.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true">' + (NAVICON[p[0]] || '') + '</svg>';
    a.appendChild(el('span', { text: p[1] }));
    if (id === 'settings') { a.classList.add('navlow'); }
    nav.appendChild(a);
  });
}
function updateChrome() {
  var s = S.state; if (!s) { return; }
  var n = selIds().length; $('#selchip').textContent = n + ' customer' + (n === 1 ? '' : 's') + ' selected'; Array.prototype.forEach.call(document.querySelectorAll('.selbar-n'), function (x) { x.textContent = n + ' selected'; });
  $('#syncstatus').textContent = s.sync;
  var bl = s.baselineNotice; if (bl && bl.seq !== undefined) { if (S.blSeq !== undefined && bl.seq > S.blSeq && bl.text) { toast(bl.text, true); } S.blSeq = bl.seq; }
  var bkn = s.backupNotice; if (bkn && bkn.seq !== undefined) { if (S.bkSeq !== undefined && bkn.seq > S.bkSeq && bkn.text) { toast(bkn.text, true); } S.bkSeq = bkn.seq; }   // the scheduled baseline check found new deviations
  var bn = $('#banner'); var pu = s.policyUpdates || [];
  if (bn.getAttribute('data-k') !== pu.join(',')) {
    bn.setAttribute('data-k', pu.join(',')); bn.textContent = '';
    if (pu.length) { var pb = el('div', {}, [el('span', { text: 'Updated policies are available on GitHub: ' + pu.join(', ') + '. ' })]); pb.appendChild(btn('Update now', 'sm primary', function () { act('sync', { force: true }); })); bn.appendChild(pb); }
    bn.classList.toggle('hidden', !bn.childNodes.length);
  }
  var pr = s.progress || {}; var running = (s.jobs || []).filter(function (j) { return (j.state === 'running' || j.state === 'queued'); });
  $('#progressfill').style.width = running.length ? (pr.value > 0 ? pr.value : 35) + '%' : '0';
  var tray = $('#jobtray');
  var queuedN = running.filter(function (j) { return j.state === 'queued'; }).length; running = running.filter(function (j) { return j.state === 'running'; });
  var traySig = JSON.stringify([queuedN, running.map(function (j) { return j.id + j.name; }), pr.text || '', s.queue || '', s.signin ? s.signin.url : '']);
  if (S.traySig !== traySig) { S.traySig = traySig; tray.textContent = '';   // redrawn only when something changed: a click on "Cancel sign-in" is never lost to a redraw
  if (queuedN) { tray.appendChild(el('div', { class: 'job' }, [el('b', { text: queuedN + ' job' + (queuedN === 1 ? '' : 's') + ' waiting' }), el('span', { class: 'muted', text: 'At most a few run at the same time so the PC and Microsoft are not overloaded - the rest start automatically.' })])); }
  running.forEach(function (j) { var isSign = /sign-in|Enable changes|More permissions|Re-authenticate|Grant access/i.test(j.name); var kids = [el('b', {}, [el('span', { class: 'spin' }), document.createTextNode(jobLabel(j.name))]), el('span', { class: 'muted', text: isSign && s.signin ? 'Waiting for you to sign in in the browser window (' + (s.signin.step || 'sign-in') + ').' : (pr.text || 'working...') })]; if (isSign) { if (s.signin && s.signin.url) { kids.push(signinAgainBtn(s.signin)); } kids.push(btn('Cancel sign-in', 'sm', function () { api('POST', 'signin/cancel', {}); toast('Sign-in cancelled.'); })); } tray.appendChild(el('div', { class: 'job' }, kids)); });
  if (s.queue && /^(Running|Queued)/.test(s.queue)) { tray.appendChild(el('div', { class: 'job' }, [el('b', { text: 'Console queue' }), el('span', { class: 'muted', text: s.queue })])); } }
  try { msgFromJobs(s.jobs); msgBadge(); } catch (e) { }
  var al = S.cache.alertsHigh; $$nav('alerts', al ? 'Security Alerts (' + al + ')' : 'Security Alerts');
  var io = S.cache.incOpen; $$nav('incidents', io ? 'Security Incidents (' + io + ')' : 'Security Incidents');
}
function $$nav(p, label) { var a = $('#nav a[data-p="' + p + '"] span'); if (a) { a.textContent = label; } }
function themeIcon(t) { var b = $('#themebtn'); b.innerHTML = t === 'dark' ? '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z"/></svg>' : '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4.5"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/></svg>'; var l = t === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'; b.title = l; b.setAttribute('aria-label', l); }
function setTheme(t) { document.documentElement.setAttribute('data-theme', t); try { localStorage.setItem('aso-theme', t); } catch (e) { } themeIcon(t); saveUi({ theme: t }); }

function poll() {
  clearTimeout(S.timer);
  api('GET', 'state').then(function (r) {
    if (!r || r.ok === false) { S.timer = setTimeout(poll, 4000); return; }
    S.state = r; S.stateAt = Date.now(); var finished = false;
    if (r.customers) { var known = {}, gone = false; r.customers.forEach(function (c) { known[c.tenantId] = true; }); Object.keys(S.selected).forEach(function (k) { if (!known[k]) { delete S.selected[k]; gone = true; } }); if (gone) { persistSelected(); } }   // removed customers leave the selection
    (r.jobs || []).forEach(function (j) {
      if ((j.state === 'running' || j.state === 'queued')) { return; }
      if (S.seen[j.id]) { return; } S.seen[j.id] = true;
      if (S.first) { return; }
      finished = true;
      toast(jobLabel(j.name) + ': ' + jobText(j), jobBad(j));
      if (j.state !== 'failed' && /^(Customer sign-in|Partner sign-in)/.test(j.name) && S.page !== 'customers') { modal('Customer onboarded', 'Done. You will find your customers and their sign-in status on the Customers page. The first assessment starts automatically; results appear on the Dashboard.', { ok: 'Open Customers', cancel: 'Stay here' }).then(function (go) { if (go) { location.hash = '#customers'; } }); }
    });
    S.first = false; updateChrome();
    if (r.alertSeq !== undefined) {
      if (S.alertSeq !== null && r.alertSeq > S.alertSeq) {
        var nNew = r.alertSeq - S.alertSeq;   // only the alerts that arrived since the last poll (newAlerts is a rolling list)
        (r.newAlerts || []).slice(-Math.min(nNew, 3)).forEach(function (a) { toast('New ' + a.Severity + ' alert - ' + a.Tenant + ': ' + a.Title, true); try { if (window.Notification && Notification.permission === 'granted') { var nt = new Notification('ALSecuro - ' + a.Tenant, { body: a.Title, tag: (a.TenantId || a.Tenant) + '|' + (a.Id || a.Title) }); nt.onclick = function () { window.focus(); location.hash = '#alerts'; nt.close(); }; } } catch (e) { } });
        if (S.page === 'alerts' && !document.hidden) { S.unseenAlerts = 0; } else { S.unseenAlerts = (S.unseenAlerts || 0) + nNew; }
        setAlertTitle(); if (S.page === 'alerts' || S.page === 'incidents' || S.page === 'dashboard') { refreshPage(); }
      }
      if (S.alertSeq === null || r.alertSeq > S.alertSeq || S.cache.alertsHigh === undefined) { S.cache.alertsHigh = S.cache.alertsHigh === undefined ? null : S.cache.alertsHigh; api('GET', 'alerts?filter=high').then(function (x) { if (x && x.ok !== false && S.cache.alertsHigh !== x.high) { S.cache.alertsHigh = x.high; updateChrome(); } }).catch(function () { }); api('GET', 'incidents').then(function (x) { if (x && x.ok !== false && S.cache.incOpen !== x.open) { S.cache.incOpen = x.open; updateChrome(); } }).catch(function () { }); }
      S.alertSeq = r.alertSeq;
    }
    if (finished || S.page === 'customers' || S.page === 'home') { refreshPage(); }
    S.timer = setTimeout(poll, document.hidden ? 15000 : (r.busy ? 1000 : 4000));   // a hidden tab polls every 15 s
  }).catch(function () { S.timer = setTimeout(poll, document.hidden ? 15000 : 5000); });
}

/* ---------- pages ---------- */
var view = {};
function show(p) {
  if (window.AsoMsp) { window.AsoMsp.destroy(); }
  if (window.AsoDash && window.AsoDash.closeFindingPanel) { window.AsoDash.closeFindingPanel(); }
  var hq = ''; if (p && p.indexOf('?') > 0) { hq = p.slice(p.indexOf('?') + 1); p = p.slice(0, p.indexOf('?')); }   // e.g. #packages?fix=azure&t=<tenant id> or #dashboard?view=m365&pillar=Identity
  if (window.AsoDash && window.AsoDash.resolveDeepLink) {
    var dl = window.AsoDash.resolveDeepLink(p, hq);
    if (dl) {
      p = dl.page; hq = dl.query || '';
      if (dl.canonicalHash && location.hash !== dl.canonicalHash) {
        try { history.replaceState(null, '', dl.canonicalHash); } catch (e) { }
      }
    }
  }
  if (p === 'assessment') { p = 'customers'; hq = 'tab=assess'; try { history.replaceState(null, '', '#customers?tab=assess'); } catch (e) { } }
  if (p === 'customers') { var ct = /(?:^|&)tab=(onboard|assess)(?:&|$)/.exec(hq); if (ct) { S.ui.custTab = ct[1]; saveUi({ custTab: ct[1] }); } }
  if (!PAGES.some(function (x) { return x[0] === p; })) { p = 'home'; }
  var isDashInPlace = (p === 'dashboard' && S.page === 'dashboard' && view && view.dashRoot && view.dlast);
  if (hq) {
    if (window.AsoDash && window.AsoDash.handleHashParams) { window.AsoDash.handleHashParams(p, hq); }
    var isOneShot = /(?:^|&)(open|fix)=/.test(hq);
    if (isOneShot) {
      setTimeout(function () { openFromHash(p, hq); }, 0);
      try { history.replaceState(null, '', '#' + p); } catch (e) { }
    }
  } else if (p === 'dashboard' && isDashInPlace && window.AsoDash && window.AsoDash.handleHashParams) {
    window.AsoDash.handleHashParams(p, '');
  }
  S.page = p; saveUi({ page: p });
  var dashTitle = (p === 'dashboard' && window.AsoDash && window.AsoDash.pageTitle) ? window.AsoDash.pageTitle() : null;
  S.pageTitle = (dashTitle || ((PAGES.filter(function (x) { return x[0] === p; })[0] || [0, 'Home'])[1])) + ' - ALSecuro';
  if (p === 'alerts') { S.unseenAlerts = 0; } setAlertTitle();   // each browser tab says what it shows
  if (window.AsoDash && window.AsoDash.syncNavActive) { window.AsoDash.syncNavActive(); }
  else { Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) { a.classList.toggle('on', a.getAttribute('data-p') === p); }); }
  if (isDashInPlace) { window.scrollTo(0, 0); window.AsoDash.drawDashboard(); return; }
  var main = $('#main'); main.textContent = '';
  main.classList.toggle('workspace-page', ['settings', 'docs', 'security', 'packages', 'clone', 'undo', 'activity', 'msp'].indexOf(p) >= 0);
  main.setAttribute('data-page', p);
  view = {}; S.cache.custSig = null; S.cache.repSig = null; S.cache.dsSig = null; S.cache.dsel2 = null; S.cache.cselSig = null; (pageBuilders[p] || pageBuilders.home)(main); refreshPage();
  if (S.autoAlerts) { clearInterval(S.autoAlerts); S.autoAlerts = null; }
}
function setAlertTitle() { document.title = (S.unseenAlerts ? '(' + S.unseenAlerts + ') ' : '') + (S.pageTitle || 'ALSecuro'); }
document.addEventListener('visibilitychange', function () { if (!document.hidden && S.page === 'alerts' && S.unseenAlerts) { S.unseenAlerts = 0; setAlertTitle(); } if (!document.hidden && S.state) { poll(); } });
// the tools inside a page (Manually, Delete, Restore...) open right here, in this browser tab. #<page>?open=<key> still opens one directly
var SUBTOOLS = {
  packages: { auto: function () { openDeployWizard({ mode: 'auto', fixedMode: true, title: 'Automatic deployment - by licence' }); }, manual: function () { openDeployWizard({ mode: 'manual', fixedMode: true, title: 'Manual deployment' }); }, import: function () { openDeployWizard({ mode: 'import' }); } },
  undo: { undo: function () { openUndoWizard({ last: true }); }, delete: function () { openDeleteWizard(); } },
  clone: { golden: function () { openGoldenWizard(); }, compare: function () { openCompareWizard('golden'); }, backup: function () { openBackupWizard(); }, restore: function () { openCompareWizard('backup'); }, undo: function () { openUndoWizard({ last: true }); }, manage: function () { openGoldenManager(); } }
};
function subTool(page, key) { return function () { SUBTOOLS[page][key](); }; }
function openFromHash(p, q) {
  var a = {}; q.split('&').forEach(function (kv) { var i = kv.indexOf('='); if (i > 0) { a[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1)); } });
  var tid = /^[0-9a-f-]{36}$/i.test(a.t || '') && customerRows().some(function (c) { return c.tenantId === a.t; }) ? [a.t] : [];
  if (a.open && SUBTOOLS[p] && SUBTOOLS[p][a.open]) { SUBTOOLS[p][a.open](); return; }
  if (p !== 'packages' || !a.fix) { return; }
  if (a.fix === 'settings') { openDeployWizard({ mode: 'settings', lock: true, tenantIds: tid, title: 'Tenant-wide settings' }); }
  else if (a.fix === 'azure') { openDeployWizard({ mode: 'azure', lock: true, tenantIds: tid, title: 'Azure remediation' }); }
  else if (a.fix === 'breakglass') { openDeployWizard({ mode: 'breakglass', lock: true, tenantIds: tid, title: 'Break-glass accounts' }); }
  else if (a.fix === 'guided') { openDeployWizard({ tenantIds: tid }); }
}
function refreshPage() { var f = pageRefresh[S.page]; if (f) { try { f(); } catch (e) { console.error(e); } } }

function customerRows() { return (S.state && S.state.customers) || []; }
var ISO_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/;
function fmtLocal(v) { if (typeof v !== 'string' || !ISO_RE.test(v)) { return v; } var d = new Date(v); if (isNaN(d.getTime())) { return v; } var p = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()); }
function appsChoice() {
  return new Promise(function (resolve) {
    var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
    function done(v) { ov.remove(); resolve(v); }
    box.appendChild(el('h3', { text: 'ALSecuro apps are not set up yet' }));
    box.appendChild(el('p', { text: 'ALSecuro signs in to customers with its own apps, "ALSecuro by ALSO Group Assessment" and "ALSecuro by ALSO Group Enforce/Delete", so customers approve ALSecuro by name. The two apps have to exist once in your Microsoft Entra tenant.' }));
    box.appendChild(el('p', { class: 'muted', text: 'Recommended: create them yourself in the Entra admin center in a few minutes. ALSecuro gives you the complete permission list to paste; no Microsoft tool is involved. Alternatively ALSecuro can create them automatically, which needs one sign-in with Microsoft’s own Microsoft Graph Command Line Tools app in your tenant.' }));
    box.appendChild(el('div', { class: 'mactions' }, [btn('Cancel', 'ghost', function () { done('cancel'); }), btn('Create automatically (uses Microsoft’s tool once)', '', function () { done('auto'); }), btn('Show me how (recommended)', 'primary', function () { done('manual'); })]));
    document.body.appendChild(ov);
  });
}
function showAppSetup() {
  return api('GET', 'apps/manifest').then(function (r) {
    return new Promise(function (resolve) {
      var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide', style: 'max-height:90vh;overflow:auto' }); ov.appendChild(box);
      function done(v) { ov.remove(); resolve(v); }
      box.appendChild(el('h3', { text: 'Create the two ALSecuro apps in the Entra admin center' }));
      var ol = el('ol'); [
        'Open entra.microsoft.com > Entra ID > App registrations > New registration.',
        'Name: the exact app name shown below. Supported account types: "Accounts in any organizational directory (Multitenant)". Redirect URI: platform "Public client/native (mobile & desktop)", value http://localhost. Click Register.',
        'Open the app > Manifest. Replace the properties signInAudience, isFallbackPublicClient, publicClient and requiredResourceAccess with the JSON below (copy it) and Save. This adds every permission ALSecuro needs, including the deep scan and Azure.',
        'Copy the "Application (client) ID" of the app.',
        'Do the same for the second app, then paste both IDs at the bottom and click Save.'].forEach(function (t) { ol.appendChild(el('li', { text: t })); }); box.appendChild(ol);
      [['assessment', r.assessment], ['enforce', r.enforce]].forEach(function (x) {
        var m = x[1]; box.appendChild(el('h4', { text: m.Name + ' - ' + m.Permissions + ' permissions' }));
        var ta = el('textarea', { style: 'width:100%;height:110px;font-family:monospace;font-size:11px', readonly: true }); ta.value = m.Json; box.appendChild(ta);
        box.appendChild(btn('Copy the JSON for ' + (x[0] === 'assessment' ? 'Assessment' : 'Enforce/Delete'), 'sm', function () { ta.select(); try { document.execCommand('copy'); toast('Copied.'); } catch (e) { } }));
      });
      var a1 = el('input', { type: 'text', placeholder: 'Application (client) ID of "ALSecuro by ALSO Group Assessment"', style: 'width:100%;margin-top:10px' }); var a2 = el('input', { type: 'text', placeholder: 'Application (client) ID of "ALSecuro by ALSO Group Enforce/Delete"', style: 'width:100%;margin-top:6px' });
      box.appendChild(a1); box.appendChild(a2);
      box.appendChild(el('div', { class: 'mactions' }, [btn('Cancel', 'ghost', function () { done(false); }), btn('Save the two IDs', 'primary', function () { api('POST', 'apps/ids', { assessmentAppId: a1.value, enforceAppId: a2.value }).then(function (s) { if (s && s.ok) { toast('ALSecuro apps saved - continuing.'); done(true); } else { toast((s && s.error) || 'Could not save.', true); } }); })]));
      document.body.appendChild(ov);
    });
  });
}
// Customer groups (manual, by licence, by route): one click ticks all customers of a group; a second click on a fully ticked group unticks them
function groupRows() { return (S.state && S.state.groups) || []; }
function groupBar(isOn, setMany) {
  var gs = groupRows().filter(function (g) { return (g.members || []).length; }); var bar = el('div', { class: 'groupbar' });
  if (!gs.length) { return bar; }
  bar.appendChild(el('span', { class: 'muted', text: 'Groups:' }));
  gs.forEach(function (g) {
    var b = btn(g.name + ' (' + g.members.length + ')', 'sm chip' + (g.kind === 'manual' ? ' own' : ''), function () { var all = g.members.every(isOn); setMany(g.members, !all); paint(); });
    b.title = (g.kind === 'manual' ? 'Your group' : g.kind === 'licence' ? 'Automatic: customers with this licence (from the last assessment)' : 'Automatic') + ' - click to tick these customers, click again to untick them';
    function paintOne() { b.classList.toggle('on', g.members.every(isOn)); } b.paintOne = paintOne; bar.appendChild(b);
  });
  function paint() { Array.prototype.forEach.call(bar.querySelectorAll('button'), function (b) { if (b.paintOne) { b.paintOne(); } }); }
  bar.paint = paint; paint(); return bar;
}
function openGroupEditor(g) {
  // create or change one manual group: a name and ticked customers. Resolves true when saved.
  return new Promise(function (resolve) {
    var rows = customerRows(); var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
    box.appendChild(el('h3', { text: g ? 'Change group' : 'New customer group' }));
    var nm = el('input', { type: 'text', placeholder: 'Group name, for example "Pilot customers"', maxlength: '40', style: 'width:100%;margin:6px 0' }); nm.value = g ? g.name : ''; box.appendChild(nm);
    var q = el('input', { type: 'text', placeholder: 'Search customers...', style: 'width:100%;margin:6px 0' }); box.appendChild(q);
    var list = el('div', { class: 'pickerlist' }); var on = {}; ((g && g.members) || []).forEach(function (id) { on[id] = true; }); var items = [];
    var cnt = el('span', { class: 'muted' }); function upd() { cnt.textContent = items.filter(function (x) { return x.cb.checked; }).length + ' customer(s) in the group'; }
    rows.forEach(function (c) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!on[c.tenantId]; cb.onchange = upd; var row = el('label', { class: 'pickrow' }, [cb, el('span', { text: c.name }), el('span', { class: 'muted', text: '  ' + (c.domain || '') + (c.plan ? ' - ' + c.plan : '') })]); list.appendChild(row); items.push({ c: c, cb: cb, row: row }); });
    q.oninput = function () { var t = q.value.toLowerCase(); items.forEach(function (x) { x.row.style.display = (x.c.name + ' ' + (x.c.domain || '') + ' ' + (x.c.plan || '')).toLowerCase().indexOf(t) >= 0 ? '' : 'none'; }); };
    box.appendChild(list); var err = el('p', { class: 'muted' }); box.appendChild(err);
    function close(v) { ov.remove(); resolve(v); }
    box.appendChild(el('div', { class: 'mactions' }, [cnt, el('span', { class: 'spacer' }), btn('Cancel', 'ghost', function () { close(false); }), btn('Save group', 'primary', function () {
      api('POST', 'groups/save', { id: g ? g.id : '', name: nm.value, members: items.filter(function (x) { return x.cb.checked; }).map(function (x) { return x.c.tenantId; }) }).then(function (r) {
        if (!r || r.ok === false) { err.textContent = (r && r.error) || 'The group could not be saved.'; err.className = 'note warn'; return; }
        toast(r.message || 'Group saved.'); poll(); close(true);
      });
    })]));
    upd(); document.body.appendChild(ov); nm.focus();
  });
}
// ----- Baseline status: the read-only check of every customer against the ALSO baseline for its licence -----
function openFixQueue(onClose) {
  // the fix queue: open deviations from the stored baseline results that the normal deployment can fix. This screen only chooses customers; every change still goes through preview, readiness check, pilot customer and undo.
  var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box); document.body.appendChild(ov); var grp = '';
  function close() { ov.remove(); if (onClose) { onClose(); } }
  function load() {
    box.textContent = ''; box.appendChild(el('h3', { text: 'Review and fix' })); box.appendChild(el('p', { class: 'muted', text: 'Loading...' }));
    return api('GET', 'baseline/queue').then(function (q) {
      box.textContent = ''; box.appendChild(el('h3', { text: 'Review and fix' }));
      if (!q || q.ok === false) { box.appendChild(note('The fix queue could not be loaded.', 'warn')); box.appendChild(el('div', { class: 'mactions' }, [btn('Close', 'primary', close)])); return; }
      box.appendChild(el('p', { class: 'muted', text: 'These are the open deviations from the last baseline check that ALSecuro can fix: missing policies are created, tenant-wide settings are set to the baseline value. From the last assessment come Azure controls that fail and can be remediated, and Purview baseline areas without an ALSO object. Accepted deviations are not listed. Choose the customers, then start the fix - you get the normal deployment with a preview, the readiness check, a pilot customer and undo. Nothing is changed on this screen.' }));
      if (q.notRead || q.notChecked) { box.appendChild(note((q.notRead ? q.notRead + ' customer(s) could not be read at the last check and ' : '') + (q.notChecked ? q.notChecked + ' customer(s) were not checked yet and ' : '') + 'are not in the queue. Run "Check now" on the Baseline status card for them.', 'warn')); }
      var g = groupRows().filter(function (x) { return x.id === grp; })[0], rows = (q.rows || []).filter(function (x) { return !g || g.members.indexOf(x.tenantId) >= 0; });
      if (!(q.rows || []).length) { box.appendChild(note('The fix queue is empty: no open deviations that ALSecuro can fix.', 'ok')); box.appendChild(el('div', { class: 'mactions' }, [btn('Close', 'primary', close)])); return; }
      var stale = rows.filter(function (x) { return x.stale; });
      if (stale.length) { box.appendChild(note(stale.length + ' customer(s) were changed with ALSecuro after their last check (' + stale.slice(0, 4).map(function (x) { return x.name; }).join(', ') + (stale.length > 4 ? ' ...' : '') + '). Their list can be out of date - the deployment preview always reads the customer again, or use "Check again" first.', 'warn')); }
      var tb = makeTable({ key: 'tenantId', select: 'multi', search: rows.length > 12, max: 300, columns: [{ k: 'name', l: 'Customer' }, { k: 'policies', l: 'Policies to create', num: true }, { k: 'settings', l: 'Settings to change', num: true }, { k: 'azure', l: 'Azure controls', num: true }, { k: 'purview', l: 'Purview areas', num: true }, { k: 'new', l: 'New', num: true }, { k: 'fam', l: 'Packages' }, { k: 'st', l: 'Note' }], empty: 'No customers of this group are in the queue.' });
      tb.set(rows.map(function (x) { x.fam = (x.families || []).join(', '); x.st = x.stale ? 'Changed after the check' : ''; return x; }).sort(function (a, b) { return (b.new || 0) - (a.new || 0) || (b.policies + b.settings + (b.azure || 0) + (b.purview || 0)) - (a.policies + a.settings + (a.azure || 0) + (a.purview || 0)) || a.name.localeCompare(b.name); }));
      tb.setSelected(rows.map(function (x) { return x.tenantId; }));
      var gsel = el('select', { class: 'custfilter' }, [el('option', { value: '', text: 'All customers' })].concat(groupRows().map(function (x) { var o = el('option', { value: x.id, text: x.name + ' (' + x.members.length + ')' }); if (x.id === grp) { o.selected = true; } return o; }))); gsel.onchange = function () { grp = gsel.value; load(); };
      function picked(kind) { var s = tb.selected(); return rows.filter(function (x) { return s.indexOf(x.tenantId) >= 0 && x[kind] > 0; }); }
      function items() {
        var s = tb.selected(), list = []; rows.filter(function (x) { return s.indexOf(x.tenantId) >= 0; }).forEach(function (c) { (c.items || []).forEach(function (i) { list.push({ id: c.tenantId + '|' + i.key, tenant: c.name, type: i.type, name: i.name, pack: i.family || '', what: i.type === 'Azure control' ? 'Azure remediation (preview first)' : i.type === 'Purview baseline' ? 'Purview baseline deployment (preview first)' : i.state === 'Missing' ? 'Will be created' : 'Will be set to the baseline value', isNew: i.new ? 'New' : '', detail: i.detail || '' }); }); });
        var o2 = el('div', { class: 'modal' }), b2 = el('div', { class: 'modalbox wide' }); o2.appendChild(b2); document.body.appendChild(o2);
        b2.appendChild(el('h3', { text: 'Items in the fix queue - ' + list.length }));
        var t2 = makeTable({ key: 'id', search: true, max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Item' }, { k: 'pack', l: 'Package' }, { k: 'what', l: 'Fix' }, { k: 'isNew', l: 'New', t: 'badge' }, { k: 'detail', l: 'Detail', pre: true }], empty: 'Tick customers first.' }); t2.set(list); b2.appendChild(t2.el);
        b2.appendChild(el('div', { class: 'mactions' }, [btn('Close', 'primary', function () { o2.remove(); })]));
      }
      box.appendChild(el('div', { class: 'toolbar' }, [gsel, btn('Show the items', '', items), btn('Check again', '', function () { var s = tb.selected(); if (!s.length) { toast('Tick customers first.', true); return; } act('baseline/check', { tenantIds: s }).then(function (x) { if (x && x.ok !== false) { toast('Baseline check started for ' + s.length + ' customer(s). Nothing is changed. Open Review and fix again when it has finished.'); close(); } }); })]));
      box.appendChild(tb.el);
      box.appendChild(el('div', { class: 'mactions' }, [btn('Close', 'ghost', close),
        btn('Fix Azure controls...', '', function () { var p = picked('azure'); if (!p.length) { toast('No Azure controls to remediate for the ticked customers.', true); return; } ov.remove(); openDeployWizard({ mode: 'azure', lock: true, tenantIds: p.map(function (x) { return x.tenantId; }), title: 'Fix queue - Azure remediation (' + p.length + ' customer(s))' }); }),
        btn('Fix Purview baseline...', '', function () { var p = picked('purview'); if (!p.length) { toast('No Purview baseline areas are missing for the ticked customers.', true); return; } ov.remove(); openDeployWizard({ mode: 'purview', lock: true, tenantIds: p.map(function (x) { return x.tenantId; }), title: 'Fix queue - Purview baseline (' + p.length + ' customer(s))' }); }),
        btn('Fix tenant-wide settings...', '', function () { var p = picked('settings'); if (!p.length) { toast('No tenant-wide settings to change for the ticked customers.', true); return; } ov.remove(); openDeployWizard({ mode: 'settings', lock: true, tenantIds: p.map(function (x) { return x.tenantId; }), title: 'Fix queue - tenant-wide settings (' + p.length + ' customer(s))' }); }),
        btn('Fix missing policies...', 'primary', function () { var p = picked('policies'); if (!p.length) { toast('No missing policies for the ticked customers.', true); return; } ov.remove(); openDeployWizard({ mode: 'auto', fixedMode: true, tenantIds: p.map(function (x) { return x.tenantId; }), title: 'Fix queue - missing policies (' + p.length + ' customer(s))' }); })]));
      box.appendChild(el('p', { class: 'muted', text: 'Each kind is fixed in its own run with its own preview. After a run, policies and settings are updated in the queue by the next baseline check, Azure and Purview by the next assessment.' }));
    });
  }
  load();
}
function backupChanges(tenantId) {
  // what differs between the two newest backups of one customer (local files only)
  var ov = el('div', { class: 'modal' }), box = el('div', { class: 'modalbox wide' }); ov.appendChild(box); document.body.appendChild(ov);
  box.appendChild(el('h3', { text: 'What changed' })); box.appendChild(el('p', { class: 'muted', text: 'Comparing the two newest backups...' }));
  api('GET', 'backups/changes?tenant=' + encodeURIComponent(tenantId)).then(function (r) {
    box.textContent = ''; box.appendChild(el('h3', { text: 'What changed - ' + ((r && r.name) || '') }));
    if (!r || r.ok === false) { box.appendChild(note((r && r.error) || 'The backups could not be compared.', 'warn')); }
    else if (!r.ready) { box.appendChild(note(r.reason, '')); }
    else {
      var rows = (r.rows || []).map(function (x, i) { x.id = i; return x; }), out = rows.filter(function (x) { return x.by !== 'ALSecuro'; });
      box.appendChild(el('p', { class: 'muted', text: 'Between the backup of ' + new Date(r.from).toLocaleString() + ' and the backup of ' + new Date(r.to).toLocaleString() + '. Read from the two backup files on this PC - the customer is not contacted.' }));
      box.appendChild(note(!rows.length ? 'Nothing changed between the two backups.' : rows.length + ' item(s) changed, ' + out.length + ' of them not by ALSecuro.', out.length ? 'warn' : 'ok'));
      if ((r.typesNotCompared || []).length) { box.appendChild(note('Not compared, because only one of the two backups contains them: ' + r.typesNotCompared.join(', ') + '.', '')); }
      var tb = makeTable({ key: 'id', search: rows.length > 12, max: 420, columns: [{ k: 'by', l: 'Changed by', t: 'badge' }, { k: 'change', l: 'Change' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Item' }, { k: 'props', l: 'Changed properties' }], empty: 'No changes.' });
      tb.set(rows.sort(function (a, b) { return (a.by === 'ALSecuro' ? 1 : 0) - (b.by === 'ALSecuro' ? 1 : 0) || a.type.localeCompare(b.type) || a.name.localeCompare(b.name); })); box.appendChild(tb.el);
      box.appendChild(el('p', { class: 'muted', text: '"ALSecuro" means: an ALSecuro run between the two backups created, changed or deleted an item with this name (from the change log and its restore points). Everything else was changed by someone else or by Microsoft. To bring an item back, use Restore from a backup.' }));
    }
    box.appendChild(el('div', { class: 'mactions' }, [btn('Close', 'primary', function () { ov.remove(); })]));
  });
}
function readOnlyNote() { return S.state && S.state.readOnly ? note('Read-only mode is on for this computer: you can look and preview, but changes to customers are refused. Switch it off under Settings > Read-only mode.', 'warn') : null; }
function evidenceCard() {
  // evidence pack: one printable document per run, built from the data on this PC only
  var box = card([el('h2', { text: 'Evidence pack and customer report' }), el('p', { class: 'muted', text: 'Evidence pack: one document for audits, cyber-insurance forms and customer reviews. Per customer: licence, baseline status with open and accepted deviations (and the reason you gave), the changes made with ALSecuro and who made them, the backups and their integrity, what changed between the two newest backups outside ALSecuro, the baseline over time, emergency access with the last health check, and whether the change log on this computer is intact. It is built from the data on this computer - nothing is read from Microsoft, nothing is sent anywhere, and it never contains passwords, tokens or policy contents.' })]);
  var grp = '', timer = null, days = 90;
  var ct = makeTable({ key: 'tenantId', select: 'multi', search: true, max: 260, columns: [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'plan', l: 'Licence' }], empty: 'No customers yet.' });
  var made = makeTable({ key: 'name', search: false, max: 200, columns: [{ k: 'created', l: 'Created' }, { k: 'name', l: 'File' }, { k: 'sizeKB', l: 'KB', num: true }, { k: 'url', l: 'Open', render: function (td, r) { td.appendChild(el('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer', text: 'Open (print or save as PDF)' })); } }], empty: 'No evidence pack yet.' });
  var status = el('span', { class: 'muted', text: '' });
  var reps = makeTable({ key: 'name', search: false, max: 200, columns: [{ k: 'created', l: 'Created' }, { k: 'name', l: 'File' }, { k: 'sizeKB', l: 'KB', num: true }, { k: 'url', l: 'Open', render: function (td, r) { td.appendChild(el('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer', text: 'Open (print or save as PDF)' })); } }], empty: 'No customer report yet.' }); var rtimer = null;
  function loadReps() { return api('GET', 'customerreports').then(function (r) { if (!r || r.ok === false) { return; } reps.set(r.rows || []); if (r.running) { status.textContent = 'Customer reports are being created...'; } else if (status.textContent.indexOf('Customer') === 0) { status.textContent = ''; } clearTimeout(rtimer); if (r.running && box.isConnected) { rtimer = setTimeout(loadReps, 3000); } }); }
  function fill() { var g = groupRows().filter(function (x) { return x.id === grp; })[0]; ct.set(customerRows().filter(function (c) { return !g || g.members.indexOf(c.tenantId) >= 0; })); }
  function loadMade() { return api('GET', 'evidencepacks').then(function (r) { if (!r || r.ok === false) { return; } made.set(r.rows || []); status.textContent = r.running ? 'An evidence pack is being created...' : ''; clearTimeout(timer); if (r.running && box.isConnected) { timer = setTimeout(loadMade, 3000); } }); }
  var gsel = el('select', { class: 'custfilter' }, [el('option', { value: '', text: 'All customers' })].concat(groupRows().map(function (x) { return el('option', { value: x.id, text: x.name + ' (' + x.members.length + ')' }); }))); gsel.onchange = function () { grp = gsel.value; fill(); };
  var dsel = el('select', { class: 'custfilter', title: 'How far back changes are listed' }, [[30, 'Changes of the last 30 days'], [90, 'Changes of the last 90 days'], [180, 'Changes of the last 180 days'], [365, 'Changes of the last 365 days']].map(function (x) { var o = el('option', { value: String(x[0]), text: x[1] }); if (x[0] === days) { o.selected = true; } return o; })); dsel.onchange = function () { days = +dsel.value; };
  box.appendChild(el('div', { class: 'toolbar' }, [gsel, dsel, btn('Create evidence pack', 'primary', function () { var ids = ct.selected(); if (!ids.length) { toast('Tick the customers to include first.', true); return; } act('evidencepack', { tenantIds: ids, days: days }).then(function (r) { if (r && r.ok !== false) { status.textContent = 'An evidence pack is being created...'; clearTimeout(timer); timer = setTimeout(loadMade, 2500); } }); }), btn('Create customer report', '', function () { var ids = ct.selected(); if (!ids.length) { toast('Tick the customers to include first.', true); return; } act('customerreport', { tenantIds: ids, days: days }).then(function (r) { if (r && r.ok !== false) { status.textContent = 'Customer reports are being created...'; clearTimeout(rtimer); rtimer = setTimeout(loadReps, 2500); } }); }), btn('Tick all listed', 'sm', function () { ct.setSelected(customerRows().filter(function (c) { var g = groupRows().filter(function (x) { return x.id === grp; })[0]; return !g || g.members.indexOf(c.tenantId) >= 0; }).map(function (c) { return c.tenantId; })); }), status]));
  box.appendChild(ct.el); box.appendChild(el('h3', { text: 'Created evidence packs' })); box.appendChild(made.el);
  box.appendChild(el('h3', { text: 'Created customer reports' })); box.appendChild(el('p', { class: 'muted', text: 'One page per customer for the owner or manager, in plain words: how much of the baseline is in place and how that developed, what was done in the period, what is still open, agreed exceptions, and the safety net (backups, emergency access, changes made by others). It leaves out technician accounts and all technical detail of the evidence pack.' })); box.appendChild(reps.el);
  box.appendChild(el('p', { class: 'muted', text: 'The pack shows the state of the last baseline check and the last backups. Run "Check now" (Deployment, Baseline status) and a backup first when you need current values. Files are in the reports\\evidence folder of the ALSecuro data folder.' }));
  fill(); loadMade(); loadReps(); return box;
}
function changeLogCard() {
  var box = card([el('h2', { text: 'Changes' }), el('p', { class: 'muted', text: 'Loading...' })]);
  function load(verdict) {
    return api('GET', 'changelog').then(function (r) {
      box.textContent = ''; box.appendChild(el('h2', { text: 'Changes' }));
      box.appendChild(el('p', { class: 'muted', text: 'This instance records supported tenant change runs, GDAP app approvals, consent requests, app registrations, baseline decisions and local settings changes. It does not record changes made in Microsoft portals or other instances. Previews are excluded. Sign-outs, customer discovery, UI preferences, golden snapshot files and report/backup data are not included.' }));
      box.appendChild(el('p', { class: 'muted', text: 'Interrupted jobs may be missing if ALSecuro stops before recording their result. Pending Purview runs are kept locally for recovery; after six hours without a result their outcome is unknown. A consent request completing does not establish whether approval was new. Unknown outcomes count attempts, not confirmed changed items.' }));
      box.appendChild(el('p', { class: 'muted', text: 'The initiating person is not captured reliably and is shown as unknown. Execution accounts or consent approvers are not necessarily initiators; some job accounts are read when results are recorded. Automatic actions are labelled system. Historical entries have no item details or run grouping. New item details omit names and free text for safety and are limited to 10 per customer.' }));
      box.appendChild(el('p', { class: 'muted', text: 'Each entry carries the SHA-256 of the entry before it. "Verify log" re-computes this chain and names the first entry that was edited, removed or moved. Limit: someone with full control of this PC can replace the whole log. Export the log regularly and keep the copy somewhere else if you need proof.' }));
      if (verdict) { box.appendChild(note(verdict.ok ? 'The change log is intact: ' + verdict.count + ' entries, the chain matches.' : 'The change log is NOT intact at entry ' + verdict.firstBad + ': ' + verdict.reason, verdict.ok ? 'ok' : 'warn')); }
      if (!r || r.ok === false) { box.appendChild(note('The change log could not be loaded.', 'warn')); return; }
      var source = r.rows || [], user = el('input', { type: 'search', placeholder: 'Initiator or execution account', 'aria-label': 'Filter by user' }), customer = el('input', { type: 'search', placeholder: 'Customer', 'aria-label': 'Filter by customer' });
      var from = el('input', { type: 'date', 'aria-label': 'From date' }), to = el('input', { type: 'date', 'aria-label': 'To date' });
      function choices(label, values) { return el('select', { 'aria-label': label }, [el('option', { value: '', text: 'All ' + label.toLowerCase() })].concat(values.sort().map(function (v) { return el('option', { value: v, text: v }); }))); }
      var kinds = {}, outcomes = {}; source.forEach(function (x) { if (x.kind) { kinds[x.kind] = true; } Object.keys(x.counts || {}).forEach(function (k) { outcomes[k] = true; }); });
      var kind = choices('Actions', Object.keys(kinds)), outcome = choices('Outcomes', Object.keys(outcomes));
      var tb = makeTable({ key: 'seq', search: false, max: 600, columns: [
        { k: 'when', l: 'When', render: function (td, x) { td.textContent = x.when ? new Date(x.when).toLocaleString() : 'Unknown'; } },
        { k: 'kind', l: 'Action' }, { k: 'customer', l: 'Customer(s)' }, { k: 'initiator', l: 'Initiator' }, { k: 'account', l: 'Execution account' },
        { k: 'total', l: 'Items / attempts', num: true }, { k: 'result', l: 'Results' },
        { k: 'details', l: 'Details', render: function (td, x) {
          var d = el('details', {}, [el('summary', { text: 'Expand' })]);
          x.entries.forEach(function (e) {
            d.appendChild(el('p', { text: (e.customer || 'Unknown customer') + ': ' + Object.keys(e.counts || {}).map(function (k) { return k + ' ' + e.counts[k]; }).join(', ') + (e.route ? ' (' + e.route + ')' : '') }));
            if ((e.items || []).length) { var ul = el('ul'); e.items.forEach(function (i) { ul.appendChild(el('li', { text: i.type + ': ' + i.outcome })); }); d.appendChild(ul); if ((e.items || []).length < Object.keys(e.counts || {}).reduce(function (n, k) { return n + Number(e.counts[k] || 0); }, 0)) { d.appendChild(el('p', { class: 'muted', text: 'Some item details were not recorded.' })); } }
            else { d.appendChild(el('p', { class: 'muted', text: 'Item details not recorded.' })); }
          }); td.appendChild(d);
        } }
      ], empty: 'No matching changes.' });
      var shown = el('p', { class: 'muted' });
      function draw() {
        var groups = {}, rows = [];
        source.forEach(function (x) {
          var who = (x.initiator === 'system' || x.kind === 'Deploy (automatic rule)') ? 'Automatic / system' : 'Unknown';
          var day = x.utc ? new Date(x.utc) : null, localDay = day && !isNaN(day) ? day.getFullYear() + '-' + String(day.getMonth() + 1).padStart(2, '0') + '-' + String(day.getDate()).padStart(2, '0') : '';
          if (user.value && (who + ' ' + (x.account || '')).toLowerCase().indexOf(user.value.toLowerCase()) < 0) { return; }
          if (customer.value && ((x.customer || '') + ' ' + (x.tenantId || '')).toLowerCase().indexOf(customer.value.toLowerCase()) < 0) { return; }
          if ((from.value && (!localDay || localDay < from.value)) || (to.value && (!localDay || localDay > to.value)) || (kind.value && x.kind !== kind.value) || (outcome.value && !(x.counts || {})[outcome.value])) { return; }
          var id = x.runId || 'entry-' + x.seq, g = groups[id];
          if (!g) { g = groups[id] = { seq: id, when: x.utc, kind: x.kind, initiator: who, accounts: {}, customers: {}, counts: {}, entries: [] }; rows.push(g); }
          g.entries.push(x); g.customers[x.customer || x.tenantId || 'Unknown'] = true; g.accounts[x.account || 'Not recorded'] = true;
          Object.keys(x.counts || {}).forEach(function (k) { g.counts[k] = (g.counts[k] || 0) + Number(x.counts[k] || 0); });
        });
        rows.forEach(function (g) { var cs = Object.keys(g.customers); g.customer = cs.length > 1 ? cs.length + ' customers' : cs[0]; g.account = Object.keys(g.accounts).join(', '); g.total = Object.keys(g.counts).reduce(function (n, k) { return n + g.counts[k]; }, 0); g.result = Object.keys(g.counts).map(function (k) { return k + ' ' + g.counts[k]; }).join(', ') + (g.total >= 10 ? ' (high volume)' : ''); });
        shown.textContent = (rows.length > 1500 ? 'Showing the first 1,500 of ' + rows.length + ' matching runs. Narrow the filters to see others.' : rows.length + ' matching run(s).') + ' Counts include skipped and failed items; unknown outcomes are attempts, not confirmed changes.';
        tb.set(rows);
      }
      box.appendChild(el('div', { class: 'toolbar' }, [btn('Verify log', 'primary', function () { act('changelog/verify').then(function (v) { if (v && v.ok !== false && v.result) { load(v.result); } }); }),
        btn('Export as CSV', '', function () { act('changelog/export').then(function (x) { if (x && x.ok !== false && x.url) { window.open(x.url, '_blank', 'noopener'); } }); }, { disabled: !source.length }),
        btn('Refresh', '', function () { load(); })]));
      box.appendChild(el('div', { class: 'toolbar' }, [user, customer, el('label', {}, ['From ', from]), el('label', {}, ['To ', to]), kind, outcome]));
      [user, customer, from, to, kind, outcome].forEach(function (f) { f.addEventListener('input', draw); f.addEventListener('change', draw); });
      draw();
      box.appendChild(shown);
      box.appendChild(tb.el);
    }).catch(function () { box.textContent = ''; box.appendChild(note('The change log could not be loaded.', 'warn')); });
  }
  load(); return box;
}
function baselineItems(rows, onClose) {
  // all deviations of the given customers in one list: accept (do not report again) or report again. Nothing is changed in a tenant.
  var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box); document.body.appendChild(ov);
  function load() { return api('GET', 'baseline').then(function (r) { var ids = rows.map(function (x) { return x.tenantId; }); rows = ((r && r.rows) || []).filter(function (x) { return ids.indexOf(x.tenantId) >= 0; }); draw(); }); }
  function draw() {
    box.textContent = ''; box.appendChild(el('h3', { text: 'Deviations from the baseline - ' + (rows.length === 1 ? rows[0].name : rows.length + ' customers') }));
    var list = []; rows.forEach(function (c) { (c.items || []).forEach(function (i) { list.push({ id: c.tenantId + '|' + i.key, tenantId: c.tenantId, key: i.key, tenant: c.name, type: i.type, name: i.name, pack: (i.family || '') + (i.tier ? ' ' + i.tier : ''), st: i.accepted ? 'Accepted' : i.state === 'Unreadable' ? 'Could not be read' : i.state, isNew: i.new ? 'New' : '', detail: (i.note ? 'Accepted: ' + i.note + '  ' : '') + (i.detail || ''), accepted: !!i.accepted, state: i.state }); }); });
    var tb = makeTable({ key: 'id', select: 'multi', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'st', l: 'Status', t: 'badge' }, { k: 'isNew', l: 'New', t: 'badge' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Item' }, { k: 'pack', l: 'Package' }, { k: 'detail', l: 'Details', pre: true }], empty: 'No deviations - everything of the baseline is in place.' });
    tb.set(list); box.appendChild(el('div', { class: 'wzscroll' }, [tb.el]));
    function setAcc(on) {
      var sel = tb.selected().map(function (id) { return list.filter(function (x) { return x.id === id; })[0]; }).filter(function (x) { return x && x.state !== 'Unreadable' && x.accepted !== on; });
      if (!sel.length) { toast(on ? 'Tick deviations that are not accepted yet.' : 'Tick accepted deviations.', true); return; }
      ov.style.display = 'none';   // the question is shown on its own, then this list comes back
      var go = on ? modal('Accept ' + sel.length + ' deviation(s)?', 'They stay listed as "Accepted" and are not reported as open or new again. You can take this back at any time. Nothing is changed in the customer tenant.', { ok: 'Accept', input: true, placeholder: 'Why (optional), for example "customer uses another product"' }) : Promise.resolve(true);
      go.then(function (v) {
        ov.style.display = ''; if (v === false || v === null || v === undefined) { return; } var by = {}; sel.forEach(function (x) { (by[x.tenantId] = by[x.tenantId] || []).push(x.key); });
        Promise.all(Object.keys(by).map(function (t) { return api('POST', 'baseline/accept', { tenantId: t, keys: by[t], on: on, note: typeof v === 'string' ? v : '' }); })).then(function () { toast(sel.length + ' item(s) ' + (on ? 'accepted.' : 'will be reported again.')); load(); });
      });
    }
    box.appendChild(el('div', { class: 'mactions' }, [btn('Accept ticked - do not report again', '', function () { setAcc(true); }), btn('Report ticked again', '', function () { setAcc(false); }), el('span', { class: 'spacer' }), btn('Close', 'primary', function () { ov.remove(); if (onClose) { onClose(); } })]));
  }
  draw();
}
// before an onboarding sign-in starts: what is needed and what happens, in a few lines (the full guide is on the Security info page)
var ONBOARD_TEXT = {
  partner: ['Onboard with GDAP (partner sign-in)',
    'What you need:\n- A GDAP relationship with each customer in Partner Center, approved by a Global Administrator of the customer.\n- The roles Global Reader and Security Reader in that relationship (more roles only for changes later).\n- Your partner account in the security group that holds those roles.\n\n' +
    'What happens:\n1. A Microsoft sign-in window opens - sign in with your PARTNER account.\n2. Microsoft asks once, in your tenant, to approve the read permissions.\n3. Your customers appear on the Customers page and the first assessment starts by itself.\n\n' +
    'Nothing is changed in any customer. Options such as Exchange / Purview, Azure and one sign-in for changes can be added later - see Security info > Onboarding guide.'],
  signin: ['Sign in directly to a customer',
    'What you need:\n- An administrator account of the customer. Use a Global Administrator for the first sign-in, because Microsoft asks to approve the read permissions.\n- Nothing has to be installed or registered in the customer.\n\n' +
    'What happens:\n1. A Microsoft sign-in window opens - sign in with the administrator of the CUSTOMER.\n2. Approve the read permissions. A short second step for Azure follows by itself.\n3. The customer appears on the Customers page and the first assessment starts by itself.\n\n' +
    'Nothing is changed in the customer. Exchange / Purview and changes ask for their own sign-in when you first use them - see Security info > Onboarding guide.']
};
function onboardStart(kind) {
  var t = ONBOARD_TEXT[kind]; if (!t) { return act(kind); }
  return modal(t[0], t[1], { ok: 'Start sign-in' }).then(function (ok) { if (ok) { return act(kind); } });
}
// ----- Onboarding guide: the two ways to add customers - what is needed, the steps, and the options -----
function onboardingCard() {
  function ul(items) { return el('ul', {}, items.map(function (t) { return el('li', { text: t }); })); }
  function ol(items) { return el('ol', {}, items.map(function (t) { return el('li', { text: t }); })); }
  function way(title, when, need, steps, options, button) {
    return el('div', { class: 'card', style: 'flex:1 1 360px;min-width:300px;margin:0' }, [el('h3', { text: title }), el('p', { class: 'muted', text: when }),
      el('h4', { text: 'What you need' }), ul(need), el('h4', { text: 'Steps' }), ol(steps), el('h4', { text: 'Options (none are needed to start)' }), ul(options), el('div', { class: 'toolbar' }, [button])]);
  }
  var box = card([el('h2', { id: 'onboarding', text: 'Onboarding guide: add your customers' }),
    el('p', { class: 'muted', text: 'There are two ways to add a customer. Both only read at first - nothing is changed in a customer until you start a change and confirm it. No password or sign-in for changes is ever stored.' })]);
  box.appendChild(el('div', { style: 'display:flex;flex-wrap:wrap;gap:16px;align-items:stretch' }, [
    way('Way 1: GDAP (partner sign-in)', 'Best when you are a Microsoft partner with many customers: one sign-in adds them all.',
      ['A GDAP relationship with the customer in Partner Center (Customers > Admin relationships), approved by a Global Administrator of the customer.',
        'For reading: the roles Global Reader and Security Reader in that relationship.',
        'For changes later: the roles listed under Security info > Permissions and GDAP roles. Add only the roles for what you plan to deploy.',
        'Your own partner account must be a member of the security group that holds those roles.'],
      ['Press the button below and sign in with your partner account.',
        'Microsoft asks once, in YOUR tenant, to approve the read permissions.',
        'Your customers appear on the Customers page with their status. The first assessment starts by itself.',
        'A customer that shows "Needs approval": press Grant access once (your GDAP role must allow it: Cloud Application Administrator or higher).'],
      ['Exchange, Defender for Office 365 and Purview: one extra partner sign-in covers all GDAP customers. Needs the roles Exchange Administrator and Compliance Administrator.',
        'Azure: one partner Azure sign-in covers the customers whose Azure you can reach as a partner.',
        'Changes: by default you sign in when you start a change. With the ALSecuro apps for GDAP (Settings) one sign-in covers all GDAP customers.',
        'Defender for Endpoint indicators: approved with the ALSecuro apps through Partner Center. Without those apps an administrator of the customer approves it once.'],
      btn('Onboard with GDAP (partner sign-in)', 'primary', function () { onboardStart('partner'); })),
    way('Way 2: Direct sign-in to one customer', 'Best for a single customer, a customer without GDAP, or your own tenant.',
      ['An administrator account of the customer. For the first sign-in use a Global Administrator, because Microsoft asks to approve the read permissions.',
        'Nothing has to be installed or registered in the customer: the sign-in uses Microsoft Graph Command Line Tools, a Microsoft application.'],
      ['Press the button below and sign in with the administrator of the customer.',
        'Approve the read permissions on Microsoft\'s screen. A short second step for Azure follows by itself.',
        'The customer appears on the Customers page. The first assessment starts by itself.'],
      ['Exchange, Defender for Office 365 and Purview: a sign-in per customer, asked the first time you open those areas.',
        'Changes: you sign in with an administrator of the customer when you start a change. That sign-in ends by itself and is never stored.',
        'Defender for Endpoint indicators: approved on Microsoft\'s consent screen the first time you use them.'],
      btn('Sign in directly to a customer', 'primary', function () { onboardStart('signin'); }))]));
  box.appendChild(el('h3', { text: 'Good to know' }));
  box.appendChild(ul(['You can use both ways for the same customer. ALSecuro then tries your partner sign-in first and asks for the customer\'s own administrator only when Microsoft refuses the partner sign-in.',
    'A sign-in for reading can be remembered on this PC (Settings, encrypted for your Windows user) so checks and backups can run by themselves. A sign-in for changes is never remembered.',
    'When something is missing, ALSecuro names it: the readiness table before every change shows per customer what is needed, and Customers > Check GDAP access shows which roles your account really has.',
    'To try everything without a customer: Home > Try with demo data.']));
  box.appendChild(el('p', { class: 'muted' }, [document.createTextNode('Roles and permissions per feature: '), el('span', { text: 'see "Permissions and GDAP roles" further down this page' }), document.createTextNode('.')]));
  return box;
}
// ----- Break-glass and GDAP health: read-only check that the emergency accounts would really work, and when GDAP relationships end -----
function healthCard() {
  var box = card([el('h2', { text: 'Break-glass and GDAP health' }), el('p', { class: 'muted', text: 'Loading...' })]); var timer = null;
  function age(u) { if (!u) { return 'Never'; } var h = (Date.now() - new Date(u)) / 3600000; return h < 1 ? 'Less than 1 hour ago' : h < 48 ? Math.round(h) + ' hours ago' : Math.round(h / 24) + ' days ago'; }
  function watch() { if (timer) { return; } timer = setInterval(function () { if (!document.body.contains(box)) { clearInterval(timer); timer = null; return; } api('GET', 'health').then(function (r) { if (r && !r.running) { clearInterval(timer); timer = null; draw(r); } }); }, 4000); }
  function draw(r) {
    var rows = r.rows || [];
    box.textContent = ''; box.appendChild(el('h2', { text: 'Break-glass and GDAP health' }));
    box.appendChild(el('p', { class: 'muted', text: 'Checks that the emergency (break-glass) accounts of every customer would really work: they exist, are switched on, are permanent Global Administrators, are in the exclusion group, and every switched-on Conditional Access policy excludes them. It also shows GDAP relationships that end within ' + r.gdapWarnDays + ' days, and app secrets and certificates that end soon (from the last assessment). It only reads - nothing is changed and no password is read. ' + (r.days > 0 ? 'It runs by itself every ' + r.days + ' day(s) while ALSecuro is open and the customer is signed in.' : 'The schedule is switched off (config\\app.json, healthCheck.days).') }));
    var live = rows.filter(function (x) { return !x.demo; }), chk = live.filter(function (x) { return x.checkedUtc; }), prob = live.filter(function (x) { return x.problems > 0; }), warn = live.filter(function (x) { return !x.problems && x.warnings > 0; });
    box.appendChild(note(!live.length ? 'No customers yet (demo customers are not checked).' : !chk.length && !prob.length && !warn.length ? 'No customer was checked yet. Press "Check now".' : prob.length ? prob.length + ' customer(s) have a problem with their emergency access or GDAP relationship. ' + warn.length + ' more have a warning.' : warn.length ? 'No problems. ' + warn.length + ' customer(s) have a warning.' : 'All ' + chk.length + ' checked customer(s) are fine.', prob.length ? 'warn' : chk.length && !warn.length ? 'ok' : ''));
    var tb = makeTable({ key: 'tenantId', select: 'multi', search: rows.length > 12, max: 360, columns: [{ k: 'name', l: 'Customer' }, { k: 'st', l: 'Status', t: 'badge' }, { k: 'bg', l: 'Emergency accounts' }, { k: 'gdap', l: 'GDAP ends' }, { k: 'when', l: 'Checked' }, { k: 'what', l: 'What to look at', pre: true }], empty: 'No customers.' });
    tb.set(rows.map(function (x) {
      x.st = x.demo ? 'Demo - not checked' : x.problems ? 'Problem' : x.warnings ? 'Warning' : x.error ? 'Could not be read' : x.checkedUtc ? 'OK' : 'Not checked';
      x.bg = x.demo || !x.checkedUtc ? '-' : x.accounts + ' account(s), exclusion group ' + (x.group ? 'present' : 'missing');
      x.gdap = x.gdapEnds || (x.route === 'GDAP' ? 'Not known' : '-'); x.when = x.demo ? '-' : age(x.checkedUtc);
      x.what = (x.findings || []).map(function (f) { return (f.level === 'problem' ? 'Problem: ' : 'Warning: ') + f.text; }).concat(x.error ? ['Not everything could be read: ' + x.error] : []).join('\n');
      return x;
    }).sort(function (a, b) { return (b.problems || 0) - (a.problems || 0) || (b.warnings || 0) - (a.warnings || 0) || a.name.localeCompare(b.name); }));
    function picked() { var s = tb.selected(); return (s.length ? rows.filter(function (x) { return s.indexOf(x.tenantId) >= 0; }) : rows).filter(function (x) { return !x.demo; }); }
    box.appendChild(el('div', { class: 'toolbar' }, [
      btn(r.running ? 'Check is running...' : 'Check now', 'primary', function () { var p = picked(); if (!p.length) { toast('Demo customers are not checked.'); return; } act('health/check', { tenantIds: p.map(function (x) { return x.tenantId; }) }).then(function (x) { if (x && x.ok !== false) { toast('Health check started for ' + p.length + ' customer(s). Nothing is changed.'); watch(); } }); }, { disabled: !!r.running || !live.length }),
      btn('Set up break-glass accounts', '', function () { var p = picked().filter(function (x) { return x.checkedUtc && (!x.accounts || !x.group); }); if (!p.length) { toast('Tick customers without emergency accounts first (run "Check now" to find them).'); return; } openDeployWizard({ mode: 'breakglass', lock: true, tenantIds: p.map(function (x) { return x.tenantId; }), title: 'Break-glass accounts' }); })]));
    box.appendChild(tb.el);
    box.appendChild(el('p', { class: 'muted', text: 'Good to know: the last sign-in of an account is only known when the customer has Entra ID P1. A Global Administrator role that is only eligible counts as missing, because an emergency account must work without activation. Test the stored passwords yourself from time to time - ALSecuro never has them.' }));
    if (r.running) { watch(); }
  }
  api('GET', 'health').then(function (r) { if (r && r.ok !== false) { draw(r); } else { box.lastChild.textContent = 'The health status could not be loaded.'; } });
  return box;
}
function baselineCard() {
  var box = card([el('h2', { text: 'Baseline status' }), el('p', { class: 'muted', text: 'Loading...' })]); var grp = '', timer = null;
  function age(u) { if (!u) { return 'Never'; } var h = (Date.now() - new Date(u)) / 3600000; return h < 1 ? 'Less than 1 hour ago' : h < 48 ? Math.round(h) + ' hours ago' : Math.round(h / 24) + ' days ago'; }
  function load() {
    return api('GET', 'baseline').then(function (r) {
      if (!r || r.ok === false) { return; }
      var all = r.rows || [], g = groupRows().filter(function (x) { return x.id === grp; })[0], rows = g ? all.filter(function (x) { return g.members.indexOf(x.tenantId) >= 0; }) : all;
      box.textContent = ''; box.appendChild(el('h2', { text: 'Baseline status' }));
      box.appendChild(el('p', { class: 'muted', text: 'ALSecuro compares every customer with the ALSO baseline for its licence (policies by name, tenant-wide settings from the last assessment). It only reads - nothing is changed. ' + (r.hours > 0 ? 'It runs by itself every ' + r.hours + ' hours while ALSecuro is open and the customer is signed in.' : 'The schedule is switched off (config\\app.json, baselineCheck.hours).') }));
      var chk = rows.filter(function (x) { return x.checkedUtc; }), open = chk.filter(function (x) { return x.missing + x.different > 0; }), nw = chk.filter(function (x) { return x.new > 0; }), bad = rows.filter(function (x) { return x.error; });
      box.appendChild(note(!rows.length ? 'No customers yet.' : !chk.length ? 'No customer was checked yet. Press "Check now".' : (chk.length - open.length) + ' of ' + chk.length + ' checked customer(s) have the whole baseline in place, ' + open.length + ' have deviations' + (nw.length ? ', ' + nw.length + ' have NEW deviations since the last check' : '') + (bad.length ? ', ' + bad.length + ' could not be read' : '') + (rows.length - chk.length ? ', ' + (rows.length - chk.length) + ' not checked yet' : '') + '.', nw.length || bad.length ? 'warn' : open.length ? '' : chk.length ? 'ok' : ''));
      var fq = el('div', {}); box.appendChild(fq);
      api('GET', 'baseline/queue').then(function (q) { if (!q || q.ok === false || !q.customers) { return; } fq.appendChild(el('div', { class: 'retrybar' }, [el('span', { text: 'Fix queue: ' + q.customers + ' customer(s), ' + q.items + ' item(s) that ALSecuro can fix (' + q.policies + ' missing policies, ' + q.settings + ' tenant-wide settings' + (q.azure ? ', ' + q.azure + ' Azure controls' : '') + (q.purview ? ', ' + q.purview + ' Purview areas' : '') + '). Nothing is changed until you approve.' }), btn('Review and fix', 'primary', function () { openFixQueue(load); })])); });
      var tb = makeTable({ key: 'tenantId', select: 'multi', search: rows.length > 12, max: 360, columns: [{ k: 'name', l: 'Customer' }, { k: 'st', l: 'Status', t: 'badge' }, { k: 'missing', l: 'Missing', num: true }, { k: 'different', l: 'Different', num: true }, { k: 'new', l: 'New', num: true }, { k: 'accepted', l: 'Accepted', num: true }, { k: 'inPlace', l: 'In place', num: true }, { k: 'trend', l: 'Baseline in place' }, { k: 'when', l: 'Checked' }, { k: 'error', l: 'Note', pre: true }], empty: 'No customers.' });
      tb.set(rows.map(function (x) { x.st = x.error ? 'Could not be read' : !x.checkedUtc ? 'Not checked' : x.new > 0 ? 'New deviations' : x.missing + x.different > 0 ? 'Deviations' : 'In place'; x.when = age(x.checkedUtc); return x; }).sort(function (a, b) { return (b.new || 0) - (a.new || 0) || ((b.missing || 0) + (b.different || 0)) - ((a.missing || 0) + (a.different || 0)) || a.name.localeCompare(b.name); }));
      function picked() { var s = tb.selected(); return s.length ? rows.filter(function (x) { return s.indexOf(x.tenantId) >= 0; }) : rows; }
      var gsel = el('select', { class: 'custfilter' }, [el('option', { value: '', text: 'All customers' })].concat(groupRows().map(function (x) { var o = el('option', { value: x.id, text: x.name + ' (' + x.members.length + ')' }); if (x.id === grp) { o.selected = true; } return o; }))); gsel.onchange = function () { grp = gsel.value; load(); };
      box.appendChild(el('div', { class: 'toolbar' }, [gsel,
        btn(r.running ? 'Check is running...' : 'Check now', 'primary', function () { var p = picked(); act('baseline/check', { tenantIds: p.map(function (x) { return x.tenantId; }) }).then(function (x) { if (x && x.ok !== false) { toast('Baseline check started for ' + p.length + ' customer(s). Nothing is changed.'); watch(); } }); }, { disabled: !!r.running || !rows.length }),
        btn('Show deviations', '', function () { var p = picked().filter(function (x) { return (x.items || []).length; }); if (!p.length) { toast('No deviations for these customers.'); return; } baselineItems(p, load); }),
        btn('Deploy what is missing', '', function () { var p = picked().filter(function (x) { return x.missing > 0; }); if (!p.length) { toast('Nothing is missing for these customers.'); return; } openDeployWizard({ mode: 'auto', fixedMode: true, tenantIds: p.map(function (x) { return x.tenantId; }), title: 'Automatic deployment - by licence' }); })]));
      box.appendChild(tb.el);
      box.appendChild(el('p', { class: 'muted', text: 'Buttons use the ticked customers, or all listed ones when none is ticked. "Deploy what is missing" opens the normal deployment with preview, readiness check and pilot customer.' }));
      if (r.running) { watch(); }
    });
  }
  function watch() { clearTimeout(timer); timer = setTimeout(function () { if (!box.isConnected) { return; } load(); }, 4000); }
  load(); box.reload = load; return box;
}
function openCustomerPicker() {
  var rows = customerRows(); var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
  box.appendChild(el('h3', { text: 'Choose customers' })); var q = el('input', { type: 'text', placeholder: 'Search customers...', style: 'width:100%;margin:6px 0' }); box.appendChild(q);
  var list = el('div', { class: 'pickerlist' }); var cbs = [];
  rows.forEach(function (c) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!S.selected[c.tenantId]; cbs.push({ cb: cb, c: c, row: null }); var row = el('label', { class: 'pickrow' }, [cb, el('span', { text: c.name }), el('span', { class: 'muted', text: '  ' + c.domain + (c.plan ? ' - ' + c.plan : '') })]); cbs[cbs.length - 1].row = row; list.appendChild(row); });
  if (!rows.length) { list.appendChild(el('p', { class: 'muted', text: 'No customers yet - add them on the Customers page.' })); }
  q.oninput = function () { var t = q.value.toLowerCase(); cbs.forEach(function (x) { x.row.style.display = (x.c.name + ' ' + x.c.domain).toLowerCase().indexOf(t) >= 0 ? '' : 'none'; }); };
  box.appendChild(groupBar(function (id) { var x = cbs.filter(function (y) { return y.c.tenantId === id; })[0]; return !!x && x.cb.checked; }, function (ids, v) { cbs.forEach(function (x) { if (ids.indexOf(x.c.tenantId) >= 0) { x.cb.checked = v; } }); }));
  box.appendChild(list);
  function done() { S.selected = {}; cbs.forEach(function (x) { if (x.cb.checked) { S.selected[x.c.tenantId] = true; } }); persistSelected(); updateChrome(); ov.remove(); refreshPage(); }
  box.appendChild(el('div', { class: 'mactions' }, [btn('Select all', 'ghost', function () { cbs.forEach(function (x) { if (x.row.style.display !== 'none') { x.cb.checked = true; } }); }), btn('Select none', 'ghost', function () { cbs.forEach(function (x) { x.cb.checked = false; }); }), btn('Cancel', 'ghost', function () { ov.remove(); }), btn('Done', 'primary', done)]));
  document.body.appendChild(ov); q.focus();
}
function selBar() { var b = el('div', { class: 'selbar' }, [el('span', {}, [document.createTextNode('Customers: '), el('b', { class: 'selbar-n', text: String(selIds().length) + ' selected' })]), btn('Choose customers...', 'sm', openCustomerPicker)]); return b; }
function makeTSView() {
  var st = { rows: null, sel: {}, choice: {}, manual: [], error: '' }; var wrap = el('div', { class: 'planview' });
  function draw() {
    wrap.textContent = '';
    if (st.error) { wrap.appendChild(note(st.error, 'warn')); return; }
    if (!st.rows) { wrap.appendChild(el('div', { class: 'empty', text: 'Loading...' })); return; }
    if (!st.rows.length && !st.manual.length) { wrap.appendChild(el('div', { class: 'empty', text: 'No settings in this selection.' })); return; }
    var areas = [], by = {}; st.rows.forEach(function (r) { if (!by[r.area]) { by[r.area] = []; areas.push(r.area); } by[r.area].push(r); });
    areas.forEach(function (a) {
      var rows = by[a]; var det = el('details', { class: 'psolution' }); det.setAttribute('open', '');
      var acb = el('input', { type: 'checkbox' }); acb.onclick = function (e) { e.stopPropagation(); }; acb.onchange = function () { var skipped = 0; rows.forEach(function (r) { if (acb.checked) { if (r.highImpact) { skipped++; } else { st.sel[r.id] = true; } } else { delete st.sel[r.id]; } }); draw(); if (skipped) { toast(skipped + ' high-impact setting(s) in this area were not ticked - tick those one by one.'); } };   // like Select all: a high-impact setting is never ticked in bulk
      det.appendChild(el('summary', {}, [acb, el('b', { text: a }), el('span', { class: 'muted', text: '  ' + rows.length + ' setting(s)' })]));
      var tb = el('table', { class: 'ptable tstable' }, [el('colgroup', {}, [el('col', { style: 'width:32px' }), el('col', { style: 'width:36%' }), el('col', { style: 'width:38%' }), el('col')])]);
      rows.forEach(function (r) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = !!st.sel[r.id]; cb.onchange = function () { if (cb.checked) { st.sel[r.id] = true; } else { delete st.sel[r.id]; } draw(); };
        var sel = el('select', { title: r.recommended + ' (recommended)' }, [el('option', { value: 'recommended', text: r.recommended + ' (recommended)' }), el('option', { value: 'alternative', text: r.alternative })]); sel.value = st.choice[r.id] || 'recommended'; sel.onchange = function () { st.choice[r.id] = sel.value; sel.title = sel.options[sel.selectedIndex].text; };
        var name = el('td', {}, [document.createTextNode(r.title), r.note ? el('div', { class: 'muted tsnote', text: r.note }) : null]);
        tb.appendChild(el('tr', {}, [el('td', { class: 'cb' }, [cb]), name, el('td', {}, [sel]), el('td', { class: 'muted', text: r.state })]));
      });
      det.appendChild(tb); wrap.appendChild(det);
      var n = rows.filter(function (r) { return st.sel[r.id]; }).length; acb.checked = n === rows.length; acb.indeterminate = n > 0 && n < rows.length;
    });
    if (st.manual.length) {
      // settings Microsoft offers no API for: listed so nothing is forgotten, set in the portal
      var md = el('details', { class: 'psolution' }); md.appendChild(el('summary', {}, [el('b', { text: 'Set in the portal' }), el('span', { class: 'muted', text: '  ' + st.manual.length + ' setting(s) without an API - not changed by ALSecuro' })]));
      var mt = el('table', { class: 'ptable' }); st.manual.forEach(function (m) { mt.appendChild(el('tr', {}, [el('td', { text: m.title }), el('td', { class: 'muted', text: m.how })])); }); md.appendChild(mt); wrap.appendChild(md);
    }
  }
  function visible() { var ids = {}; (st.rows || []).forEach(function (r) { ids[r.id] = true; }); return ids; }
  return {
    el: wrap,
    set: function (rows, manual) { st.rows = rows || []; st.manual = manual || []; st.error = ''; draw(); },
    fail: function (msg) { st.error = msg; draw(); },
    // only settings that are shown can be applied: a tick on a row that is no longer listed never goes to the server
    selected: function () { var v = visible(); return Object.keys(st.sel).filter(function (k) { return v[k]; }); },
    choice: function (id) { return st.choice[id] || 'recommended'; },
    // "select all" never ticks high-impact settings (security defaults off, SMS off, BYOD blocked...): they are ticked one by one after reading their note
    selectAll: function () { (st.rows || []).forEach(function (r) { if (!r.highImpact) { st.sel[r.id] = true; } }); draw(); }
  };
}
function openCustomerPickerPlaceholder() { }
var OS_ICON = {
  windows: '<svg viewBox="0 0 24 24"><path d="M3 5l8-1.2V11H3zM12 3.6L21 2v9h-9zM3 12h8v7.2L3 18zM12 12h9v10l-9-1.4z"/></svg>',
  apple: '<svg viewBox="0 0 24 24"><path d="M16.4 12.6c0-2.4 2-3.5 2-3.6-1.1-1.6-2.8-1.8-3.4-1.8-1.4-.1-2.8.9-3.5.9s-1.9-.9-3.1-.8C6.8 7.3 5.3 8.2 4.5 9.6c-1.7 2.9-.4 7.2 1.2 9.6.8 1.2 1.7 2.4 2.9 2.4 1.2 0 1.6-.8 3-.8s1.8.8 3 .8 2-1.2 2.8-2.3c.9-1.3 1.2-2.6 1.3-2.7-.1 0-2.3-.9-2.3-4zM14.2 5.6c.6-.8 1.1-1.9 1-3-1 0-2.1.6-2.8 1.4-.6.7-1.1 1.8-1 2.9 1 .1 2.1-.5 2.8-1.3z"/></svg>',
  android: '<svg viewBox="0 0 24 24"><path d="M6 9.5h12V17a1 1 0 0 1-1 1h-1v3h-2v-3h-4v3H8v-3H7a1 1 0 0 1-1-1zM3.5 9.5h1.5v6.5H3.5zM19 9.5h1.5v6.5H19zM6.3 8.5a5.8 5.8 0 0 1 11.4 0zM9.3 4.6L8.2 2.8l.6-.3 1.1 1.8zM14.7 4.6l1.1-1.8-.6-.3-1.1 1.8z"/></svg>',
  linux: '<svg viewBox="0 0 24 24"><path d="M12 2c-2.2 0-3.5 1.9-3.5 4.3 0 1.4-.6 2.4-1.5 3.7-1.2 1.7-2.5 3.7-2.5 6.3 0 .7.2 1.4.5 2-.9.4-1.5 1.1-1.5 2 0 1.2 1.2 1.7 2.7 1.7 1.2 0 2.2-.4 2.8-1 .7.2 1.4.3 2 .3s1.3-.1 2-.3c.6.6 1.6 1 2.8 1 1.5 0 2.7-.5 2.7-1.7 0-.9-.6-1.6-1.5-2 .3-.6.5-1.3.5-2 0-2.6-1.3-4.6-2.5-6.3-.9-1.3-1.5-2.3-1.5-3.7C15.5 3.9 14.2 2 12 2zm-1.5 4a.8.8 0 1 1 0 1.6.8.8 0 0 1 0-1.6zm3 0a.8.8 0 1 1 0 1.6.8.8 0 0 1 0-1.6zM12 8.4l1.3.8L12 10l-1.3-.8z"/></svg>',
  azure: '<svg viewBox="0 0 24 24"><path d="M9.6 3h5.2L8.9 20.6c-.1.4-.5.6-.9.6H3.9c-.6 0-1-.6-.8-1.2zM15.6 13.8H7.9l4.6 5.4c.2.2.4.3.7.3h7.8z"/></svg>',
  shield: '<svg viewBox="0 0 24 24"><path d="M12 2l8 3v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5z"/></svg>',
  server: '<svg viewBox="0 0 24 24"><path d="M4 4h16v6H4zM4 14h16v6H4zM6.5 6.3h2.5v1.4H6.5zM6.5 16.3h2.5v1.4H6.5z"/></svg>',
  key: '<svg viewBox="0 0 24 24"><path d="M14.5 3a6.5 6.5 0 0 0-6.2 8.5L2 17.8V22h4.2v-2.2h2.2v-2.2h2.2l1.4-1.4A6.5 6.5 0 1 0 14.5 3zm2 6a1.8 1.8 0 1 1 0-3.6 1.8 1.8 0 0 1 0 3.6z"/></svg>',
  settings: '<svg viewBox="0 0 24 24"><path d="M3 6h11v2H3zM17 4h2v6h-2zM3 16h5v2H3zM11 14h2v6h-2zM15 16h6v2h-6zM21 6v2h-1V6z"/></svg>',
  mail: '<svg viewBox="0 0 24 24"><path d="M3 5h18v14H3zm2 2v.6l7 4.6 7-4.6V7zm0 2.9V17h14V9.9l-7 4.6z"/></svg>',
  user: '<svg viewBox="0 0 24 24"><path d="M12 3a4.5 4.5 0 1 1 0 9 4.5 4.5 0 0 1 0-9zM3.5 21c0-4.1 3.8-7 8.5-7s8.5 2.9 8.5 7z"/></svg>',
  group: '<svg viewBox="0 0 24 24"><path d="M9 4a3.8 3.8 0 1 1 0 7.6A3.8 3.8 0 0 1 9 4zM1.5 20c0-3.6 3.3-6.2 7.5-6.2s7.5 2.6 7.5 6.2zM16.5 5.2a3.3 3.3 0 1 1 0 6.6 3.4 3.4 0 0 1-1.3-.3 5.6 5.6 0 0 0 0-6 3.4 3.4 0 0 1 1.3-.3zM17.8 20a7 7 0 0 0-2.6-5.6c3.7.2 7.3 2.3 7.3 5.6z"/></svg>',
  app: '<svg viewBox="0 0 24 24"><path d="M3 3h8v8H3zM13 3h8v8h-8zM3 13h8v8H3zM13 13h8v8h-8z"/></svg>',
  device: '<svg viewBox="0 0 24 24"><path d="M4 4h16v11H4zm2 2v7h12V6zM2 17h20v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/></svg>'
};
var FAMILY_ICON = { ConditionalAccess: 'shield', Windows: 'windows', AIWindows11: 'windows', MacOS: 'apple', iOS: 'apple', Android: 'android', WindowsServer: 'server', LinuxServer: 'linux', LinuxDesktop: 'linux' };
function osIcon(kind) { var s = el('span', { class: 'osico osico-' + kind }); s.innerHTML = OS_ICON[kind] || ''; return s; }
function planCategory(t, r) {
  if (r && r.onboarding) { return ['0', 'Defender onboarding - together these onboard the devices to Defender for Endpoint / Business automatically']; }
  if (t === 'ConditionalAccessPolicy') { return ['1', 'Conditional Access']; }
  if (/Compliance/.test(t)) { return ['2', 'Device compliance']; }
  if (/^(IntuneDeviceConfiguration|AdminTemplate|UpdateRing|DriverUpdateProfile)/.test(t)) { return ['3', 'Device configuration and updates']; }
  if (t === 'IntuneSettingsCatalog') { return ['4', 'Settings catalog (security baselines)']; }
  if (/^(AppProtection|AppConfig)/.test(t)) { return ['5', 'App protection']; }
  if (/^(Group|NamedLocation|AuthenticationContext)$/.test(t)) { return ['9', 'Groups and locations (created automatically when a policy needs them)']; }
  return ['6', 'Scripts, enrollment and other'];
}
function planSelectable(r) { return r.state === 'Missing' || (r.state === 'Drifted' && r.type !== 'ConditionalAccessPolicy'); }
function makePlanView(o) {
  var st = { rows: [], sel: {}, open: {} }; var wrap = el('div', { class: 'planview' }); var boxes = [];
  function changed() { if (o.onChange) { o.onChange(); } }
  function sync() { boxes.forEach(function (b) { var n = b.ids.filter(function (i) { return st.sel[i]; }).length; b.cb.checked = n > 0 && n === b.ids.length; b.cb.indeterminate = n > 0 && n < b.ids.length; }); }
  function stateBadge(r) { var map = { Missing: ['Not deployed', 'badge b-warn'], InDesiredState: ['Already in tenant', 'badge b-ok'], Drifted: ['Differs from JSON', 'badge b-warn'], Unsupported: ['Manual', 'badge'], Unreadable: ['Could not read', 'badge b-bad'], Skipped: ['Not applicable', 'badge'] }; var x = map[r.state] || [r.state, 'badge']; return el('span', { class: x[1], text: x[0] }); }
  function groupBy(rows, f) { var m = {}, ord = []; rows.forEach(function (r) { var k = f(r); if (!m[k]) { m[k] = []; ord.push(k); } m[k].push(r); }); return { m: m, ord: ord }; }
  function selCb(ids, title) { var cb = el('input', { type: 'checkbox', title: title || 'Select' }); cb.onclick = function (e) { e.stopPropagation(); }; cb.onchange = function () { ids.forEach(function (i) { if (cb.checked) { st.sel[i] = true; } else { delete st.sel[i]; } }); sync(); changed(); }; boxes.push({ cb: cb, ids: ids }); return cb; }
  function draw() {
    wrap.textContent = ''; boxes = [];
    if (!st.rows.length) { wrap.appendChild(el('div', { class: 'empty', text: o.empty })); return; }
    var byT = groupBy(st.rows, function (r) { return r.tenant; });
    byT.ord.forEach(function (tn) {
      var trows = byT.m[tn]; var tOpen = st.open['t|' + tn] === undefined ? byT.ord.length === 1 : st.open['t|' + tn];
      var tdet = el('details', { class: 'ptenant' }); if (tOpen) { tdet.setAttribute('open', ''); } tdet.ontoggle = function () { st.open['t|' + tn] = tdet.open; };
      var tids = trows.filter(planSelectable).map(function (r) { return r.id; });
      tdet.appendChild(el('summary', {}, [tids.length ? selCb(tids, 'Select everything missing for this customer') : null, el('b', { text: tn }), el('span', { class: 'muted', text: '  ' + trows.filter(function (r) { return r.state === 'Missing'; }).length + ' missing, ' + trows.filter(function (r) { return r.state === 'InDesiredState'; }).length + ' already there' + (function (n) { return n ? ', ' + n + ' could not be read' : ''; })(trows.filter(function (r) { return r.state === 'Unreadable' || r.state === 'Error'; }).length) })]));
      var byF = groupBy(trows, function (r) { return r.family + '|' + r.tier; });
      byF.ord.forEach(function (fk) {
        var frows = byF.m[fk]; var first = frows[0]; var skipped = frows.filter(function (r) { return r.state === 'Skipped'; })[0];
        var miss = frows.filter(function (r) { return r.state === 'Missing'; }).length, have = frows.filter(function (r) { return r.state === 'InDesiredState'; }).length, diff = frows.filter(function (r) { return r.state === 'Drifted'; }).length;
        var key = 'f|' + tn + '|' + fk; var fdet = el('details', { class: 'psolution' }); if (st.open[key] === true) { fdet.setAttribute('open', ''); } fdet.ontoggle = function () { st.open[key] = fdet.open; };
        var fids = frows.filter(planSelectable).map(function (r) { return r.id; });
        var title = (first.familyTitle || first.family) + (first.tier ? ' - ' + first.tier : '');
        var lnote = (frows.filter(function (r) { return r.licenceNote; })[0] || {}).licenceNote;
        if (skipped) { fdet.appendChild(el('summary', {}, [el('b', { text: title }), el('span', { class: 'muted', text: '  Not applicable: ' + skipped.detail })])); tdet.appendChild(fdet); return; }
        var sup = (frows.filter(function (r) { return r.support; })[0] || {}).support;   // how well the customer's licence is covered by this tier (licensing guide)
        fdet.appendChild(el('summary', {}, [fids.length ? selCb(fids, 'Select all missing in this solution') : null, el('b', { text: title }), sup ? el('span', { class: badgeClass(sup), style: 'margin-left:8px', title: 'From the licensing guide of this solution', text: sup }) : null, el('span', { class: 'muted', text: '  ' + miss + ' missing, ' + have + ' already there' + (diff ? ', ' + diff + ' differ' : '') + (function (n) { return n ? ', ' + n + ' could not be read' : ''; })(frows.filter(function (r) { return r.state === 'Unreadable' || r.state === 'Error'; }).length) }), lnote ? el('span', { class: 'badge b-warn', title: lnote, text: 'Mixed licences' }) : null]));
        if (lnote) { fdet.appendChild(note(lnote, 'warn')); }   // mixed licences: this tier does not fit every user
        if (first.family === 'MacOS' && frows.some(function (r) { return r.onboarding; })) { fdet.appendChild(note('Defender onboarding: before you assign these, replace the onboarding file in "MDE Auto Onboarding" with this customer’s own (Defender portal > Settings > Endpoints > Onboarding > macOS). Each customer has its own file.', 'warn')); }
        var byC = groupBy(frows, function (r) { return planCategory(r.type, r).join('|'); }); byC.ord.sort();
        byC.ord.forEach(function (ck) {
          var crows = byC.m[ck]; var cids = crows.filter(planSelectable).map(function (r) { return r.id; }); var ckey = 'c|' + key + ck;
          var cdet = el('details', { class: 'pcat' }); if (st.open[ckey] === undefined ? ck.charAt(0) !== '9' : st.open[ckey]) { cdet.setAttribute('open', ''); } cdet.ontoggle = function () { st.open[ckey] = cdet.open; };
          cdet.appendChild(el('summary', {}, [cids.length ? selCb(cids, 'Select all missing in this group') : null, document.createTextNode(ck.split('|')[1] + ' (' + crows.length + ')')]));
          var tb = el('table', { class: 'ptable' });
          crows.forEach(function (r) {
            var tr = el('tr', {}); var td0 = el('td', { class: 'cb' }); if (planSelectable(r)) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!st.sel[r.id]; cb.onchange = function () { if (cb.checked) { st.sel[r.id] = true; } else { delete st.sel[r.id]; } sync(); changed(); }; boxes.push({ cb: cb, ids: [r.id] }); td0.appendChild(cb); }
            tr.appendChild(td0); tr.appendChild(el('td', { text: r.name })); tr.appendChild(el('td', {}, [stateBadge(r)])); tr.appendChild(el('td', { class: 'muted', text: r.detail || '' })); tb.appendChild(tr);
          });
          cdet.appendChild(tb); fdet.appendChild(cdet);
        });
        tdet.appendChild(fdet);
      });
      wrap.appendChild(tdet);
    });
    sync();
  }
  var api2 = { el: wrap, set: function (rows) { st.rows = rows || []; var ids = {}; st.rows.forEach(function (r) { ids[r.id] = true; }); Object.keys(st.sel).forEach(function (k) { if (!ids[k]) { delete st.sel[k]; } }); draw(); }, selected: function () { return Object.keys(st.sel); }, selectedRows: function () { return st.rows.filter(function (r) { return st.sel[r.id]; }); }, selectWhere: function (fn) { st.sel = {}; st.rows.forEach(function (r) { if (planSelectable(r) && fn(r)) { st.sel[r.id] = true; } }); sync(); draw(); changed(); }, setSelected: function (ids) { st.sel = {}; ids.forEach(function (i) { st.sel[i] = true; }); draw(); changed(); } };
  draw(); return api2;
}
function portalLinks(tid) { return [['Entra', 'https://entra.microsoft.com/' + tid], ['Intune', 'https://intune.microsoft.com/' + tid], ['Defender', 'https://security.microsoft.com/?tid=' + tid], ['Azure', 'https://portal.azure.com/' + tid]]; }
function portalCell(td, r) { var tid = r.tenantId; if (!tid || /^[0-9a-f-]{36}$/i.test(tid) === false) { return; } portalLinks(tid).forEach(function (p) { td.appendChild(el('a', { href: p[1], target: '_blank', rel: 'noopener noreferrer', class: 'plink', text: p[0], onclick: function (e) { e.stopPropagation(); } })); }); }
function rowPortalCell(td, r) { if (r.portal && /^https:\/\/(entra|intune)\.microsoft\.com\//.test(r.portal)) { td.appendChild(el('a', { href: r.portal, target: '_blank', rel: 'noopener noreferrer', class: 'plink', text: 'Open in portal', onclick: function (e) { e.stopPropagation(); } })); } }
function openReport(id, page, table) { api('POST', 'report', { tenantId: id, page: page || '' }).then(function (r) { if (r && r.ok !== false && r.url) { location.href = r.url + '#theme=' + document.documentElement.getAttribute('data-theme') + (page ? (table ? '&table=' + encodeURIComponent(table) : '') : repHashParams()); } else { toast((r && r.error) || 'No report yet.', true); } }); }   // same tab: '<- Dashboard' in the report (or Back) returns to the app
function lastAssessedCell(td, r) {
  // data age at a glance: old data and failed refreshes are never silent (the last good data stays and is marked)
  var v = r.lastAssessed ? new Date(r.lastAssessed) : null; td.appendChild(el('span', { text: v ? fmtLocal(r.lastAssessed) : 'never' }));
  var hrs = (S.state && S.state.refreshHours) || 4;
  if (r.ageMinutes !== null && r.ageMinutes !== undefined && r.ageMinutes > hrs * 2 * 60) { td.appendChild(el('span', { class: 'badge b-warn', style: 'margin-left:6px', text: 'old data', title: 'Not refreshed for ' + Math.round(r.ageMinutes / 60) + ' h - check the sign-in of this customer.' })); }
  if (r.refreshError) { td.appendChild(el('span', { class: 'badge b-bad', style: 'margin-left:6px', text: 'last refresh failed', title: r.refreshError + ' - the last good data is shown.' })); }
}
function reportCell(td, r) { td.appendChild(btn('Read full report', 'sm', function (e) { e.stopPropagation(); openReport(r.tenantId); })); }
function showReport(id) {
  api('POST', 'report', { tenantId: id }).then(function (r) {
    if (!view.repbox) { return; }
    if (r && r.ok !== false && r.url) { view.repbox.style.display = ''; view.curRepId = id; view.repframe.src = r.url + '#embed=1&theme=' + document.documentElement.getAttribute('data-theme') + repHashParams(); view.repbar.textContent = ''; view.repbar.appendChild(btn('Open full page', '', function () { openReport(id); })); }
    else { view.repbox.style.display = 'none'; toast((r && r.error) || 'No report yet.', true); }
  });
}
function dashAction(a) { return !a || /^(cat:|f:|drill:)/.test(a) || a === 'customers' || a === 'alerts' || a === 'reauth' ? a : 'drill:' + a; }
function clickTile(label, value, cls, action, small, tile, tids) {
  action = dashAction(action);
  var t = el('div', { class: 'tile click ' + (small ? 'small ' : '') + (cls || ''), tabindex: '0', role: 'button', title: 'Click for details' }, [el('div', { class: 'v', text: String(value) }), el('div', { class: 'l', text: label }), el('div', { class: 'hint', text: 'Click for details' })]);
  var go = function () { dashOpen(label, tile, tids && tids.length ? tids : null, action, action); }; t.onclick = go; t.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
  return dashDrag(t, tile);
}
function dashDrag(node, tile) {
  // boxes are ordered right on the dashboard: drag a box onto another in the same row/section; the order is saved like the Customize panel's arrows
  if (!tile || !tile.key) { return node; }
  var block = dashBlockId(tile); node.draggable = true; node.setAttribute('data-dk', tile.key); node.setAttribute('data-db', block); node.title = 'Click for details - drag to change the order';
  node.addEventListener('dragstart', function (e) { S.dragTile = node; node.classList.add('dragging'); try { e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', tile.key); } catch (x) { } });
  node.addEventListener('dragover', function (e) {
    var d = S.dragTile; if (!d || d === node || d.parentNode !== node.parentNode || d.getAttribute('data-db') !== block) { return; }
    e.preventDefault(); var r = node.getBoundingClientRect(), after = (e.clientX - r.left) > r.width / 2;
    node.parentNode.insertBefore(d, after ? node.nextSibling : node);
  });
  node.addEventListener('drop', function (e) { if (S.dragTile) { e.preventDefault(); } });
  node.addEventListener('dragend', function () {
    node.classList.remove('dragging'); var d = S.dragTile; S.dragTile = null; if (!d || d !== node || !node.parentNode) { return; }
    var keys = Array.prototype.map.call(node.parentNode.querySelectorAll('[data-db="' + block.replace(/"/g, '') + '"]'), function (x) { return x.getAttribute('data-dk'); });
    var L = dashLayout(); var old = (L.order && L.order[block]) || []; L.order = L.order || {};
    L.order[block] = keys.concat(old.filter(function (k) { return keys.indexOf(k) < 0; }));   // hidden boxes keep their place at the end
    saveUi({ dashLayout: L }); clearTimeout(S.uiTimer); var pp = S.uiPatch; S.uiPatch = {}; api('POST', 'uistate', pp);   // saved at once
  });
  return node;
}
function subChips(cc, cur, pick) {
  // sub-category buttons above a findings list: one click narrows the list to that sub-category
  var cat = ((view.dlast || {}).categories || []).filter(function (c) { return c.id === cc; })[0]; if (!cat) { return null; }
  var wrap = el('div', { class: 'toolbar' }, [el('b', { text: 'Sub-category: ' })]);
  [{ id: '', title: 'All' }].concat(cat.subs || []).forEach(function (s) { wrap.appendChild(btn(s.title, 'sm' + (s.id === cur ? ' primary' : ''), function () { pick(s.id); })); });
  return wrap;
}
function vulnDetail(kind, label, total, quiet) {
  // Vulnerabilities page: the rows behind a box, from the data already loaded (no extra read)
  var box = view.vdetail, r = view.vlast; if (!box || !r) { return; }
  view.vopen = { kind: kind, label: label, total: total };
  var cveCols = [{ k: 'cve', l: 'CVE' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'cvss', l: 'CVSS', num: true }, { k: 'exploit', l: 'Exploit available' }, { k: 'customers', l: 'Customers', num: true }, { k: 'devices', l: 'Exposed devices', num: true }, { k: 'software', l: 'Software' }, { k: 'description', l: 'Description' }];
  var devCols = [{ k: 'tenant', l: 'Customer' }, { k: 'device', l: 'Device' }, { k: 'os', l: 'OS' }, { k: 'critical', l: 'Critical CVEs', num: true }, { k: 'high', l: 'High CVEs', num: true }];
  var rows = [], cols = cveCols, key = 'cve', note = '';
  var sev = function (x, s) { return String(x.severity || '').toLowerCase() === s; };
  if (kind === 'critical') { rows = (r.cves || []).filter(function (x) { return sev(x, 'critical'); }); }
  else if (kind === 'high') { rows = (r.cves || []).filter(function (x) { return sev(x, 'high'); }); }
  else if (kind === 'exploit') { rows = (r.cves || []).filter(function (x) { return /^(yes|true|1)$/i.test(String(x.exploit)); }); }
  else if (kind === 'devCrit' || kind === 'devAny') { cols = devCols; key = 'k'; rows = (r.devices || []).filter(function (x) { return kind === 'devAny' || Number(x.critical) > 0; }).map(function (x, i) { var y = Object.assign({}, x); y.k = i; return y; }); }
  else { cols = [{ k: 'name', l: 'Customer' }, { k: 'state', l: 'Status' }, { k: 'critical', l: 'Critical CVEs', num: true }, { k: 'high', l: 'High CVEs', num: true }, { k: 'exploitable', l: 'With known exploit', num: true }, { k: 'devicesCritical', l: 'Devices with a critical CVE', num: true }, { k: 'exposedDevices', l: 'Devices with any CVE', num: true }]; key = 'tenantId'; rows = r.customers || []; }
  var n = Number(total); if (kind !== 'customers' && !isNaN(n) && rows.length < n) { note = 'Showing ' + rows.length + ' of ' + n + ': Defender sends the most important ones per customer (exploitable and highest CVSS first). The customer report lists them per customer.'; }
  box.textContent = '';
  box.appendChild(el('div', { class: 'detailhead' }, [el('h2', { text: label + ' (' + rows.length + ')' }), btn('Close', 'sm', function () { box.textContent = ''; view.vopen = null; })]));
  if (note) { box.appendChild(el('p', { class: 'muted', text: note })); }
  var t = makeTable({ key: key, max: 420, columns: cols, empty: 'Nothing to show.' }); t.set(rows); box.appendChild(t.el);
  if (!quiet) { box.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
}
function dashDetail(label, action, tid, fb) {
  var inT = function (x) { return !tid || (Array.isArray(tid) ? tid.indexOf(x) >= 0 : x === tid); };
  var box = view.ddetail; if (!box) { return; } var d = view.dlast || {};
  function show(title, tbl, extra) { box.textContent = ''; box.appendChild(el('div', { class: 'detailhead' }, [el('h2', { text: title }), btn('Close', 'sm', function () { box.textContent = ''; })])); if (extra) { box.appendChild(extra); } box.appendChild(tbl.el); box.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }
  if (action === 'customers') { view.dcust.el.scrollIntoView({ behavior: 'smooth' }); return; }
  if (action === 'alerts') { view.dalertsBox.scrollIntoView({ behavior: 'smooth' }); return; }
  if (action === 'reauth') { var rr = (d.customers || []).filter(function (c) { return c.action; }); show(label, makeTable({ key: 'tenantId', search: false, columns: [{ k: 'name', l: 'Customer' }, { k: 'session', l: 'Sign-in', render: sessionCell }, { k: 'ageMinutes', l: 'Last data', f: function (v) { return ageText(v); } }], rows: rr, empty: 'Every customer is signed in.' })); return; }
  if (action.indexOf('f:') === 0) { var fp = action.slice(2).split('|'), sev = fp[0], fcat = fp[1] || '', fsub = fp[2] || ''; var fr = (d.attention || []).filter(function (x) { return x.severity === sev && inT(x.tenantId) && (!fcat || x.cat === fcat || (fcat === 'M365' && x.cat === 'Overview')) && (!fsub || x.sub === fsub); }).map(function (x, i) { x.k = i; return x; }); show(sev + ' findings' + (fcat ? ' - ' + (fcat === 'M365' ? 'Microsoft 365' : fcat) + (fsub ? ' / ' + fsub : '') : '') + (tid && label && !Array.isArray(tid) ? ' - ' + label : ' by customer'), makeTable({ key: 'k', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'area', l: 'Area' }, { k: 'sub', l: 'Sub-category' }, { k: 'title', l: 'Finding' }, { k: 'count', l: 'Items', num: true }, { k: 'detail', l: 'Detail' }, { k: 'rec', l: 'What to do' }, { k: 'tenantId', l: 'Report', render: reportCell }], rows: fr, empty: 'None.' }), fcat ? subChips(fcat, fsub, function (s) { dashDetail(label, 'f:' + sev + '|' + fcat + '|' + s, tid, fb); }) : null); return; }
  if (action.indexOf('cat:') === 0) {
    // default for every box (also future ones): the findings of its category / sub-category, per customer, with a link to the report
    var cs = action.slice(4).split('|'), cc = cs[0], sb = cs[1] || '';
    var cf = (d.attention || []).filter(function (x) { return inT(x.tenantId) && (cc === 'Overview' || x.cat === cc || x.cat === 'Overview') && (!sb || sb === '*' || sb === 'Pinned' || x.sub === sb || x.cat === 'Overview'); }).map(function (x, i) { x.k = i; return x; });
    show(label + ' - findings in this area (' + cf.length + ')', makeTable({ key: 'k', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'area', l: 'Area' }, { k: 'sub', l: 'Sub-category' }, { k: 'title', l: 'Finding' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'count', l: 'Items', num: true }, { k: 'detail', l: 'Detail' }, { k: 'rec', l: 'What to do' }, { k: 'tenantId', l: 'Report', render: reportCell }], rows: cf, empty: 'No findings in this area - open the customer report for the full data.' }), cc === 'Overview' ? null : subChips(cc, sb === '*' || sb === 'Pinned' ? '' : sb, function (s) { dashDetail(label, 'cat:' + cc + '|' + s, tid, fb); })); return;
  }
  if (action.indexOf('drill:') === 0) {
    var dm = action.slice(6).split('|'), dsub = dm[1] || '', azd = ['azureFindings', 'azureHigh', 'azureDriftNew'].indexOf(dm[0]) >= 0;
    api('GET', 'drill?metric=' + encodeURIComponent(dm[0]) + (dsub ? '&sub=' + encodeURIComponent(dsub) : '')).then(function (r) {
      if (!r || r.ok === false) { if (fb) { dashDetail(label, fb, tid); return; } toast((r && r.error) || 'No details.', true); return; }
      var cols = [{ k: 'tenant', l: 'Customer' }].concat(r.columns || []).concat([{ k: 'tenantId', l: 'Report', render: reportCell }]);
      var rows = (r.rows || []).filter(function (x) { return inT(x.tenantId); }).map(function (x, i) { x.k = i; return x; });
      show(r.title + (dsub ? ' - ' + dsub : '') + (tid && label && !Array.isArray(tid) ? ' - ' + label : '') + ' - ' + rows.length + ' item(s)', makeTable({ key: 'k', max: 420, columns: cols, rows: rows, empty: 'Nothing found - or no assessment data yet. Run an assessment.' }), azd ? subChips('Azure', dsub, function (s) { dashDetail(label, 'drill:' + dm[0] + (s ? '|' + s : ''), tid, fb); }) : null);
    });
  }
}
var AZ_LABEL = { Connected: 'Connected', NoSubscriptions: 'None visible', NoAccess: 'No access', NotConnected: 'Not connected', Error: 'Could not check' };
function azureCell(td, r) {
  var st = r.azureStatus || '';
  if (!st) { td.appendChild(el('span', { class: 'muted', text: r.source === 'GDAP' ? 'not checked' : 'not checked yet' })); return; }
  if (st === 'Connected') { td.appendChild(el('span', { text: AZ_LABEL[st], title: r.azureMessage || '' })); return; }   // plain status text - nothing to click ('None visible' stays clickable: Re-check Azure after a role was assigned)
  var b = el('button', { class: 'btn sm', type: 'button', text: AZ_LABEL[st] || st, title: r.azureMessage || '' });
  b.onclick = function (e) { e.stopPropagation(); azureInfo(r); }; td.appendChild(b);
}
function azureInfo(r) {
  var st = r.azureStatus || '', msg = r.azureMessage || 'Azure has not been checked for this customer yet.';
  var connect = st === 'NotConnected' || st === 'NoAccess' || st === 'Error' || !st;
  modal('Azure - ' + r.name, msg, { ok: connect ? 'Connect / re-check Azure' : 'Re-check Azure', cancel: 'Close' }).then(function (ok) {
    if (!ok) { return; }
    toast('Checking Azure - if Microsoft asks, sign in in the browser window.');
    api('POST', connect ? 'azuresignin' : 'azure/check', { tenantIds: [r.tenantId] }).then(function () { return waitJobs(connect ? (r.source === 'GDAP' ? 'Azure for GDAP' : 'Azure sign-in') : 'Azure subscriptions check'); }).then(function () { return api('GET', 'state'); }).then(function (s) { S.state = s; refreshPage(); var c = (customerRows().filter(function (x) { return x.tenantId === r.tenantId; })[0]) || {}; azureInfo(c); });
  });
}
function sessionCell(td, r) {
  var sb = el('span', { class: badgeClass(r.session), text: r.session }); if (r.reauthReason) { sb.title = 'Microsoft said: ' + r.reauthReason; } td.appendChild(sb);
  if (r.action === 'reauth') { td.appendChild(btn('Re-authenticate', 'sm', function (e) { e.stopPropagation(); act('reauth', { tenantId: r.tenantId }); })); }
  else if (r.action === 'consent') { td.appendChild(btn('Grant access', 'sm', function (e) { e.stopPropagation(); act('consent', { tenantIds: [r.tenantId] }); })); }
  else if (r.action === 'partner') { td.appendChild(btn('Partner sign-in', 'sm', function (e) { e.stopPropagation(); act('partner'); })); }
  else if (r.action === 'gdap') { td.appendChild(btn('How to fix', 'sm', function (e) { e.stopPropagation(); modal('GDAP - ' + r.name, r.gdapText || 'The GDAP relationship with this customer is not active.', { ok: 'Close', noCancel: true }); })); }
  if (r.gdapText && r.action !== 'gdap') { td.appendChild(el('span', { class: 'badge b-bad', style: 'margin-left:6px', text: 'GDAP ' + (r.gdapStatus === 'none' ? 'missing' : r.gdapStatus), title: r.gdapText })); }
  if (r.gdapDaysLeft !== null && r.gdapDaysLeft !== undefined && r.gdapDaysLeft <= 30) { td.appendChild(el('span', { class: 'badge b-warn', style: 'margin-left:6px', text: r.gdapDaysLeft < 0 ? 'GDAP end date passed' : r.gdapDaysLeft === 0 ? 'GDAP ends today' : 'GDAP ends in ' + r.gdapDaysLeft + ' d', title: 'The GDAP relationship with this customer ends soon. Extend it (auto-extend) or create a new one in Partner Center (Customers > Admin relationships), then use Partner sign-in again.' })); }
  if (r.gdapMissingRoles) { td.appendChild(el('span', { class: 'badge b-warn', style: 'margin-left:6px', text: 'Missing GDAP roles', title: 'GDAP roles are what your partner account may do in this customer (set in Partner Center). They are separate from the app permissions approved in the customer.\nMissing for the assessments: ' + r.gdapMissingRoles.join(', ') + '\n' + (r.gdapRolesChecked ? 'Your account has (through its security groups): ' : 'Granted by the active relationship(s): ') + ((r.gdapRoles || []).join(', ') || 'none') + '\nAdd the roles to the GDAP relationship (Partner Center > Customers > Admin relationships > Assign roles), then use Partner sign-in again.' + (r.gdapRolesChecked ? '' : ' Not checked: whether your account is a member of the security group the roles are assigned to.') })); }
  if (r.blocked) { td.appendChild(el('span', { class: 'badge b-warn', style: 'margin-left:6px', text: 'Refused by customer', title: 'This customer refused the partner sign-in (for example MFA or Conditional Access of the customer). Background refresh pauses for 30 minutes.\nMicrosoft said: ' + r.blocked })); }
  if (r.missingPerms) { var mp = el('span', { class: 'badge b-warn', style: 'margin-left:6px', text: 'Missing permissions', title: 'Not approved yet: ' + (r.missingPerms.scopes || []).join(', ') + '\nAffected reports: ' + (r.missingPerms.sections || []).join(', ') }); td.appendChild(mp); td.appendChild(btn('Update permissions', 'sm', function (e) { e.stopPropagation(); act('perms/update', { tenantIds: [r.tenantId] }); })); }
}
function ageText(v) { if (v === null || v === undefined || v === '') { return 'never'; } if (v < 2) { return 'just now'; } if (v < 60) { return v + ' min ago'; } if (v < 1440) { return Math.round(v / 60) + ' h ago'; } return Math.round(v / 1440) + ' d ago'; }
function hot(n, cls) { return function (td, r) { var v = r[n]; if (v === null || v === undefined || v === '') { td.textContent = '-'; return; } td.appendChild(el('span', { class: (v > 0 ? cls : 'zero'), text: String(v) })); }; }
/* ---------- customer status: derived ONLY from data the console really has (never guessed) ---------- */
var CSTAT = { conn: { l: 'Connection issue', c: 'badge b-bad', r: 0 }, crit: { l: 'Critical', c: 'badge b-bad', r: 1 }, attn: { l: 'Attention required', c: 'badge b-warn', r: 2 }, none: { l: 'Not assessed', c: 'badge', r: 3 }, ok: { l: 'Healthy', c: 'badge b-ok', r: 4 } };
var CSTAT_ORDER = ['conn', 'crit', 'attn', 'none', 'ok'];
var GDAP_WAIT = ['approvalPending', 'created', 'approved', 'activating'], GDAP_ENDED = ['expired', 'terminated', 'terminationRequested', 'terminating', 'none'];
function custStatus(c) {
  var hrs = (S.state && S.state.refreshHours) || 4, conn = [], at = [];
  if (c.session && c.session !== 'Signed in' && c.session !== 'Demo') { conn.push(c.session); }
  if (c.gdapText && c.action !== 'gdap') { conn.push('GDAP ' + (c.gdapStatus === 'none' ? 'relationship missing' : c.gdapStatus)); }
  if (c.blocked) { conn.push('Sign-in refused by the customer'); }
  if (conn.length) { return { key: 'conn', why: conn }; }
  if (c.missingPerms) { at.push('Missing app permissions'); }
  if (c.gdapMissingRoles) { at.push('Missing GDAP roles'); }
  if (c.gdapDaysLeft !== null && c.gdapDaysLeft !== undefined && c.gdapDaysLeft <= 30) { at.push(c.gdapDaysLeft < 0 ? 'GDAP end date passed' : 'GDAP ends in ' + c.gdapDaysLeft + ' d'); }
  if (c.refreshError) { at.push('Last refresh failed'); }
  if (c.lastAssessed && c.ageMinutes !== null && c.ageMinutes !== undefined && c.ageMinutes > hrs * 2 * 60) { at.push('Data ' + Math.round(c.ageMinutes / 60) + ' h old'); }
  if (!c.lastAssessed) { return { key: 'none', why: ['Never assessed'].concat(at) }; }
  if (Number(c.critical) > 0) { return { key: 'crit', why: [c.critical + ' critical finding(s)'].concat(Number(c.high) > 0 ? [c.high + ' high'] : []).concat(at) }; }
  if (Number(c.high) > 0) { at.unshift(c.high + ' high finding(s)'); }
  if (at.length) { return { key: 'attn', why: at }; }
  return { key: 'ok', why: ['Connected, assessed, no critical or high findings'] };
}
function withStatus(rows) { return rows.map(function (c) { var s = custStatus(c); return Object.assign({}, c, { statusKey: s.key, statusRank: CSTAT[s.key].r, statusWhy: s.why.join('; ') }); }); }
function statusCell(td, r) { var d = CSTAT[r.statusKey] || CSTAT.none; td.appendChild(el('span', { class: d.c, text: d.l, title: r.statusWhy || '' })); if (r.statusWhy && r.statusKey !== 'ok') { td.appendChild(el('div', { class: 'muted small', text: r.statusWhy })); } }
/* GDAP onboarding buckets (Customers page panel and filters) */
var GDAP_BUCKETS = [
  ['gdap:ok', 'Connected', 'b-ok', function (c) { return (c.session === 'Signed in' || c.session === 'Demo') && GDAP_WAIT.indexOf(c.gdapStatus) < 0 && GDAP_ENDED.indexOf(c.gdapStatus) < 0 && !c.blocked; }],
  ['gdap:wait', 'Awaiting approval / activation', 'b-warn', function (c) { return GDAP_WAIT.indexOf(c.gdapStatus) >= 0; }],
  ['gdap:ended', 'Expired, terminated or missing', 'b-bad', function (c) { return GDAP_ENDED.indexOf(c.gdapStatus) >= 0; }],
  ['gdap:roles', 'Missing GDAP roles', 'b-warn', function (c) { return !!c.gdapMissingRoles; }],
  ['gdap:refused', 'Sign-in refused by customer', 'b-warn', function (c) { return !!c.blocked; }],
  ['gdap:partner', 'Partner sign-in needed', 'b-bad', function (c) { return c.session === 'Partner sign-in needed' || c.session === 'Partner re-auth needed'; }]];
function isGdapRow(c) { return c.source === 'GDAP' || !!c.gdapStatus; }
function isStaleRow(c) { var hrs = (S.state && S.state.refreshHours) || 4; return c.statusKey !== 'conn' && (!c.lastAssessed || !!c.refreshError || (c.ageMinutes !== null && c.ageMinutes !== undefined && c.ageMinutes > hrs * 2 * 60)); }
function custFilterFn(f) {
  if (!f) { return function () { return true; }; }
  if (f === 'stale') { return isStaleRow; }
  if (CSTAT[f]) { return function (c) { return c.statusKey === f; }; }
  var b = GDAP_BUCKETS.filter(function (x) { return x[0] === f; })[0]; if (b) { return function (c) { return isGdapRow(c) && b[3](c); }; }
  return function () { return true; };
}
function custFilterLabel(f) { if (CSTAT[f]) { return CSTAT[f].l; } if (f === 'stale') { return 'Not assessed or outdated'; } var b = GDAP_BUCKETS.filter(function (x) { return x[0] === f; })[0]; return b ? 'GDAP: ' + b[1] : 'All'; }
/* Dashboard 'Needs attention' strip: operational health from the real customer rows, job history and alert counter */
function drawOpsStrip() {
  var box = view.dops; if (!box) { return; }
  var all = withStatus(customerRows()), jobs = (S.state && S.state.jobs) || [], since = Date.now() - 864e5;
  var failed = jobs.filter(function (j) { var t = Date.parse(j.finished || j.started || ''); return j.finished && jobBad(j) && (isNaN(t) || t >= since); });
  var al = S.cache.alertsHigh, cnt = function (k) { return all.filter(function (c) { return c.statusKey === k; }).length; };
  var sig = JSON.stringify([all.map(function (c) { return [c.tenantId, c.statusKey, isStaleRow(c)]; }), failed.length, al]); if (view.dopsSig === sig) { return; } view.dopsSig = sig;
  box.textContent = '';
  if (!all.length) { box.appendChild(note('No customers yet - add customers on the Customers page (GDAP partner sign-in or a direct sign-in), or load the demo customers.')); return; }
  var stale = all.filter(isStaleRow).length;
  function card(label, val, sev, sub, go) {
    var n = el('div', { class: 'opscard ' + sev, role: 'button', tabindex: '0', title: sub }, [el('div', { class: 'opsv', text: String(val) }), el('div', { class: 'opsl', text: label }), el('div', { class: 'opss', text: sub })]);
    n.onclick = go; n.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } }; box.appendChild(n);
  }
  var nc = cnt('conn'), ncr = cnt('crit'), nok = cnt('ok');
  card('Connection issues', nc, nc ? 'bad' : 'ok', nc ? 'Sign-in, GDAP or approval needed - their data cannot refresh' : 'Every customer is connected', function () { setCustFilter('conn'); });
  card('Customers with critical findings', ncr, ncr ? 'bad' : 'ok', ncr ? 'Open the list, then the report of each customer' : 'No critical findings in the assessed customers', function () { setCustFilter('crit'); });
  card('Not assessed or outdated', stale, stale ? 'warn' : 'ok', stale ? 'Never assessed, last refresh failed, or data older than ' + (2 * ((S.state && S.state.refreshHours) || 4)) + ' h' : 'All data is current', function () { setCustFilter('stale'); });
  card('High and critical alerts', al === null || al === undefined ? 'n/a' : al, al === null || al === undefined ? 'na' : (al ? 'bad' : 'ok'), al === null || al === undefined ? 'Not available yet - alerts are read from signed-in customers' : (al ? 'Open Defender alerts across customers' : 'No open high or critical alerts'), function () { location.hash = '#alerts'; });
  card('Failed or partly failed operations (24 h)', failed.length, failed.length ? 'warn' : 'ok', failed.length ? failed.slice(0, 3).map(function (j) { return j.name; }).join(', ') + (failed.length > 3 ? '...' : '') : 'Nothing failed since this console started', function () { location.hash = '#settings'; });
  card('Healthy customers', nok + ' / ' + all.length, nok === all.length ? 'ok' : 'info', 'Connected, assessed, no critical or high findings', function () { setCustFilter('ok'); });
}
function setCustFilter(f) { saveUi({ custFilter: f || '' }); S.cache.custSig = null; if (S.page !== 'customers') { location.hash = '#customers'; } else { refreshPage(); } }
function drawCustChips(all, cf) {
  var box = view.custChips; if (!box) { return; } box.textContent = '';
  if (!all.length) { return; }
  var cnt = {}; all.forEach(function (c) { cnt[c.statusKey] = (cnt[c.statusKey] || 0) + 1; });
  function chip(key, label, n, cls) { var b = el('button', { type: 'button', class: 'fchip' + (cf === key ? ' on' : '') + (cls ? ' ' + cls : ''), 'aria-pressed': cf === key ? 'true' : 'false', onclick: function () { setCustFilter(cf === key ? '' : key); } }, [el('span', { text: label }), el('b', { text: String(n) })]); box.appendChild(b); }
  chip('', 'All customers', all.length, '');
  CSTAT_ORDER.forEach(function (k) { chip(k, CSTAT[k].l, cnt[k] || 0, 'fc-' + k); });
  if (cf && !CSTAT[cf]) { chip(cf, custFilterLabel(cf), all.filter(custFilterFn(cf)).length, 'fc-gdap'); }
}
function drawGdapPanel(all, cf) {
  var box = view.gdapBox; if (!box) { return; } box.textContent = '';
  var g = all.filter(isGdapRow); if (!g.length) { return; }
  var card = el('div', { class: 'card gdapcard' });
  var ok = g.filter(GDAP_BUCKETS[0][3]).length;
  var appBtn = btn('Approve ALSecuro app in GDAP customers', 'sm', function () { act('gdap/consent', {}); }); appBtn.style.display = 'none';   // shown only when the own ALSecuro apps are switched on
  card.appendChild(el('div', { class: 'gdaphead' }, [el('h2', { text: 'GDAP onboarding' }), el('span', { class: 'muted', text: ok + ' of ' + g.length + ' GDAP customer(s) fully connected' }), el('span', { class: 'spacer' }), btn('Partner sign-in again', 'sm primary', function () { act('partner'); }), btn('Refresh GDAP customers', 'sm', function () { act('gdap/sync', {}); }), btn('Check GDAP access', 'sm', function () { act('gdap/check', {}).then(function () { setTimeout(loadAcc, 8000); }); }), appBtn]));
  var grid = el('div', { class: 'gdapgrid' });
  GDAP_BUCKETS.forEach(function (b) {
    var n = g.filter(b[3]).length; if (!n && b[0] !== 'gdap:ok') { return; }
    grid.appendChild(el('button', { type: 'button', class: 'gdapstat' + (cf === b[0] ? ' on' : ''), title: 'Show only these customers', onclick: function () { setCustFilter(cf === b[0] ? '' : b[0]); } }, [el('b', { class: 'badge ' + b[2], text: String(n) }), el('span', { text: b[1] })]));
  });
  card.appendChild(grid);
  var steps = el('ol', { class: 'gdapsteps' });
  [['Relationship', 'In Partner Center (Customers > Admin relationships) create a GDAP relationship with at least Global Reader and Security Reader, and have a Global Administrator of the customer approve it.'],
   ['Partner sign-in', 'Press Partner sign-in: ALSecuro imports every customer and reads each relationship (active, awaiting approval, expired) and its roles.'],
   ['Access', 'Your partner sign-in uses Microsoft Graph Command Line Tools, like a direct customer sign-in: Microsoft asks once in YOUR tenant to approve the read permissions, and each GDAP customer is then read through your GDAP roles. A customer whose tenant has never approved Microsoft Graph Command Line Tools shows "Needs approval": Grant access approves it once, which adds that Microsoft enterprise application to the customer tenant (your GDAP role must allow it - Cloud Application Administrator or higher). Changes (Enable changes) ask again each time; that sign-in is not remembered, but it uses the same Microsoft client as reading.'],

   ['Stays connected', 'Every day ALSecuro refreshes the GDAP customer list (new customers, ended relationships, roles) and keeps the partner sign-in alive. Check GDAP access shows per customer which roles YOUR user really has (through the GDAP security groups) and whether Microsoft 365, Exchange / Purview and Azure answer.']].forEach(function (x, i) { steps.appendChild(el('li', {}, [el('b', { text: (i + 1) + '. ' + x[0] + ': ' }), document.createTextNode(x[1])])); });
  var det = el('details', { class: 'gdapdet' }, [el('summary', { text: 'How GDAP onboarding works' }), steps]);
  card.appendChild(det);
  // like CIPP's tenant access check: per GDAP customer the app approval, YOUR effective roles and what answers (read only, no tokens)
  var accBox = el('div', { class: 'tw' });
  var auto = check('Approve the ALSecuro app automatically in new GDAP customers and renew it when permissions change (read permissions, through Partner Center)', true);
  auto.input.onchange = function () { var want = auto.input.checked; act('gdap/autoconsent', { enabled: want }).then(function (x) { if (!x || x.ok === false) { auto.input.checked = !want; } }); };
  var accDet = el('details', { class: 'gdapdet' }, [el('summary', { text: 'GDAP access check (per customer)' }), auto.el, accBox]);
  var loadAcc = function () {
    api('GET', 'gdap/access').then(function (q) {
      if (!q || q.ok === false) { return; } auto.input.checked = !!q.autoConsent; accBox.textContent = '';
      // the ALSecuro app approval exists only when the own ALSecuro apps are switched on; normally GDAP signs in with Microsoft Graph Command Line Tools
      auto.el.style.display = q.appReady ? '' : 'none'; appBtn.style.display = q.appReady ? '' : 'none';
      if (q.appReady && steps.children[2]) { steps.children[2].lastChild.nodeValue = 'The ALSecuro apps for GDAP are switched on (Settings): your partner sign-in uses the ALSecuro read app, which has read permissions only. It is approved in each GDAP customer through Partner Center (automatically, or with Approve ALSecuro app in GDAP customers); your GDAP role must allow it - Cloud Application Administrator or higher. Changes (Enable changes) sign in to the separate ALSecuro write app, which is approved only in the customers you choose in Settings; that sign-in is not remembered.'; }
      var rows = q.rows || []; if (!rows.length) { return; }
      var t = el('table', {}); t.appendChild(el('tr', {}, ['Customer', 'Relationship'].concat(q.appReady ? ['ALSecuro app'] : []).concat(['Your roles', 'Missing for read', 'Microsoft 365', 'Exchange / Purview', 'Azure', 'Checked']).map(function (h) { return el('th', { text: h }); })));
      var cell = function (v) { var ok = /^OK|^Approved|^Active/.test(v || ''); return el('td', {}, [v ? el('span', { class: ok ? 'badge b-ok' : 'badge b-warn', text: ok ? (v.length > 40 ? v.slice(0, 40) + '...' : v) : 'Attention' }) : el('span', { class: 'muted', text: '-' }), v && !ok ? el('div', { class: 'muted', text: v }) : null]); };
      rows.forEach(function (x) { t.appendChild(el('tr', {}, [el('td', { text: x.customer }), cell(x.relationship), q.appReady ? cell(x.app) : null, el('td', { text: x.roles || (x.checked ? 'none' : '') }), el('td', { text: x.missing || (x.checked ? '-' : '') }), cell(x.m365), cell(x.exchange), cell(x.azure), el('td', { class: 'muted', text: x.checked ? new Date(x.checked).toLocaleString() + (x.note ? ' - ' + x.note : '') : 'not checked yet' })])); });
      accBox.appendChild(t);
    });
  };
  accDet.addEventListener('toggle', function () { view.gdapAccOpen = accDet.open; if (accDet.open) { loadAcc(); } });
  if (view.gdapAccOpen) { accDet.open = true; }   // the panel is redrawn when the customer list refreshes: stay open (the toggle event loads the table)
  card.appendChild(accDet);
  box.appendChild(card);
}
var CUSTCOLS = [{ k: 'name', l: 'Customer' }, { k: 'statusRank', l: 'Status', render: statusCell }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }, { k: 'session', l: 'Sign-in', render: sessionCell }, { k: 'plan', l: 'Licence plan' }, { k: 'azureStatus', l: 'Azure', render: azureCell }, { k: 'lastAssessed', l: 'Last assessed', render: lastAssessedCell }, { k: 'critical', l: 'Critical', num: true }, { k: 'high', l: 'High', num: true }, { k: 'tenantId', l: 'Report', render: reportCell }];
var DASHCOLS = [{ k: 'name', l: 'Customer' }, { k: 'secureScore', go: function (r) { openReport(r.tenantId, 'SecureScore'); }, l: 'Secure Score %', num: true, render: function (td, r) { var v = r.secureScore; if (v === null || v === undefined) { td.textContent = '-'; return; } td.appendChild(el('span', { class: 'score ' + (v >= 70 ? 'ok' : v >= 50 ? 'warn' : 'bad'), text: String(Math.round(v)) })); } }, { k: 'score', go: function (r) { openReport(r.tenantId); }, l: 'Findings score (100 = no findings)', t: 'score' }, { k: 'critical', go: function (r) { dashDetail(r.name, 'f:Critical', r.tenantId); }, l: 'Critical', num: true, render: hot('critical', 'hotc') }, { k: 'high', go: function (r) { dashDetail(r.name, 'f:High', r.tenantId); }, l: 'High', num: true, render: hot('high', 'hoth') }, { k: 'alertsHigh', go: function (r) { location.hash = '#alerts'; }, l: 'High alerts', num: true, render: hot('alertsHigh', 'hotc') }, { k: 'vulnCritical', go: function (r) { dashDetail(r.name, 'drill:vulnCritical', r.tenantId); }, l: 'Critical CVEs', num: true, render: hot('vulnCritical', 'hotc') }, { k: 'vulnHigh', go: function (r) { dashDetail(r.name, 'drill:vulnHigh', r.tenantId); }, l: 'High CVEs', num: true, render: hot('vulnHigh', 'hoth') }, { k: 'globalAdmins', go: function (r) { dashDetail(r.name, 'drill:globalAdmins', r.tenantId); }, l: 'Global admins (active)', num: true, render: hot('globalAdmins', 'hoth') }, { k: 'gaEligible', go: function (r) { dashDetail(r.name, 'drill:gaEligible', r.tenantId); }, l: 'Global admins (eligible, PIM)', num: true }, { k: 'adminNoPhish', go: function (r) { dashDetail(r.name, 'drill:adminNoPhish', r.tenantId); }, l: 'Admins w/o phishing-resistant MFA', num: true, render: hot('adminNoPhish', 'hotc') }, { k: 'permPriv', go: function (r) { dashDetail(r.name, 'drill:permPriv', r.tenantId); }, l: 'Permanent privileged roles', num: true, render: hot('permPriv', 'hoth') }, { k: 'criticalApps', go: function (r) { dashDetail(r.name, 'drill:criticalApps', r.tenantId); }, l: 'Apps with critical permissions', num: true, render: hot('criticalApps', 'hotc') }, { k: 'appsOwners', go: function (r) { openReport(r.tenantId, 'EnterpriseApps'); }, l: 'Apps with owners', num: true }, { k: 'drift', go: function (r) { dashDetail(r.name, 'drill:tsDrift', r.tenantId); }, l: 'Tenant settings off baseline', num: true }, { k: 'tsHigh', go: function (r) { dashDetail(r.name, 'drill:tsHigh', r.tenantId); }, l: 'High-risk settings', num: true, render: hot('tsHigh', 'hotc') }, { k: 'mfaPct', go: function (r) { openReport(r.tenantId, 'AuthMethods'); }, l: 'MFA %', num: true }, { k: 'azure', go: function (r) { dashDetail(r.name, 'drill:azureFindings', r.tenantId); }, l: 'Azure' }, { k: 'ageMinutes', l: 'Updated', f: function (v) { return ageText(v); } }, { k: 'plan', l: 'Licence plan' }, { k: 'tenantId', l: 'Report', render: reportCell }];

/* ---------- Alerts: Defender-style filters ---------- */
var ALERT_FACETS = [['tenant', 'Customer'], ['status', 'Status'], ['severity', 'Severity'], ['source', 'Service source'], ['detectionSource', 'Detection source'], ['category', 'Category'], ['classification', 'Classification'], ['determination', 'Determination'], ['assignedTo', 'Assigned to'], ['tags', 'Tags']];
var ALERT_RANGES = [['24h', 'Last 24 hours', 24], ['7d', 'Last 7 days', 168], ['30d', 'Last 30 days', 720]];
function alertPretty(key, v) {
  v = String(v === null || v === undefined ? '' : v);
  if (key === 'status') { return { 'new': 'New', 'inProgress': 'In progress', 'resolved': 'Resolved' }[v] || v; }
  if (key === 'source' || key === 'detectionSource') { if (!v) { return '(unknown)'; } var m = { microsoftDefenderForEndpoint: 'Microsoft Defender for Endpoint', microsoftDefenderForOffice365: 'Microsoft Defender for Office 365', microsoftDefenderForIdentity: 'Microsoft Defender for Identity', microsoftDefenderForCloudApps: 'Microsoft Defender for Cloud Apps', microsoftAppGovernance: 'App governance', azureAdIdentityProtection: 'Microsoft Entra ID Protection', microsoft365Defender: 'Microsoft Defender XDR', microsoftDataLossPrevention: 'Microsoft Data Loss Prevention', microsoftInsiderRiskManagement: 'Insider Risk Management', antivirus: 'Antivirus', customDetection: 'Custom detection', identityProtection: 'Identity Protection', manual: 'Manual', customTi: 'Custom TI (indicators)', appGovernancePolicy: 'App governance policy', appGovernanceDetection: 'App governance detection', microsoftSentinel: 'Microsoft Sentinel', microsoftDefenderForCloud: 'Microsoft Defender for Cloud', microsoftThreatIntelligence: 'Microsoft Threat Intelligence', microsoftDefenderThreatIntelligenceAnalytics: 'Defender Threat Intelligence analytics', nrtAlerts: 'Sentinel near-real-time rule', scheduledAlerts: 'Sentinel scheduled rule', builtInMl: 'Built-in machine learning', automatedInvestigation: 'Automated investigation', cloudAppSecurity: 'Microsoft Defender for Cloud Apps', smartScreen: 'SmartScreen', microsoftTrustedSecurityPartners: 'Microsoft trusted security partners', unknownFutureValue: '(newer source - refreshed at the next alert read)', unknown: '(unknown)' }; return m[v] || v.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, function (c) { return c.toUpperCase(); }); }
  if (key === 'severity') { return v ? v.charAt(0).toUpperCase() + v.slice(1) : '(unknown)'; }
  if (key === 'assignedTo') { return v || '(unassigned)'; }
  // empty / 'unknown' = nobody has classified the alert in Defender yet (by design - set by an analyst when resolving)
  if (key === 'classification' || key === 'determination') { return v && v !== 'unknown' && v !== 'unknownFutureValue' ? v.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, function (c) { return c.toUpperCase(); }) : (key === 'classification' ? '(not classified yet)' : '(no determination yet)'); }
  if (key === 'category') { return v ? v.replace(/([a-z])([A-Z])/g, '$1 $2') : '(none)'; }
  if (key === 'tags') { return v; }
  return v || '(none)';
}
function alertVals(r, key) { if (key === 'tags') { var t = String(r.tags || '').split(/,\s*/).filter(Boolean); return t.length ? t : ['(no tags)']; } return [alertPretty(key, r[key])]; }
function alertMatches(r, A, skipKey, universe) {
  for (var i = 0; i < ALERT_FACETS.length; i++) {
    var k = ALERT_FACETS[i][0]; if (k === skipKey) { continue; }
    var sel = A.f[k] || [];
    if (sel.length) {
      var u = universe && universe[k];
      if (u && u.length && u.every(function (v) { return sel.indexOf(v) >= 0; })) { continue; }
      var vs = alertVals(r, k);
      if (!vs.some(function (v) { return sel.indexOf(v) >= 0; })) { return false; }
    }
  }
  var rg = ALERT_RANGES.filter(function (x) { return x[0] === A.range; })[0]; if (rg && Number(r.ageHours) > rg[2]) { return false; }
  if (A.q) { var hay = (r.title + ' ' + r.incidentId + ' ' + r.threat + ' ' + r.mitre + ' ' + r.assets + ' ' + r.tenant).toLowerCase(); if (hay.indexOf(A.q.toLowerCase()) < 0) { return false; } }
  if (A.asset && String(r.assets || '').toLowerCase().indexOf(A.asset.toLowerCase()) < 0) { return false; }
  if (A.incident && String(r.incidentId || '') !== A.incident) { return false; }
  return true;
}
function captureFacetOpen(container) {
  if (!container) { return null; }
  var openD = container.querySelector('details.facet[open]');
  if (!openD) { return null; }
  var fkey = openD.getAttribute('data-fkey') || '';
  if (!fkey) { return null; }
  var inp = openD.querySelector('.facet-search');
  var act = document.activeElement;
  var focusOpt = (act && openD.contains(act)) ? (act.getAttribute('data-opt') || (act.classList.contains('facet-search') ? '@search' : '')) : '';
  return { key: fkey, q: inp ? inp.value : '', focusOpt: focusOpt, selStart: (inp && act === inp && inp.selectionStart !== null) ? inp.selectionStart : null };
}
function restoreFacetOpen(container, st) {
  if (!container || !st || !st.key) { return; }
  var d = container.querySelector('details.facet[data-fkey="' + String(st.key).replace(/"/g, '') + '"]');
  if (!d) { return; }
  d.open = true;
  var inp = d.querySelector('.facet-search');
  if (inp && st.q) {
    inp.value = st.q;
    inp.dispatchEvent(new Event('input'));
  }
  if (st.focusOpt === '@search' && inp) {
    try { inp.focus(); if (st.selStart !== null) { inp.setSelectionRange(st.selStart, st.selStart); } } catch (e) { }
  } else if (st.focusOpt) {
    var tgt = d.querySelector('[data-opt="' + String(st.focusOpt).replace(/"/g, '\\"') + '"]');
    if (tgt) { try { tgt.focus(); } catch (e) { } }
  }
}
function facetPicker(label, values, selected, onChange, allLabel, opts) {
  opts = opts || {};
  var sel = Array.isArray(selected) ? selected.slice() : [];
  var vals = Object.assign({}, values || {});
  var names = Object.keys(vals);
  sel.forEach(function (x) { if (x !== '*' && names.indexOf(x) < 0) { names.push(x); vals[x] = 0; } });
  // Sort by count descending, then name ascending
  names.sort(function (a, b) { return ((vals[b] || 0) - (vals[a] || 0)) || a.localeCompare(b); });

  var allFlag = !!opts.allSelected || sel.indexOf('*') >= 0;
  var effectiveSel = allFlag ? names.slice() : sel.filter(function (x) { return x !== '*'; });
  var allExplicit = names.length > 0 && names.every(function (n) { return effectiveSel.indexOf(n) >= 0; });
  var isAll = allFlag || allExplicit;
  var isFiltered = effectiveSel.length > 0 && !isAll;

  var fkey = opts.key || label.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  var d = el('details', { class: 'facet' + (isFiltered ? ' active' : ''), 'data-fkey': fkey });
  var sumText = allLabel
    ? (label + ': ' + (isFiltered ? effectiveSel.length + ' selected' : 'All'))
    : (label + (isFiltered ? ' (' + effectiveSel.length + ')' : ''));
  var sumEl = el('summary', { text: sumText });
  d.appendChild(sumEl);

  var list = el('div', { class: 'facetlist', role: 'group', 'aria-label': label + ' options' });
  var qInp = null;
  if (names.length > 3 || opts.showSearch) {
    qInp = el('input', { type: 'text', class: 'facet-search', placeholder: 'Search ' + label.toLowerCase() + '...', 'aria-label': 'Search ' + label, 'data-opt': '@search', style: 'width:100%;margin-bottom:6px' });
    list.appendChild(qInp);
  }

  // Select All (tri-state checkbox + Clear) directly below the search box
  var selAllCb = el('input', { type: 'checkbox', class: 'facet-selall', 'data-opt': '@selectall' });
  var selAllLbl = el('span', { class: 'facet-selall-lbl', text: 'Select All' });
  var clearBtn = el('button', { type: 'button', class: 'facet-clear', 'data-opt': '@clear', text: 'Clear' });
  clearBtn.disabled = effectiveSel.length === 0;
  if (names.length > 0) {
    var selBar = el('div', { class: 'facetsel' }, [
      el('label', { class: 'facetopt facetsel-all' }, [selAllCb, selAllLbl]),
      clearBtn
    ]);
    list.appendChild(selBar);
  }

  var optRows = [];
  var itemsWrap = el('div', { class: 'facetitems' });
  names.forEach(function (n) {
    var isZero = (vals[n] || 0) === 0;
    var cb = el('input', { type: 'checkbox', 'data-opt': 'opt:' + n });
    cb.checked = effectiveSel.indexOf(n) >= 0;
    cb.onchange = function () {
      var next = effectiveSel.slice();
      var idx = next.indexOf(n);
      if (cb.checked && idx < 0) { next.push(n); }
      if (!cb.checked && idx >= 0) { next.splice(idx, 1); }
      var nowAll = names.length > 0 && names.every(function (k) { return next.indexOf(k) >= 0; });
      onChange(next, { allSelected: nowAll });
    };
    var rowLbl = el('label', { class: 'facetopt' + (isZero ? ' facetopt-zero' : '') }, [
      cb,
      el('span', { text: n }),
      el('span', { class: 'muted facet-cnt', text: String(vals[n]) })
    ]);
    optRows.push({ name: n, el: rowLbl, cb: cb });
    itemsWrap.appendChild(rowLbl);
  });
  var emptySearch = el('div', { class: 'muted facet-empty', style: 'display:none', text: 'No matching options' });
  itemsWrap.appendChild(emptySearch);
  if (!names.length) { itemsWrap.appendChild(el('div', { class: 'muted', text: 'No values' })); }
  list.appendChild(itemsWrap);

  function visibleNames() {
    var q = qInp ? qInp.value.trim().toLowerCase() : '';
    return optRows.filter(function (o) { return !q || o.name.toLowerCase().indexOf(q) >= 0; }).map(function (o) { return o.name; });
  }

  function syncSelectAll() {
    var q = qInp ? qInp.value.trim().toLowerCase() : '';
    var vis = visibleNames();
    var visChecked = vis.filter(function (n) { return effectiveSel.indexOf(n) >= 0; }).length;
    if (q) {
      selAllLbl.textContent = 'Select all ' + vis.length + ' result' + (vis.length === 1 ? '' : 's');
    } else {
      selAllLbl.textContent = 'Select All';
    }
    selAllCb.disabled = vis.length === 0;
    if (vis.length > 0 && visChecked === vis.length) {
      selAllCb.checked = true;
      selAllCb.indeterminate = false;
      selAllCb.setAttribute('aria-checked', 'true');
    } else if (visChecked === 0) {
      selAllCb.checked = false;
      selAllCb.indeterminate = false;
      selAllCb.setAttribute('aria-checked', 'false');
    } else {
      selAllCb.checked = false;
      selAllCb.indeterminate = true;
      selAllCb.setAttribute('aria-checked', 'mixed');
    }
    emptySearch.style.display = (names.length > 0 && vis.length === 0) ? '' : 'none';
  }

  if (qInp) {
    qInp.oninput = function () {
      var q = qInp.value.trim().toLowerCase();
      optRows.forEach(function (o) { o.el.style.display = (!q || o.name.toLowerCase().indexOf(q) >= 0) ? '' : 'none'; });
      syncSelectAll();
    };
  }

  selAllCb.onchange = function () {
    var q = qInp ? qInp.value.trim().toLowerCase() : '';
    var vis = visibleNames();
    var visChecked = vis.filter(function (n) { return effectiveSel.indexOf(n) >= 0; }).length;
    var next;
    if (vis.length > 0 && visChecked === vis.length) {
      next = effectiveSel.filter(function (x) { return vis.indexOf(x) < 0; });
    } else {
      next = effectiveSel.slice();
      vis.forEach(function (n) { if (next.indexOf(n) < 0) { next.push(n); } });
    }
    var nowAll = !q && names.length > 0 && names.every(function (k) { return next.indexOf(k) >= 0; });
    onChange(next, { allSelected: nowAll });
  };

  clearBtn.onclick = function (e) {
    e.preventDefault();
    onChange([], { allSelected: false });
  };

  // Keyboard accessibility: Esc closes dropdown and returns focus to summary; ArrowUp/Down move inside list
  d.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && d.open) {
      e.preventDefault();
      e.stopPropagation();
      d.open = false;
      try { sumEl.focus(); } catch (err) { }
      return;
    }
    if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && d.open && list.contains(document.activeElement)) {
      var focusables = Array.prototype.filter.call(list.querySelectorAll('input, button'), function (node) {
        return !node.disabled && node.offsetParent !== null;
      });
      var idx = focusables.indexOf(document.activeElement);
      if (idx >= 0 && focusables.length) {
        e.preventDefault();
        var nextIdx = e.key === 'ArrowDown' ? (idx + 1) % focusables.length : (idx - 1 + focusables.length) % focusables.length;
        focusables[nextIdx].focus();
      }
    }
  });

  syncSelectAll();
  d.appendChild(list);
  return d;
}
document.addEventListener('click', function (e) { Array.prototype.forEach.call(document.querySelectorAll('details.facet[open]'), function (d) { if (!d.contains(e.target)) { d.removeAttribute('open'); } }); });
function alertState() { var s = S.ui.alertFilters; if (!s || typeof s !== 'object') { s = { f: {}, range: '30d', q: '', asset: '', incident: '' }; } s.f = s.f || {}; return s; }
function drawAlertFilters() {
  var A = view.AF, rows = view.alertRows || []; var bar = view.afBar;
  var openSt = captureFacetOpen(bar);
  bar.textContent = '';
  function change() { saveUi({ alertFilters: A }); drawAlertFilters(); }
  var line = el('div', { class: 'facets' });
  var univ = {};
  ALERT_FACETS.forEach(function (fc) { var k = fc[0], u = {}; rows.forEach(function (r) { alertVals(r, k).forEach(function (v) { u[v] = 1; }); }); univ[k] = Object.keys(u); });
  ALERT_FACETS.forEach(function (fc) {
    var k = fc[0], counts = {};
    rows.forEach(function (r) { if (alertMatches(r, A, k, univ)) { alertVals(r, k).forEach(function (v) { counts[v] = (counts[v] || 0) + 1; }); } });
    line.appendChild(facetPicker(fc[1], counts, A.f[k] || [], function (s) { A.f[k] = s; change(); }, null, { key: 'alert-' + k }));
  });
  var rg = el('select', {}, ALERT_RANGES.map(function (x) { return el('option', { value: x[0], text: x[1] }); })); rg.value = A.range || '30d'; rg.onchange = function () { A.range = rg.value; change(); }; line.appendChild(rg);
  bar.appendChild(line);
  var line2 = el('div', { class: 'facets' }); var q = el('input', { type: 'text', placeholder: 'Search title, threat, MITRE, customer...', value: A.q || '', style: 'min-width:260px' }); q.onchange = function () { A.q = q.value.trim(); change(); };
  var as = el('input', { type: 'text', placeholder: 'Impacted asset (device / user / IP)', value: A.asset || '' }); as.onchange = function () { A.asset = as.value.trim(); change(); };
  var inc = el('input', { type: 'text', placeholder: 'Incident ID', value: A.incident || '', style: 'width:120px' }); inc.onchange = function () { A.incident = inc.value.trim(); change(); };
  line2.appendChild(q); line2.appendChild(as); line2.appendChild(inc); bar.appendChild(line2);
  var chips = el('div', { class: 'chips' }); var any = false;
  ALERT_FACETS.forEach(function (fc) {
    var k = fc[0], sel = A.f[k] || [], u = univ[k] || [];
    if (sel.length && u.length && u.every(function (v) { return sel.indexOf(v) >= 0; })) { return; }
    sel.forEach(function (v) { any = true; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode(fc[1] + ': ' + v + ' '), el('b', { text: '×', onclick: function () { A.f[k] = A.f[k].filter(function (x) { return x !== v; }); change(); } })])); });
  });
  [['q', 'Search'], ['asset', 'Asset'], ['incident', 'Incident']].forEach(function (x) { if (A[x[0]]) { any = true; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode(x[1] + ': ' + A[x[0]] + ' '), el('b', { text: '×', onclick: function () { A[x[0]] = ''; change(); } })])); } });
  if (any || A.range !== '30d') { chips.appendChild(btn('Clear all filters', 'sm', function () { view.AF = { f: {}, range: '30d', q: '', asset: '', incident: '' }; saveUi({ alertFilters: view.AF }); drawAlertFilters(); })); bar.appendChild(chips); }
  var shown = rows.filter(function (r) { return alertMatches(r, A, null, univ); });
  view.asum.textContent = shown.length + ' of ' + rows.length + ' alert(s) shown - ' + shown.filter(function (r) { return r.open; }).length + ' open, ' + shown.filter(function (r) { return r.open && /^(high|critical)$/i.test(r.severity); }).length + ' high severity, across ' + Object.keys(shown.reduce(function (m, r) { m[r.tenant] = 1; return m; }, {})).length + ' customer(s). ' + ((S.state && S.state.alertsText) || '');
  view.alerts.set(shown.map(function (x, i) { x.k = i; return x; })); view.alertShown = shown;
  restoreFacetOpen(bar, openSt); alertPresetMark(A);
}
var ALERT_PRESET_BTNS = {};
function alertPresetBtn(name, label) { var b = btn(label, 'sm', function () { alertPreset(name); }); b.setAttribute('aria-pressed', 'false'); ALERT_PRESET_BTNS[name] = b; return b; }
function alertPresetActive(A) {
  // which quick filter the current filters equal exactly (none when the admin changed anything else)
  function same(x, y) { x = (x || []).slice().sort().join('|'); y = (y || []).slice().sort().join('|'); return x === y; }
  var ks = ['status', 'severity', 'assignedTo'], other = ks.some(function (k) { return false; });
  function is(st, sev, as, range) { return same(A.f.status, st) && same(A.f.severity, sev) && same(A.f.assignedTo, as) && (A.range || '30d') === range && !A.q && !A.asset && !A.incident && Object.keys(A.f).every(function (k) { return ks.indexOf(k) >= 0 || !(A.f[k] || []).length; }); }
  if (is(['New', 'In progress'], [], [], '30d')) { return 'open'; }
  if (is(['New', 'In progress'], ['High', 'Critical'], [], '30d')) { return 'high'; }
  if (is(['New', 'In progress'], [], ['(unassigned)'], '30d')) { return 'unassigned'; }
  if (is([], [], [], '24h')) { return 'new24'; }
  if (is([], [], [], '30d')) { return 'all'; }
  return '';
}
function alertPresetMark(A) { var a = alertPresetActive(A); Object.keys(ALERT_PRESET_BTNS).forEach(function (k) { var b = ALERT_PRESET_BTNS[k], on = k === a; b.classList.toggle('on', on); b.setAttribute('aria-pressed', on ? 'true' : 'false'); }); }
function alertPreset(name) {
  var A = { f: {}, range: '30d', q: '', asset: '', incident: '' };
  if (name === 'open') { A.f.status = ['New', 'In progress']; } else if (name === 'high') { A.f.status = ['New', 'In progress']; A.f.severity = ['High', 'Critical']; } else if (name === 'unassigned') { A.f.status = ['New', 'In progress']; A.f.assignedTo = ['(unassigned)']; } else if (name === 'new24') { A.range = '24h'; }
  view.AF = A; saveUi({ alertFilters: A }); drawAlertFilters();
}
function exportAlertsCsv() {
  var cols = [['tenant', 'Customer'], ['severity', 'Severity'], ['status', 'Status'], ['title', 'Alert'], ['source', 'Service source'], ['detectionSource', 'Detection source'], ['category', 'Category'], ['created', 'Created'], ['assignedTo', 'Assigned to'], ['classification', 'Classification'], ['determination', 'Determination'], ['threat', 'Threat'], ['mitre', 'MITRE'], ['tags', 'Tags'], ['assets', 'Impacted assets'], ['incidentId', 'Incident'], ['link', 'Link']];
  function esc(v) { v = v === null || v === undefined ? '' : String(v); if (/^[=+\-@\t\r]/.test(v)) { v = "'" + v; } return '"' + v.replace(/"/g, '""') + '"'; }
  var lines = [cols.map(function (c) { return esc(c[1]); }).join(',')]; (view.alertShown || []).forEach(function (r) { lines.push(cols.map(function (c) { return esc(r[c[0]]); }).join(',')); });
  var a = el('a', { href: URL.createObjectURL(new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv' })), download: 'alerts.csv' }); document.body.appendChild(a); a.click(); a.remove();
}

/* ---------- Security Incidents (Defender XDR, read-only) ---------- */
var INC_FACETS = [['tenant', 'Customer'], ['severity', 'Severity'], ['status', 'Status'], ['assignedTo', 'Assigned to']];
function incPretty(k, v) {
  v = String(v === null || v === undefined ? '' : v);
  if (k === 'status') { return { active: 'New', inProgress: 'In progress', resolved: 'Resolved', redirected: 'Resolved' }[v] || v || '(unknown)'; }
  return alertPretty(k, v);
}
function incClass(r) { var c = alertPretty('classification', r.classification), d = r.determination && r.determination !== 'unknown' ? alertPretty('determination', r.determination) : ''; return d ? c + ' / ' + d : c; }
function incState() { var s = S.ui.incFilters; if (!s || typeof s !== 'object') { s = { f: {}, range: 'all', q: '' }; } s.f = s.f || {}; return s; }
function incMatches(r, A, skip) {
  for (var i = 0; i < INC_FACETS.length; i++) { var k = INC_FACETS[i][0]; if (k === skip) { continue; } var sel = A.f[k] || []; if (sel.length && sel.indexOf(incPretty(k, r[k])) < 0) { return false; } }
  var rg = ALERT_RANGES.filter(function (x) { return x[0] === A.range; })[0]; if (rg && Number(r.ageHours) > rg[2]) { return false; }
  if (A.q && (r.name + ' ' + r.id + ' ' + r.tenant + ' ' + r.tags + ' ' + r.assets).toLowerCase().indexOf(A.q.toLowerCase()) < 0) { return false; }
  return true;
}
function incDetail(r) {
  var old = $('#incpanel'); if (old) { old.remove(); }
  function row(l, v) { return el('div', { class: 'incrow' }, [el('b', { text: l }), el('span', { text: v || '-' })]); }
  var kids = [el('div', { class: 'inchead' }, [el('h2', { text: r.name || 'Incident ' + r.id }), btn('Close', 'sm', function () { p.remove(); })]),
    row('Customer', r.tenant), row('Severity', incPretty('severity', r.severity)), row('Status', incPretty('status', r.status)), row('Classification', incClass(r)), row('Assigned to', alertPretty('assignedTo', r.assignedTo)),
    row('Created', r.created), row('Last updated', r.updated), row('Tags', r.tags), row('Affected devices / users / mailboxes', r.assets), row('Categories', r.categories), row('MITRE techniques', r.mitre)];
  if (r.link) { kids.push(el('p', {}, [el('a', { href: r.link, target: '_blank', rel: 'noopener noreferrer', text: 'Open in the Defender portal' })])); }
  kids.push(el('h3', { text: 'Related alerts (' + (r.alertCount || 0) + ')' }));
  var al = r.alerts || []; if (!al.length) { kids.push(el('p', { class: 'muted', text: 'No alerts in the current alert list for this incident.' })); }
  al.forEach(function (a) { kids.push(el('div', { class: 'incrow' }, [el('span', { text: alertPretty('severity', a.severity) + ' - ' + a.title }), a.link ? el('a', { href: a.link, target: '_blank', rel: 'noopener noreferrer', text: 'Defender' }) : el('span', { text: alertPretty('status', a.status) })])); });
  kids.push(el('p', { class: 'muted', text: 'Recommended actions are shown in the Defender portal; ALSecuro only reads incidents and never changes them.' }));
  var p = el('aside', { id: 'incpanel', class: 'incpanel card', role: 'dialog', 'aria-label': 'Incident details' }, kids); document.body.appendChild(p);
}
function drawIncFilters() {
  var A = view.IF, rows = view.incRows || [], bar = view.ifBar; var openSt = captureFacetOpen(bar); bar.textContent = '';
  function change() { saveUi({ incFilters: A }); drawIncFilters(); }
  var line = el('div', { class: 'facets' });
  INC_FACETS.forEach(function (fc) {
    var k = fc[0], counts = {}; rows.forEach(function (r) { if (incMatches(r, A, k)) { var v = incPretty(k, r[k]); counts[v] = (counts[v] || 0) + 1; } });
    line.appendChild(facetPicker(fc[1], counts, A.f[k] || [], function (s) { A.f[k] = s; change(); }, null, { key: 'inc-' + k }));
  });
  var rg = el('select', { 'aria-label': 'Date range' }, [el('option', { value: 'all', text: 'All time' })].concat(ALERT_RANGES.map(function (x) { return el('option', { value: x[0], text: x[1] }); }))); rg.value = A.range || 'all'; rg.onchange = function () { A.range = rg.value; change(); }; line.appendChild(rg);
  var q = el('input', { type: 'text', placeholder: 'Search incident, customer, tag, asset...', value: A.q || '', style: 'min-width:260px' }); q.onchange = function () { A.q = q.value.trim(); change(); }; line.appendChild(q);
  line.appendChild(btn('Clear filters', 'sm', function () { view.IF = { f: {}, range: 'all', q: '' }; saveUi({ incFilters: view.IF }); drawIncFilters(); }));
  bar.appendChild(line);
  var shown = rows.filter(function (r) { return incMatches(r, A, null); }); var op = shown.filter(function (r) { return r.open; });
  view.incSum.textContent = shown.length + ' of ' + rows.length + ' incident(s) shown.';
  view.incCards.textContent = '';
  [['Active incidents', op.length], ['High severity', op.filter(function (r) { return /^(high|critical)$/i.test(r.severity); }).length], ['Created in 24 h', shown.filter(function (r) { return r.ageHours !== null && r.ageHours <= 24; }).length], ['Assigned / unassigned', op.filter(function (r) { return r.assignedTo; }).length + ' / ' + op.filter(function (r) { return !r.assignedTo; }).length]].forEach(function (c) { view.incCards.appendChild(el('div', { class: 'card incstat' }, [el('b', { text: String(c[1]) }), el('span', { class: 'muted', text: c[0] })])); });
  view.inc.set(shown.map(function (x, i) { x.k = i; return x; })); view.incShown = shown; restoreFacetOpen(bar, openSt);
}
var ACT_CATS = ['All activity', 'Assessments & history', 'Remediation progress', 'Changes', 'Information', 'Diagnostics'];
function activitySummary(open) {
  var box = card([el('h2', { text: 'All activity' }), el('p', { class: 'muted', text: 'Loading...' })]);
  api('GET', 'history').then(function (r) {
    var h = (r && r.rows) || [];
    box.textContent = ''; box.appendChild(el('h2', { text: 'All activity' }));
    box.appendChild(el('p', { class: 'muted', text: 'Everything recorded by this ALSecuro instance. Pick a category to filter and export.' }));
    box.appendChild(el('div', { class: 'incstats' }, [['Assessments & history', customerRows().length + ' customer(s)'], ['Remediation progress', h.length + ' run(s)'], ['Changes', 'Verified change log'], ['Information', 'Job history']].map(function (c) { return el('button', { class: 'card incstat', type: 'button', onclick: function () { open(c[0]); } }, [el('b', { text: c[1] }), el('span', { class: 'muted', text: c[0] })]); })));
    box.appendChild(el('h3', { text: 'Latest remediation runs' }));
    var t = makeTable({ key: 'id', max: 260, columns: [{ k: 'when', l: 'When' }, { k: 'tenant', l: 'Customer' }, { k: 'what', l: 'Run' }, { k: 'status', l: 'Status', t: 'badge' }], empty: 'No changes were made with ALSecuro yet.' }); t.set(h.slice(0, 20)); box.appendChild(t.el);
  }).catch(function () { box.textContent = 'Activity could not be loaded.'; });
  return box;
}
function remediationProgressCard() {
  var box = card([el('h2', { text: 'Remediation progress' }), el('p', { class: 'muted', text: 'What ALSecuro fixed or deployed, with status and the restore points kept on this PC. Use Undo / Delete to roll a run back; re-check results appear on the next assessment.' })]), rows = [];
  var t = makeTable({ key: 'id', max: 420, columns: [{ k: 'when', l: 'When' }, { k: 'tenant', l: 'Customer' }, { k: 'what', l: 'Run' }, { k: 'createdN', l: 'Created', num: true }, { k: 'changedN', l: 'Changed', num: true }, { k: 'deletedN', l: 'Deleted', num: true }, { k: 'status', l: 'Status', t: 'badge' }], empty: 'No changes were made with ALSecuro yet.' });
  function csv() {
    var cols = [['when', 'When'], ['tenant', 'Customer'], ['what', 'Run'], ['createdN', 'Created'], ['changedN', 'Changed'], ['deletedN', 'Deleted'], ['status', 'Status']];
    function esc(v) { v = v === null || v === undefined ? '' : String(v); if (/^[=+\-@\t\r]/.test(v)) { v = "'" + v; } return '"' + v.replace(/"/g, '""') + '"'; }
    var lines = [cols.map(function (c) { return esc(c[1]); }).join(',')]; rows.forEach(function (r) { lines.push(cols.map(function (c) { return esc(r[c[0]]); }).join(',')); });
    var a = el('a', { href: URL.createObjectURL(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv' })), download: 'remediation-progress.csv' }); document.body.appendChild(a); a.click(); a.remove();
  }
  var all = [], F = { customers: [], days: 0 }, fbar = el('div', { class: 'facets' });
  function shown() { var cut = F.days ? Date.now() - F.days * 864e5 : 0; return all.filter(function (r) { if (F.customers.length && F.customers.indexOf(r.tenant) < 0) { return false; } if (cut) { var d = new Date(r.when); if (isNaN(d) || d.getTime() < cut) { return false; } } return true; }); }
  function apply() { rows = shown(); t.set(rows); drawBar(); }
  function drawBar() {
    var counts = {}; all.forEach(function (r) { counts[r.tenant] = (counts[r.tenant] || 0) + 1; }); fbar.textContent = '';
    fbar.appendChild(facetPicker('Customer', counts, F.customers, function (v) { F.customers = v; apply(); }, 'All customers'));
    fbar.appendChild(singlePicker('Period', [['0', 'All time'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days']], String(F.days), function (v) { F.days = parseInt(v, 10) || 0; apply(); }));
    fbar.appendChild(btn('Reset filters', 'sm', function () { F.customers = []; F.days = 0; apply(); }));
  }
  box.appendChild(el('div', { class: 'toolbar' }, [btn('Open Undo / Delete', '', function () { location.hash = '#undo'; }), btn('Export CSV', 'sm', csv)])); box.appendChild(fbar); box.appendChild(t.el);
  api('GET', 'history').then(function (r) { all = (r && r.rows) || []; apply(); });
  return box;
}
function exportIncidentsCsv() {
  var cols = [['tenant', 'Customer'], ['severity', 'Severity'], ['name', 'Incident'], ['status', 'Status'], ['classification', 'Classification'], ['determination', 'Determination'], ['assignedTo', 'Assigned to'], ['alertCount', 'Alerts'], ['created', 'Created'], ['updated', 'Last updated'], ['tags', 'Tags'], ['link', 'Link']];
  function esc(v) { v = v === null || v === undefined ? '' : String(v); if (/^[=+\-@\t\r]/.test(v)) { v = "'" + v; } return '"' + v.replace(/"/g, '""') + '"'; }
  var lines = [cols.map(function (c) { return esc(c[1]); }).join(',')]; (view.incShown || []).forEach(function (r) { lines.push(cols.map(function (c) { return esc(c[0] === 'status' ? incPretty('status', r.status) : r[c[0]]); }).join(',')); });
  var a = el('a', { href: URL.createObjectURL(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv' })), download: 'incidents.csv' }); document.body.appendChild(a); a.click(); a.remove();
}

/* ---------- Dashboard: Microsoft 365 / Azure sections with category, sub-category and customer filters ---------- */
function dashState() { var s = S.ui.dashFilter; if (!s || typeof s !== 'object') { s = { cat: '', sub: '', customers: [] }; } s.customers = s.customers || []; return s; }
function dashOpen(label, tile, tids, action, fb) {
  // a box opens the detailed report it stands for (same tab; '<- Dashboard' returns): one customer -> that customer's report at the right table; several customers -> one report page with the box's table for all of them
  var rep = tile && tile.report && tile.report.result ? tile.report : null; var d = view.dlast || {};
  if (!rep) { dashDetail(label, action, tids, fb); return; }
  var scope = (d.customers || []).filter(function (c) { return !tids || tids.indexOf(c.tenantId) >= 0; });
  api('POST', 'boxreport', { label: label, drill: tile.drill || '', result: rep.result, table: rep.table, cat: tile.cat || '', sub: tile.sub && tile.sub !== '*' && tile.sub !== 'Pinned' ? tile.sub : '', tenantIds: scope.map(function (c) { return c.tenantId; }) }).then(function (r) {
    if (r && r.ok !== false && r.url) { location.href = r.url + '#theme=' + document.documentElement.getAttribute('data-theme'); }
    else { toast((r && r.error) || 'The report could not be created.', true); dashDetail(label, action, tids, fb); }
  });
}
function clickTileMulti(label, value, cls, drill, tids, fb, tile) {
  var t = el('div', { class: 'tile click small ' + (cls || ''), tabindex: '0', role: 'button', title: 'Click for details' }, [el('div', { class: 'v', text: String(value) }), el('div', { class: 'l', text: label }), el('div', { class: 'hint', text: 'Click for details' })]);
  var go = function () { dashOpen(label, tile, tids && tids.length ? tids : null, dashAction(drill), fb); }; t.onclick = go; t.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
  return dashDrag(t, tile);
}
function singlePicker(label, options, current, onPick) {
  var cur = options.filter(function (o) { return o[0] === current; })[0] || options[0];
  var d = el('details', { class: 'facet' + (current ? ' active' : '') }); d.appendChild(el('summary', { text: label + ': ' + cur[1] }));
  var list = el('div', { class: 'facetlist' });
  options.forEach(function (o) { var rb = el('input', { type: 'radio' }); rb.checked = o[0] === cur[0]; rb.onchange = function () { d.removeAttribute('open'); onPick(o[0]); }; list.appendChild(el('label', { class: 'facetopt' }, [rb, el('span', { text: o[1] })])); });
  d.appendChild(list); return d;
}
function catSubPickers(cats, F, onChange) {
  var catOpts = [['', 'All categories']].concat(cats.map(function (c) { return [c.id, c.title]; }));
  var subOpts = [['', 'All sub-categories']]; cats.forEach(function (c) { if (!F.cat || F.cat === c.id) { (c.subs || []).forEach(function (x) { subOpts.push([c.id + '|' + x.id, (F.cat ? '' : c.title + ' - ') + x.title]); }); } });
  // the sub-category value carries its category (ids such as 'Other' exist in several categories): picking it also picks the category, so no section disappears silently
  return [singlePicker('Category', catOpts, F.cat || '', function (v) { F.cat = v; F.sub = ''; onChange(); }), singlePicker('Sub-category', subOpts, F.sub ? (F.cat || '') + '|' + F.sub : '', function (v) { if (!v) { F.sub = ''; } else { var p = v.split('|'); F.cat = p[0]; F.sub = p[1]; } onChange(); })];
}
function dashFilterBar(r, D, rerender) {
  var bar = view.dfilter; bar.textContent = '';
  var cats = r.categories || [];
  var pickers = catSubPickers(cats, D, function () { saveUi({ dashFilter: D }); rerender(); });
  var counts = {}; (r.customers || []).forEach(function (c) { counts[c.name] = 1; });
  var idByName = {}; (r.customers || []).forEach(function (c) { idByName[c.name] = c.tenantId; }); var nameById = {}; (r.customers || []).forEach(function (c) { nameById[c.tenantId] = c.name; });
  var cust = facetPicker('Customers', counts, D.customers.map(function (i) { return nameById[i]; }).filter(Boolean), function (names) { D.customers = names.map(function (n) { return idByName[n]; }).filter(Boolean); saveUi({ dashFilter: D }); rerender(); }, 'All customers');
  var custBtn = btn('Customize dashboard boxes', 'sm', function () { if (view.dcustom.style.display === 'none') { dashCustomize(r, rerender); } else { view.dcustom.style.display = 'none'; } });
  var reset = btn('Reset filters', 'sm', function () { D.cat = ''; D.sub = ''; D.customers = []; saveUi({ dashFilter: D }); rerender(); });
  bar.appendChild(el('div', { class: 'facets' }, [el('b', { text: 'Show: ' }), pickers[0], pickers[1], cust, reset, custBtn]));
}
function dashLayout() { var L = S.ui.dashLayout; if (!L || typeof L !== 'object') { L = {}; } var arr = function (x) { return Array.isArray(x) ? x : []; }; L.hidden = arr(L.hidden); L.pin = arr(L.pin); L.shown = arr(L.shown); L.order = (L.order && typeof L.order === 'object' && !Array.isArray(L.order)) ? L.order : {}; Object.keys(L.order).forEach(function (k) { if (!Array.isArray(L.order[k])) { delete L.order[k]; } }); L.seen = Array.isArray(L.seen) ? L.seen : null; return L; }
function dashTiles(r, L) {
  // every box comes from the API list (config/report-categories.json): placement = category map, then the user's exceptions (hidden / pin toggled / order)
  var subKnown = {}; (r.categories || []).forEach(function (c) { (c.subs || []).forEach(function (x) { subKnown[c.id + '|' + x.id] = 1; }); });
  var out = (r.tiles || []).map(function (t) {
    var o = {}; Object.keys(t).forEach(function (k) { o[k] = t[k]; });
    var pinnedDefault = o.cat === 'Overview'; o.pinned = pinnedDefault || L.pin.indexOf(o.key) >= 0;
    if (!o.pinned && o.sub !== '*' && !subKnown[o.cat + '|' + o.sub]) { o.sub = '*'; }
    o.hidden = o.defaultHidden ? L.shown.indexOf(o.key) < 0 : L.hidden.indexOf(o.key) >= 0; o.isNew = !!(L.seen && L.seen.indexOf(o.key) < 0); return o;
  });
  return out;
}
function dashOrdered(list, blockId, L) { var ord = L.order[blockId] || []; return list.map(function (t, i) { return { t: t, i: i, o: ord.indexOf(t.key) }; }).sort(function (a, b) { var ao = a.o < 0 ? 1e6 + a.i : a.o, bo = b.o < 0 ? 1e6 + b.i : b.o; return ao - bo; }).map(function (x) { return x.t; }); }
function dashBlockId(t) { return t.pinned ? 'pinned' : t.cat + '|' + t.sub; }
function dashCustomize(r, rerender) {
  var L = dashLayout(), panel = view.dcustom; panel.textContent = ''; panel.style.display = '';
  var all = dashTiles(r, L); var keys = all.map(function (t) { return t.key; });
  function save() { saveUi({ dashLayout: L }); rerender(); dashCustomize(r, rerender); }
  panel.appendChild(el('h3', { text: 'Customize dashboard boxes' }));
  panel.appendChild(el('p', { class: 'muted', text: 'Tick the boxes you want to see, pin the important ones to the top row, and move them up or down (or drag a box to another place right on the dashboard). New boxes that come with future reports appear automatically (marked New). Your choices are saved on this PC.' }));
  var blocks = {}, order = [];
  all.forEach(function (t) { var id = dashBlockId(t); if (!blocks[id]) { blocks[id] = []; order.push(id); } blocks[id].push(t); });
  order.sort(function (a, b) { return a === 'pinned' ? -1 : b === 'pinned' ? 1 : 0; });
  order.forEach(function (id) {
    var list = dashOrdered(blocks[id], id, L), title = id === 'pinned' ? 'Pinned (top row)' : id.split('|').map(function (x) { return x === 'M365' ? 'Microsoft 365' : x === '*' ? 'findings and alerts' : x; }).join(' / ');
    panel.appendChild(el('h4', { text: title }));
    list.forEach(function (t, i) {
      var cb = el('input', { type: 'checkbox' }); cb.checked = !t.hidden; cb.onchange = function () { if (t.defaultHidden) { var sx = L.shown.indexOf(t.key); if (cb.checked && sx < 0) { L.shown.push(t.key); } else if (!cb.checked && sx >= 0) { L.shown.splice(sx, 1); } save(); return; } var ix = L.hidden.indexOf(t.key); if (cb.checked && ix >= 0) { L.hidden.splice(ix, 1); } else if (!cb.checked && ix < 0) { L.hidden.push(t.key); } save(); };
      function move(d) { var ids = list.map(function (x) { return x.key; }); var j = i + d; if (j < 0 || j >= ids.length) { return; } var tmp = ids[i]; ids[i] = ids[j]; ids[j] = tmp; L.order[id] = ids; save(); }
      var pin = t.cat === 'Overview' ? el('span', { class: 'muted', text: 'top row' }) : btn(t.pinned ? '★ Pinned' : '☆ Pin', 'sm', function () { var ix = L.pin.indexOf(t.key); if (ix >= 0) { L.pin.splice(ix, 1); } else { L.pin.push(t.key); } save(); });
      panel.appendChild(el('div', { class: 'dcrow' }, [el('label', {}, [cb, document.createTextNode(' ' + t.label)]), t.isNew ? el('span', { class: 'badge', text: 'New' }) : null, el('span', { class: 'sp' }), pin, btn('▲', 'sm', function () { move(-1); }), btn('▼', 'sm', function () { move(1); })]));
    });
  });
  panel.appendChild(el('div', { class: 'toolbar' }, [btn('Reset to default', '', function () { L.hidden = []; L.shown = []; L.pin = []; L.order = {}; save(); }), btn('Save', 'primary', function () { L.seen = keys; saveUi({ dashLayout: L }); panel.style.display = 'none'; rerender(); toast('Dashboard layout saved.'); })]));
}
function openAzureCategory(catKey, subId) {
  var D = view.DF = view.DF || dashState();
  if (D.cat === 'M365') { D.cat = ''; D.sub = ''; saveUi({ dashFilter: D }); }
  view.azCat = catKey || 'baseline';
  view.azSub = subId || '';
  view.azStatus = '';
  view.azSev = '';
  drawDashboard();
  setTimeout(function () { if (view.azSection) { view.azSection.scrollIntoView({ behavior: 'smooth', block: 'start' }); } }, 40);
}
function renderAzureDashboard(sec, cat, r, rows, tids, TL, L, D, sum) {
  function nv(n) { return n === null ? 'n/a' : n; } function ncls(n, sev) { return n === null ? 'na' : (n ? sev : 'ok'); }   // own copies: this function is not inside drawDashboardInner
  view.azSection = sec;
  var anyBaseline = rows.some(function (c) { return !!c.azHasBaseline; });
  var anyMdc = rows.some(function (c) { return !!c.azHasMdc; });
  var subAgg = {}, totalEval = 0;
  (cat.subs || []).forEach(function (sb) { subAgg[sb.id] = { evaluated: 0, compliant: 0, nonCompliant: 0, high: 0, notApplicable: 0, total: 0 }; });
  rows.forEach(function (c) {
    var ss = c.azSubStats || {};
    Object.keys(ss).forEach(function (k) {
      if (!subAgg[k]) { subAgg[k] = { evaluated: 0, compliant: 0, nonCompliant: 0, high: 0, notApplicable: 0, total: 0 }; }
      var x = ss[k] || {};
      subAgg[k].evaluated += Number(x.evaluated || 0);
      subAgg[k].compliant += Number(x.compliant || 0);
      subAgg[k].nonCompliant += Number(x.nonCompliant || 0);
      subAgg[k].high += Number(x.high || 0);
      subAgg[k].notApplicable += Number(x.notApplicable || 0);
      subAgg[k].total += Number(x.total || 0);
    });
    if (!Object.keys(ss).length && c.azSubs) {
      Object.keys(c.azSubs).forEach(function (k) {
        if (!subAgg[k]) { subAgg[k] = { evaluated: 0, compliant: 0, nonCompliant: 0, high: 0, notApplicable: 0, total: 0 }; }
        var n = Number(c.azSubs[k] || 0);
        subAgg[k].nonCompliant += n;
        if (n > 0) { subAgg[k].evaluated += n; }
      });
    }
  });
  Object.keys(subAgg).forEach(function (k) { totalEval += subAgg[k].evaluated; });
  if (!totalEval && anyBaseline) { totalEval = sum('azEvaluated'); }

  if (D.cat === 'Azure' && D.sub) {
    view.azCat = 'baseline';
    view.azSub = D.sub;
  }
  if (!view.azAttnTab) { view.azAttnTab = 'baseline'; }

  // 3 main interactive Azure categories
  var mainDefs = [
    { key: 'azureFindings', catKey: 'baseline', label: 'ALSO Azure baseline findings', hasData: anyBaseline && totalEval > 0, count: sum('azureNc'), high: sum('azureHigh'), sev: 'warn', hintOpen: 'Showing checks by area - click to hide', hintClosed: 'Click to view checks by area' },
    { key: 'mdcRecs', catKey: 'mdcrecs', label: 'Microsoft Defender for Cloud recommendations', hasData: anyMdc, count: sum('mdcRecs'), high: sum('mdcHighRecs'), sev: 'warn', hintOpen: 'Showing recommendations - click to hide', hintClosed: 'Click to view individual recommendations' },
    { key: 'mdcAlerts', catKey: 'mdcalerts', label: 'Microsoft Defender for Cloud Alerts', hasData: anyMdc, count: sum('mdcAlerts'), high: sum('mdcAlerts'), sev: 'bad', hintOpen: 'Showing alerts - click to hide', hintClosed: 'Click to view individual alerts' }
  ];
  var byKey = {}; TL.forEach(function (t) { byKey[t.key] = t; });
  var orderedMain = dashOrdered(mainDefs.filter(function (m) { var t = byKey[m.key]; return !t || (!t.pinned && !t.hidden); }), 'Azure|*', L);
  var mainGrid = el('div', { class: 'tiles wide az-main-cats' });
  var detailHost = el('div', { class: 'az-panel-host' });

  function makeAzCatTile(label, value, cls, hint, active, onClick) {
    var node = el('div', { class: 'tile click ' + (cls || '') + (active ? ' az-cat-active' : ''), tabindex: '0', role: 'button', title: 'Click for details' }, [
      el('div', { class: 'v', text: String(value) }),
      el('div', { class: 'l', text: label }),
      el('div', { class: 'hint', text: hint || 'Click for details' })
    ]);
    node.onclick = onClick;
    node.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } };
    return node;
  }

  function openBoxWindow(label, drill, subId, table) {
    api('POST', 'boxreport', { label: label, drill: drill, result: 'AzureBaseline', table: table || '', cat: 'Azure', sub: subId || '', tenantIds: rows.map(function (c) { return c.tenantId; }) }).then(function (res) {
      if (res && res.ok !== false && res.url) { location.href = res.url + '#theme=' + document.documentElement.getAttribute('data-theme'); }
      else { toast((res && res.error) || 'No data to export yet.', true); }
    });
  }

  function renderMainCards() {
    mainGrid.textContent = '';
    orderedMain.forEach(function (m) {
      var val = m.hasData ? String(m.count) : 'N/A';
      var cls = !m.hasData ? 'na' : (m.count > 0 ? (m.high > 0 ? 'bad' : m.sev) : 'ok');
      var active = view.azCat === m.catKey;
      var hint = !m.hasData ? 'No resources to evaluate - N/A' : (active ? m.hintOpen : m.hintClosed);
      var tileNode = makeAzCatTile(m.label, val, cls, hint, active, function () {
        if (view.azCat === m.catKey && !(D.cat === 'Azure' && D.sub)) { view.azCat = ''; view.azSub = ''; }
        else { view.azCat = m.catKey; view.azSub = (m.catKey === 'baseline' && D.cat === 'Azure' && D.sub) ? D.sub : ''; }
        view.azStatus = ''; view.azSev = '';
        renderMainCards(); renderDetail();
      });
      var meta = byKey[m.key]; if (meta && meta.isNew) { tileNode.appendChild(el('span', { class: 'badge newb', text: 'New' })); }
      mainGrid.appendChild(tileNode);
    });
    // optional Azure tiles enabled via Customize dashboard boxes
    dashOrdered(TL.filter(function (t) { return !t.pinned && !t.hidden && t.cat === 'Azure' && t.sub === '*' && ['azureFindings', 'mdcRecs', 'mdcAlerts'].indexOf(t.key) < 0; }), 'Azure|*', L).forEach(function (t) {
      var n = sum(t.field);
      mainGrid.appendChild(clickTileMulti(t.label, nv(n), ncls(n, t.sev), t.drill || 'cat:Azure|', tids, 'cat:Azure|', t));
    });
  }

  function renderDetail() {
    detailHost.textContent = '';
    if (!view.azCat) { return; }
    var panel = el('div', { class: 'card az-panel' });
    var reqId = (view.azReqId = (view.azReqId || 0) + 1);
    var inScope = function (tid) { return !tids || tids.indexOf(tid) >= 0; };

    if (view.azCat === 'baseline') {
      var subTitle = '';
      if (view.azSub) { var sm = (cat.subs || []).filter(function (x) { return x.id === view.azSub; })[0]; subTitle = sm ? sm.title : view.azSub; }
      panel.appendChild(el('div', { class: 'detailhead' }, [
        el('div', {}, [
          el('h3', { text: 'ALSO Azure baseline findings' + (subTitle ? ' - ' + subTitle : '') }),
          el('p', { class: 'muted', text: 'Source of ALSecuro Score Cloud. Click a sub-category below to inspect its individual checks.' })
        ]),
        el('div', { class: 'toolbar' }, [
          view.azSub && !D.sub ? btn('All areas', 'sm', function () { view.azSub = ''; view.azStatus = ''; renderDetail(); }) : null,
          btn('Open in new window', 'sm', function () { openBoxWindow('ALSO Azure baseline checks' + (subTitle ? ' - ' + subTitle : ''), 'azureChecks', view.azSub, 'allchecks'); }),
          btn('Close', 'sm', function () { view.azCat = ''; view.azSub = ''; renderMainCards(); renderDetail(); })
        ])
      ]));

      // Sub-category check cards under ALSO Azure baseline findings
      var subGrid = el('div', { class: 'tiles wide az-sub-grid' });
      (cat.subs || []).forEach(function (sub) {
        if (D.cat === 'Azure' && D.sub && D.sub !== sub.id) { return; }
        var st = subAgg[sub.id] || { evaluated: 0, compliant: 0, nonCompliant: 0, high: 0, notApplicable: 0, total: 0 };
        var isNa = !anyBaseline || st.evaluated === 0;
        var val = isNa ? 'N/A' : String(st.nonCompliant);
        var cls = isNa ? 'na' : (st.nonCompliant > 0 ? (st.high > 0 ? 'bad' : 'warn') : 'ok');
        var hint = isNa ? 'No resources to evaluate - N/A' : (st.nonCompliant + ' finding(s) · ' + st.evaluated + ' evaluated');
        var stNode = el('div', { class: 'tile click small ' + cls + (view.azSub === sub.id ? ' az-cat-active' : ''), tabindex: '0', role: 'button', title: 'Click for individual checks' }, [
          el('div', { class: 'v', text: val }),
          el('div', { class: 'l', text: sub.title }),
          el('div', { class: 'hint', text: hint })
        ]);
        var pickSub = function () {
          view.azSub = (view.azSub === sub.id && !D.sub) ? '' : sub.id;
          view.azStatus = '';
          renderDetail();
        };
        stNode.onclick = pickSub;
        stNode.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickSub(); } };
        subGrid.appendChild(stNode);
      });
      panel.appendChild(subGrid);

      // When Access (IAM / roles) is selected, also show its IAM / PIM role summary tiles
      if (view.azSub === 'Access') {
        var iamTiles = dashOrdered(TL.filter(function (t) { return !t.pinned && !t.hidden && t.cat === 'Azure' && t.sub === 'Access'; }), 'Azure|Access', L);
        if (iamTiles.length) {
          var iamBlk = el('div', { class: 'catblk' }, [el('h4', { text: 'Access (IAM / roles) - Azure RBAC & PIM' })]);
          var iamGrid = el('div', { class: 'tiles wide' });
          iamTiles.forEach(function (t) {
            var n = sum(t.field);
            iamGrid.appendChild(clickTileMulti(t.label, nv(n), ncls(n, t.sev), t.drill || 'cat:Azure|Access', tids, 'cat:Azure|Access', t));
          });
          iamBlk.appendChild(iamGrid);
          panel.appendChild(iamBlk);
        }
      }

      var tblHost = el('div', { class: 'az-checks-host' });
      var selStats = view.azSub ? (subAgg[view.azSub] || { evaluated: 0, notApplicable: 0 }) : { evaluated: totalEval, notApplicable: 0 };
      if (!anyBaseline || selStats.evaluated === 0) {
        tblHost.appendChild(note('No resources to evaluate - N/A' + (subTitle ? ' (' + subTitle + ')' : '') + '. Individual controls checked as Not Applicable are listed below where available.'));
      }
      var loading = el('p', { class: 'muted', text: 'Loading individual checks...' });
      tblHost.appendChild(loading);
      panel.appendChild(tblHost);
      detailHost.appendChild(panel);

      api('GET', 'drill?metric=azureChecks' + (view.azSub ? '&sub=' + encodeURIComponent(view.azSub) : '')).then(function (res) {
        if (view.azReqId !== reqId) { return; }
        loading.remove();
        var allRows = (res && res.ok !== false && res.rows ? res.rows : []).filter(function (x) { return inScope(x.tenantId); }).map(function (x, i) { x.k = i; return x; });
        var ncCnt = allRows.filter(function (x) { return x.Status === 'NonCompliant'; }).length;
        var okCnt = allRows.filter(function (x) { return x.Status === 'Compliant'; }).length;
        var naCnt = allRows.filter(function (x) { return x.Status === 'NotApplicable'; }).length;
        var filterBar = el('div', { class: 'toolbar az-sub-filters' });
        var listWrap = el('div');
        function drawChecks() {
          filterBar.textContent = '';
          [['', 'All checks (' + allRows.length + ')'], ['NonCompliant', 'Non-compliant (' + ncCnt + ')'], ['Compliant', 'Compliant (' + okCnt + ')'], ['NotApplicable', 'N/A (' + naCnt + ')']].forEach(function (f) {
            filterBar.appendChild(btn(f[1], 'sm' + ((view.azStatus || '') === f[0] ? ' primary' : ''), function () { view.azStatus = f[0]; drawChecks(); }));
          });
          var shown = view.azStatus ? allRows.filter(function (x) { return x.Status === view.azStatus; }) : allRows;
          listWrap.textContent = '';
          var cols = [
            { k: 'tenant', l: 'Customer' }, { k: 'ControlId', l: 'Control' }, { k: 'Status', l: 'Status', t: 'badge' },
            { k: 'Severity', l: 'Severity', t: 'badge' }, { k: 'Area', l: 'Area' }, { k: 'ControlName', l: 'Check' },
            { k: 'SubscriptionName', l: 'Subscription' }, { k: 'ResourceName', l: 'Resource' },
            { k: 'CurrentValue', l: 'Current' }, { k: 'ExpectedValue', l: 'Expected' },
            { k: 'RemediationHint', l: 'How to fix' }, { k: 'tenantId', l: 'Report', render: reportCell }
          ];
          listWrap.appendChild(makeTable({ key: 'k', max: 420, columns: cols, rows: shown, empty: !anyBaseline || selStats.evaluated === 0 ? 'No resources to evaluate - N/A.' : 'No checks match this filter.' }).el);
        }
        tblHost.appendChild(filterBar);
        tblHost.appendChild(listWrap);
        drawChecks();
      });
      return;
    }

    if (view.azCat === 'mdcrecs') {
      panel.appendChild(el('div', { class: 'detailhead' }, [
        el('div', {}, [
          el('h3', { text: 'Microsoft Defender for Cloud recommendations' }),
          el('p', { class: 'muted', text: 'Individual Defender for Cloud recommendations across selected customers.' })
        ]),
        el('div', { class: 'toolbar' }, [
          btn('Open in new window', 'sm', function () { openBoxWindow('Microsoft Defender for Cloud recommendations', 'mdcRecs', '', 'mdcrecs'); }),
          btn('Close', 'sm', function () { view.azCat = ''; renderMainCards(); renderDetail(); })
        ])
      ]));
      if (!anyMdc) {
        panel.appendChild(note('No resources to evaluate - N/A. Microsoft Defender for Cloud is not enabled or has not reported recommendation data for the selected customer(s).'));
        detailHost.appendChild(panel);
        return;
      }
      var loadingR = el('p', { class: 'muted', text: 'Loading Microsoft Defender for Cloud recommendations...' });
      panel.appendChild(loadingR);
      detailHost.appendChild(panel);
      api('GET', 'drill?metric=mdcRecs').then(function (res) {
        if (view.azReqId !== reqId) { return; }
        loadingR.remove();
        var allRows = (res && res.ok !== false && res.rows ? res.rows : []).filter(function (x) { return inScope(x.tenantId); }).map(function (x, i) { x.k = i; return x; });
        var fBar = el('div', { class: 'toolbar az-sub-filters' }), listWrap = el('div');
        function drawRecs() {
          fBar.textContent = '';
          [['', 'All (' + allRows.length + ')'], ['High', 'High (' + allRows.filter(function (x) { return /^(high|critical)$/i.test(x.Severity || ''); }).length + ')'], ['Medium', 'Medium (' + allRows.filter(function (x) { return /^medium$/i.test(x.Severity || ''); }).length + ')'], ['Low', 'Low (' + allRows.filter(function (x) { return /^low$/i.test(x.Severity || ''); }).length + ')']].forEach(function (f) {
            fBar.appendChild(btn(f[1], 'sm' + ((view.azSev || '') === f[0] ? ' primary' : ''), function () { view.azSev = f[0]; drawRecs(); }));
          });
          var shown = !view.azSev ? allRows : allRows.filter(function (x) { return view.azSev === 'High' ? /^(high|critical)$/i.test(x.Severity || '') : String(x.Severity || '').toLowerCase() === view.azSev.toLowerCase(); });
          listWrap.textContent = '';
          listWrap.appendChild(makeTable({ key: 'k', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'Subscription', l: 'Subscription' }, { k: 'Recommendation', l: 'Recommendation' }, { k: 'Severity', l: 'Severity', t: 'badge' }, { k: 'Unhealthy', l: 'Unhealthy resources', num: true }, { k: 'Healthy', l: 'Healthy resources', num: true }, { k: 'tenantId', l: 'Report', render: reportCell }], rows: shown, empty: 'No Microsoft Defender for Cloud recommendations match this filter.' }).el);
        }
        panel.appendChild(fBar); panel.appendChild(listWrap); drawRecs();
      });
      return;
    }

    if (view.azCat === 'mdcalerts') {
      panel.appendChild(el('div', { class: 'detailhead' }, [
        el('div', {}, [
          el('h3', { text: 'Microsoft Defender for Cloud Alerts' }),
          el('p', { class: 'muted', text: 'Individual Defender for Cloud security alerts across selected customers.' })
        ]),
        el('div', { class: 'toolbar' }, [
          btn('Open in new window', 'sm', function () { openBoxWindow('Microsoft Defender for Cloud Alerts', 'mdcAlerts', '', 'mdcalerts'); }),
          btn('Close', 'sm', function () { view.azCat = ''; renderMainCards(); renderDetail(); })
        ])
      ]));
      if (!anyMdc) {
        panel.appendChild(note('No resources to evaluate - N/A. Microsoft Defender for Cloud is not enabled or has not reported alert data for the selected customer(s).'));
        detailHost.appendChild(panel);
        return;
      }
      var loadingA = el('p', { class: 'muted', text: 'Loading Microsoft Defender for Cloud alerts...' });
      panel.appendChild(loadingA);
      detailHost.appendChild(panel);
      api('GET', 'drill?metric=mdcAlerts').then(function (res) {
        if (view.azReqId !== reqId) { return; }
        loadingA.remove();
        var allRows = (res && res.ok !== false && res.rows ? res.rows : []).filter(function (x) { return inScope(x.tenantId); }).map(function (x, i) { x.k = i; return x; });
        var fBar = el('div', { class: 'toolbar az-sub-filters' }), listWrap = el('div');
        function drawAlerts() {
          fBar.textContent = '';
          [['', 'All (' + allRows.length + ')'], ['High', 'High (' + allRows.filter(function (x) { return /^(high|critical)$/i.test(x.Severity || ''); }).length + ')'], ['Medium', 'Medium (' + allRows.filter(function (x) { return /^medium$/i.test(x.Severity || ''); }).length + ')'], ['Low', 'Low (' + allRows.filter(function (x) { return /^low$/i.test(x.Severity || ''); }).length + ')']].forEach(function (f) {
            fBar.appendChild(btn(f[1], 'sm' + ((view.azSev || '') === f[0] ? ' primary' : ''), function () { view.azSev = f[0]; drawAlerts(); }));
          });
          var shown = !view.azSev ? allRows : allRows.filter(function (x) { return view.azSev === 'High' ? /^(high|critical)$/i.test(x.Severity || '') : String(x.Severity || '').toLowerCase() === view.azSev.toLowerCase(); });
          listWrap.textContent = '';
          listWrap.appendChild(makeTable({ key: 'k', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'Subscription', l: 'Subscription' }, { k: 'Alert', l: 'Alert' }, { k: 'Severity', l: 'Severity', t: 'badge' }, { k: 'Status', l: 'Status', t: 'badge' }, { k: 'Time', l: 'Time' }, { k: 'Entity', l: 'Entity' }, { k: 'tenantId', l: 'Report', render: reportCell }], rows: shown, empty: 'No active Microsoft Defender for Cloud alerts.' }).el);
        }
        panel.appendChild(fBar); panel.appendChild(listWrap); drawAlerts();
      });
    }
  }

  renderMainCards();
  if (mainGrid.childNodes.length) { sec.appendChild(mainGrid); }
  else { var azT = TL.filter(function (t) { return t.cat === 'Azure' && !t.hidden; }); sec.appendChild(note(azT.length && azT.every(function (t) { return t.pinned; }) ? 'All Azure boxes are pinned to the top row. Customize dashboard boxes moves them back here (unpin).' : 'No boxes are shown for Azure: they are all hidden. Customize dashboard boxes > Reset to default shows them again.', 'warn')); }
  sec.appendChild(detailHost);
  renderDetail();

  // Below the 3 main Azure categories: Needs attention now (3 tabbed scenarios)
  var azAttn = r.azureAttention || {};
  var inScope = function (tid) { return !tids || tids.indexOf(tid) >= 0; };
  var bh = (azAttn.baselineHigh || []).filter(function (x) { return inScope(x.tenantId) && (!D.sub || x.sub === D.sub); }).map(function (x, i) { x.k = i; return x; });
  var mr = (azAttn.mdcHighRecs || []).filter(function (x) { return inScope(x.tenantId); }).map(function (x, i) { x.k = i; return x; });
  var ma = (azAttn.mdcHighAlerts || []).filter(function (x) { return inScope(x.tenantId); }).map(function (x, i) { x.k = i; return x; });

  var attnWrap = el('div', { class: 'az-attn' });
  attnWrap.appendChild(el('h3', { text: 'Needs attention now' }));
  var tabsBar = el('div', { class: 'ptabs' });
  var tabBody = el('div');
  var TABS = [
    { id: 'baseline', label: 'High ALSO Azure baseline findings (' + bh.length + ')' },
    { id: 'mdcrecs', label: 'High MDC recommendations (' + mr.length + ')' },
    { id: 'mdcalerts', label: 'High MDC security alerts (' + ma.length + ')' }
  ];
  function drawAttnTabs() {
    tabsBar.textContent = '';
    TABS.forEach(function (tb) {
      var b = el('button', { class: 'ptab' + (view.azAttnTab === tb.id ? ' on' : ''), type: 'button', text: tb.label });
      b.onclick = function () { view.azAttnTab = tb.id; drawAttnTabs(); drawAttnBody(); };
      tabsBar.appendChild(b);
    });
  }
  function drawAttnBody() {
    tabBody.textContent = '';
    if (view.azAttnTab === 'baseline') {
      tabBody.appendChild(makeTable({
        key: 'k', max: 360,
        columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'sub', l: 'Sub-category' }, { k: 'controlId', l: 'Control' }, { k: 'controlName', l: 'Check' }, { k: 'subscription', l: 'Subscription' }, { k: 'resource', l: 'Resource' }, { k: 'current', l: 'Current' }, { k: 'expected', l: 'Expected' }, { k: 'hint', l: 'How to fix' }, { k: 'tenantId', l: 'Report', render: reportCell }],
        rows: bh,
        empty: anyBaseline ? 'No high-severity ALSO Azure baseline findings.' : 'No resources to evaluate - N/A.'
      }).el);
    } else if (view.azAttnTab === 'mdcrecs') {
      tabBody.appendChild(makeTable({
        key: 'k', max: 360,
        columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'subscription', l: 'Subscription' }, { k: 'recommendation', l: 'Recommendation' }, { k: 'unhealthy', l: 'Unhealthy resources', num: true }, { k: 'healthy', l: 'Healthy resources', num: true }, { k: 'tenantId', l: 'Report', render: reportCell }],
        rows: mr,
        empty: anyMdc ? 'No high-severity Microsoft Defender for Cloud recommendations.' : 'No resources to evaluate - N/A.'
      }).el);
    } else {
      tabBody.appendChild(makeTable({
        key: 'k', max: 360,
        columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'subscription', l: 'Subscription' }, { k: 'alert', l: 'Alert' }, { k: 'status', l: 'Status', t: 'badge' }, { k: 'time', l: 'Time' }, { k: 'entity', l: 'Entity' }, { k: 'tenantId', l: 'Report', render: reportCell }],
        rows: ma,
        empty: anyMdc ? 'No high-severity Microsoft Defender for Cloud security alerts.' : 'No resources to evaluate - N/A.'
      }).el);
    }
  }
  drawAttnTabs();
  drawAttnBody();
  attnWrap.appendChild(tabsBar);
  attnWrap.appendChild(tabBody);
  sec.appendChild(attnWrap);
}
function drawDashboard() {
  if (window.AsoDash && window.AsoDash.drawDashboard) { window.AsoDash.drawDashboard(); return; }
  try { drawDashboardInner(); } catch (e) { if (view.dsections) { view.dsections.textContent = ''; view.dsections.appendChild(note('The dashboard could not be drawn: ' + (e && e.message ? e.message : e) + ' - press Reset filters, or Customize dashboard boxes > Reset to default.', 'warn')); } if (window.console) { console.error(e); } try { logMessage('error', 'Dashboard', 'Dashboard could not be drawn', String(e && e.message ? e.message : e)); } catch (x) { } }
}
function drawDashboardInner() {
  var r = view.dlast; if (!r || !view.dtiles) { return; } var D = view.DF = view.DF || dashState();
  (function () { var cats = r.categories || [], c = cats.filter(function (x) { return x.id === D.cat; })[0]; if (D.cat && !c) { D.cat = ''; } if (D.sub && !D.cat) { D.sub = ''; } var subs = []; cats.forEach(function (x) { if (!D.cat || x.id === D.cat) { (x.subs || []).forEach(function (y) { subs.push(y.id); }); } }); if (D.sub && subs.indexOf(D.sub) < 0) { D.sub = ''; } var ids = (r.customers || []).map(function (x) { return x.tenantId; }); D.customers = (D.customers || []).filter(function (x) { return ids.indexOf(x) >= 0; }); })();
  function rerender() { drawDashboard(); }
  dashFilterBar(r, D, rerender);
  var rows = (r.customers || []).filter(function (c) { return !D.customers.length || D.customers.indexOf(c.tenantId) >= 0; });
  var tids = D.customers.length ? D.customers : null;
  function sum(f) { var n = 0, any = false; rows.forEach(function (c) { var v = Number(c[f]); if (!isNaN(v) && c[f] !== null && c[f] !== undefined && c[f] !== '') { n += v; any = true; } }); return any ? n : null; }   // null = no customer could report this (not licensed / not readable): shown as n/a, never a green 0
  function nv(n) { return n === null ? 'n/a' : n; } function ncls(n, sev) { return n === null ? 'na' : (n ? sev : 'ok'); }
  var avgs = rows.filter(function (c) { return c.secureScore !== null && c.secureScore !== undefined; }); var avg = avgs.length ? Math.round(10 * avgs.reduce(function (a, c) { return a + Number(c.secureScore); }, 0) / avgs.length) / 10 : null;
  var L = dashLayout(), TL = dashTiles(r, L);
  if (!L.seen) { L.seen = TL.map(function (t) { return t.key; }); saveUi({ dashLayout: L }); TL.forEach(function (t) { t.isNew = false; }); }
  function mean(f) { var a = rows.map(function (c) { return c[f]; }).filter(function (v) { return v !== null && v !== undefined && v !== '' && !isNaN(Number(v)); }); return a.length ? Math.round(10 * a.reduce(function (s, v) { return s + Number(v); }, 0) / a.length) / 10 : null; }
  function tval(t) { if (t.field === '@customers') { return rows.length; } if (t.field === '@secureScoreAvg') { return avg === null ? 'n/a' : avg + '%'; } if (t.agg === 'avg') { var m = mean(t.field); return m === null ? 'n/a' : m + '%'; } return nv(sum(t.field)); }
  function tsev(t, v) { if (t.sev === 'first') { return 'first'; } if (t.sev === 'auto') { var a = t.agg === 'avg' ? mean(t.field) : avg; return a === null ? '' : (a >= 70 ? 'ok' : a >= 50 ? 'warn' : 'bad'); } return v === 'n/a' ? 'na' : (v ? t.sev : 'ok'); }
  function newBadge(node, t) { if (t.isNew) { node.appendChild(el('span', { class: 'badge newb', text: 'New' })); } return node; }
  view.dtiles.textContent = '';
  dashOrdered(TL.filter(function (t) { return t.pinned && !t.hidden; }), 'pinned', L).forEach(function (t) {
    var v = tval(t);
    var node = clickTile(t.label, v, tsev(t, v), t.drill || ('cat:' + t.cat + '|' + (t.sub || '')), false, t, tids);
    if (t.key === 'cloudScoreAvg') {
      var goBase = function () { openAzureCategory('baseline', ''); };
      node.onclick = goBase; node.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); goBase(); } };
    } else if (t.key === 'mdcSecureScoreAvg') {
      var goMdc = function () { openAzureCategory('mdcrecs', ''); };
      node.onclick = goMdc; node.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); goMdc(); } };
    }
    view.dtiles.appendChild(newBadge(node, t));
  });
  // sections
  var box = view.dsections; box.textContent = '';
  (r.categories || []).forEach(function (cat) {
    if (D.cat && D.cat !== cat.id) { return; }
    var sec = el('div', { class: 'catsec' }); sec.appendChild(el('h2', { class: 'cath', text: cat.title }));
    if (cat.id === 'Azure') {
      renderAzureDashboard(sec, cat, r, rows, tids, TL, L, D, sum);
      box.appendChild(sec);
      return;
    }
    var shownAny = false;
    var tiles = TL;
    (cat.subs || []).forEach(function (sub) {
      if (D.sub && D.sub !== sub.id) { return; }
      var blk = el('div', { class: 'catblk' }); blk.appendChild(el('h3', { text: sub.title })); var grid = el('div', { class: 'tiles wide eq' });
      dashOrdered(tiles.filter(function (t) { return !t.pinned && !t.hidden && t.cat === cat.id && t.sub === sub.id; }), cat.id + '|' + sub.id, L).forEach(function (t) { var n = sum(t.field); grid.appendChild(newBadge(clickTileMulti(t.label, nv(n), ncls(n, t.sev), t.drill || ('cat:' + t.cat + '|' + (t.sub || '')), tids, 'cat:' + t.cat + '|' + (t.sub || ''), t), t)); });
      if (grid.childNodes.length) { blk.appendChild(grid); sec.appendChild(blk); shownAny = true; }
    });
    if (!D.sub) { var all = dashOrdered(tiles.filter(function (t) { return !t.pinned && !t.hidden && t.cat === cat.id && t.sub === '*'; }), cat.id + '|*', L); if (all.length) { var g2 = el('div', { class: 'tiles wide eq' }); all.forEach(function (t) { var n = sum(t.field); g2.appendChild(newBadge(clickTileMulti(t.label, nv(n), ncls(n, t.sev), t.drill || ('cat:' + t.cat + '|' + (t.sub || '')), tids, 'cat:' + t.cat + '|', t), t)); }); var b2 = el('div', { class: 'catblk' }, [el('h3', { text: cat.title + ' - findings and alerts' }), g2]); sec.insertBefore(b2, sec.childNodes[1] || null); shownAny = true; } }
    if (!shownAny && !D.sub) {
      var catT = tiles.filter(function (t) { return t.cat === cat.id; }), nPin = catT.filter(function (t) { return t.pinned && !t.hidden; }).length;
      sec.appendChild(note(nPin && nPin === catT.filter(function (t) { return !t.hidden; }).length ? 'All boxes of ' + cat.title + ' are pinned to the top row. Customize dashboard boxes moves them back here (unpin).' : 'No boxes are shown for ' + cat.title + ': they are all hidden. Customize dashboard boxes > Reset to default shows them again.', 'warn')); shownAny = true;
    }
    if (shownAny) { box.appendChild(sec); }
  });
  if (!box.childNodes.length) { box.appendChild(note('Nothing to show for this filter.')); }
  // alerts and findings (filtered by customer; findings also by category)
  var names = rows.map(function (c) { return c.name; });
  view.dalertsBox.style.display = D.cat !== 'Azure' && (r.alerts || []).some(function (a) { return names.indexOf(a.tenant) >= 0; }) ? '' : 'none';
  view.dalerts.set((r.alerts || []).filter(function (a) { return names.indexOf(a.tenant) >= 0; }).map(function (x, i) { x.k = i; return x; }));
  if (view.dattnBox) { view.dattnBox.style.display = D.cat === 'Azure' ? 'none' : ''; }
  function catOf(x) { return x.cat === 'Overview' ? { cat: '', sub: '' } : x; }
  var att = (r.attention || []).filter(function (x) { if (tids && tids.indexOf(x.tenantId) < 0) { return false; } if (D.cat && x.cat !== D.cat && x.cat !== 'Overview') { return false; } if (D.sub && x.sub !== D.sub && x.cat !== 'Overview') { return false; } return true; }).map(function (x, i) { x.k = i; x.catName = x.cat === 'Overview' ? 'Overview' : ((x.cat === 'Azure' ? 'Azure' : 'Microsoft 365') + (x.sub ? ' / ' + x.sub : '')); return x; });
  view.dattn.set(att);
  // customer matrix: base columns + the columns of the selected categories
  var base = ['name', 'secureScore', 'score', 'critical', 'high', 'alertsHigh']; var cols = [];
  base.forEach(function (k) { var c = DASHCOLS.filter(function (x) { return x.k === k; })[0]; if (c) { cols.push(c); } });
  (r.columns || []).forEach(function (cc) {
    if (D.cat && cc.cat !== D.cat) { return; } if (D.sub && cc.sub !== D.sub && cc.sub !== '*') { return; }
    var def = DASHCOLS.filter(function (x) { return x.k === cc.field; })[0];
    var gname = (cc.cat === 'Azure' ? 'Azure' : cc.sub);
    if (def) { var cp = {}; Object.keys(def).forEach(function (k) { cp[k] = def[k]; }); cp.grp = gname; cp.l = cc.label || def.l; cols.push(cp); }
    else { var drill = { inactiveDevices: 'devInactive', inactiveSites: 'inactiveSites', m365NoOwner: 'm365NoOwner' }[cc.field]; var f = cc.field; cols.push({ k: f, l: cc.label, num: true, grp: gname, render: hot(f, 'hoth'), go: drill ? function (row) { dashDetail(row.name, 'drill:' + drill, row.tenantId); } : null }); }
  });
  ['ageMinutes', 'plan', 'tenantId'].forEach(function (k) { var c = DASHCOLS.filter(function (x) { return x.k === k; })[0]; if (c) { cols.push(c); } });
  view.dcustBox.textContent = ''; view.dcust = makeTable({ key: 'tenantId', columns: cols, empty: 'No customers yet. Add customers on the Customers page.' }); view.dcustBox.appendChild(view.dcust.el); view.dcust.set(rows);
}

/* ---------- Reports page filter (category, sub-category, customer) ---------- */
function repState() { var s = S.ui.repFilter; if (!s || typeof s !== 'object') { s = { cat: '', sub: '', customers: [] }; } s.customers = s.customers || []; return s; }
function repHashParams() { var RF = view.RF || repState(); return (RF.cat ? '&cat=' + encodeURIComponent(RF.cat) : '') + (RF.sub ? '&sub=' + encodeURIComponent(RF.sub) : ''); }
function applyRepFilter() {
  if (!view.rep) { return; } var RF = view.RF || repState(); var rows = customerRows().filter(function (c) { return !RF.customers.length || RF.customers.indexOf(c.tenantId) >= 0; });
  view.rep.set(rows); if (view.curRepId && (!RF.customers.length || RF.customers.indexOf(view.curRepId) >= 0)) { showReport(view.curRepId); }
}
function drawRepFilter() {
  var RF = view.RF; var cats = view.repCats || []; var bar = view.rfBar; bar.textContent = '';
  var pickers = catSubPickers(cats, RF, function () { saveUi({ repFilter: RF }); drawRepFilter(); applyRepFilter(); });
  var rows = customerRows(); var counts = {}, idByName = {}, nameById = {}; rows.forEach(function (c) { counts[c.name] = 1; idByName[c.name] = c.tenantId; nameById[c.tenantId] = c.name; });
  var cust = facetPicker('Customers', counts, RF.customers.map(function (i) { return nameById[i]; }).filter(Boolean), function (names) { RF.customers = names.map(function (n) { return idByName[n]; }).filter(Boolean); saveUi({ repFilter: RF }); drawRepFilter(); applyRepFilter(); }, 'All customers');
  bar.appendChild(el('div', { class: 'facets' }, [el('b', { text: 'Show: ' }), pickers[0], pickers[1], cust, btn('Reset filters', 'sm', function () { RF.cat = ''; RF.sub = ''; RF.customers = []; saveUi({ repFilter: RF }); drawRepFilter(); applyRepFilter(); })]));
}
var pageBuilders = {
  msp: function (m) { window.AsoMsp.mount(m); },
  home: function (m) {
    var hero = el('div', { class: 'hero homehero' }, [
      el('div', { class: 'eyebrow', text: 'MSP security console' }), el('h1', { text: 'Secure every customer tenant.' }),
      el('p', { class: 'sub', text: 'Add your customers, then work through three steps. Everything runs on this computer.' }),
      el('h2', { class: 'homeh', text: 'Add customers' }),
      el('div', { class: 'toolbar' }, [btn('Onboard with GDAP (partner sign-in)', 'primary big', function () { onboardStart('partner'); }), btn('Sign in directly to a customer', 'big', function () { onboardStart('signin'); }), el('a', { href: '#customers', class: 'muted homelink', text: 'Customer overview' }), el('a', { href: '#security', class: 'muted homelink', text: 'Onboarding guide: what you need' }), btn('Try with demo data', 'sm', function () { act('demo').then(function () { location.hash = '#customers'; }); })]),
      el('p', { class: 'muted', text: 'What happens next: a Microsoft sign-in window opens (for a direct sign-in a short second step for Azure follows by itself). When it says you are done, come back here - you will find your customers and their sign-in status on the Customers page, and the first assessment starts automatically.' }),
      el('p', { class: 'muted', id: 'homestatus' })]);
    m.appendChild(hero);
    var steps = el('div', { class: 'grid3' });
    [['1', 'Assess', 'Scan your tenants. New customers are assessed automatically, and everything refreshes in the background.', [['Assess all customers', 'primary', function () { act('assess', { all: true, skipSignedOut: true }); }], ['Open Assess customers', '', '#customers?tab=assess']]],
     ['2', 'Defend', 'Read the results and monitor: critical findings first, Defender alerts across all customers, one report per customer.', [['Open dashboard', 'primary', '#dashboard'], ['Alerts', '', '#alerts'], ['Reports', '', '#activity?cat=history']]],
     ['3', 'Remediate', 'Fix the gaps: deploy the ALSO policies and tenant-wide settings, with a preview first and undo for every change.', [['Fix gaps', 'primary', '#packages'], ['Clone and backup', '', '#clone']]]].forEach(function (x) {
      var btns = x[3].map(function (b) { return typeof b[2] === 'string' ? el('a', { class: 'btn ' + b[1], href: b[2], text: b[0] }) : btn(b[0], b[1], b[2]); });
      steps.appendChild(el('div', { class: 'card pillar step' }, [el('div', { class: 'stepno', text: x[0] }), el('h2', { text: x[1] }), el('p', { class: 'muted', text: x[2] }), el('div', { class: 'toolbar' }, btns)]));
    });
    m.appendChild(steps);
  },
  customers: function (m) {
    m.appendChild(heading('CUSTOMERS', 'Customers', 'Onboard customers, then assess them. Select the customers the other pages work on. Sign-ins are remembered encrypted on this PC (read-only) - see Security info for exactly where.'));
    var tabs = el('div', { class: 'ptabs', role: 'tablist', 'aria-label': 'Customers sections' }), onboardPanel = el('div', { role: 'tabpanel' }), assessPanel = el('div', { role: 'tabpanel' }), tabBtns = {};
    function setTab(id, persist) {
      if (id !== 'assess') { id = 'onboard'; }
      S.ui.custTab = id; if (persist) { saveUi({ custTab: id }); }
      onboardPanel.hidden = id !== 'onboard'; assessPanel.hidden = id !== 'assess';
      Object.keys(tabBtns).forEach(function (k) { var on = k === id; tabBtns[k].classList.toggle('on', on); tabBtns[k].setAttribute('aria-selected', on ? 'true' : 'false'); });
      if (id === 'assess' && pageRefresh.assessment) { pageRefresh.assessment(); }
    }
    [['onboard', 'Onboard customers'], ['assess', 'Assess customers']].forEach(function (d) { var b = el('button', { type: 'button', role: 'tab', class: 'ptab', text: d[1], onclick: function () { setTab(d[0], true); } }); tabBtns[d[0]] = b; tabs.appendChild(b); });
    m.appendChild(tabs); m.appendChild(onboardPanel); m.appendChild(assessPanel);
    pageBuilders.assessment(assessPanel);
    view.setCustTab = setTab; setTab(S.ui.custTab, false);
    var mo = m; m = onboardPanel;
    m.appendChild(el('div', { class: 'toolbar' }, [btn('+ Sign in to a customer', 'primary', function () { onboardStart('signin'); }), btn('Partner sign-in (GDAP import)', '', function () { onboardStart('partner'); }), btn('Connect Azure for GDAP customers', '', function () { modal('Azure for GDAP customers', 'One Azure sign-in with your PARTNER account reaches the Azure of every GDAP customer: Azure plan (CSP) subscriptions through GDAP / Admin Agents and subscriptions where your partner group has an Azure role. ALSecuro then checks every GDAP customer and shows in the Azure column who has Azure. Nothing is changed.', { ok: 'Sign in and check', cancel: 'Cancel' }).then(function (ok) { if (ok) { act('partner/azure'); } }); }), btn('Load demo customers', '', function () { act('demo'); }), btn('Remove selected', 'danger', function () { var s = needSel(); if (s.length) { act('remove', { tenantIds: s }); } }), btn('Sign out everywhere', '', function () { act('signout'); })]));
    view.gdapBox = el('div'); m.appendChild(view.gdapBox);
    view.custChips = el('div', { class: 'chipbar', role: 'toolbar', 'aria-label': 'Filter customers by status' }); m.appendChild(view.custChips);
    // a filter hides rows: customers selected but hidden by the filter stay selected (only the visible ones change)
    view.tbl = makeTable({ key: 'tenantId', select: 'multi', columns: CUSTCOLS, empty: 'No customers yet. Sign in to a customer, import your GDAP customers, or load the demo customers.', onChange: function (ids) { var vis = {}; (view.custVisible || []).forEach(function (c) { vis[c.tenantId] = true; }); var keep = Object.keys(S.selected || {}).filter(function (i) { return !vis[i]; }); S.selected = {}; keep.concat(ids).forEach(function (i) { S.selected[i] = true; }); persistSelected(); updateChrome(); } });
    m.appendChild(view.tbl.el);
    view.custwarn = el('div'); m.appendChild(view.custwarn);
    m.appendChild(note('Direct customers that need a new sign-in show a Re-authenticate button. GDAP customers never need one - they use your partner sign-in.'));
    m = mo;
  },
  dashboard: function (m) {
    if (window.AsoDash && window.AsoDash.buildDashboardPage) { window.AsoDash.buildDashboardPage(m); return; }
    var head = el('div', { class: 'dashhead' }, [heading('OVERVIEW', 'Security posture across your customers', null), el('div', { class: 'toolbar' }, [btn('Refresh now', 'primary', function () { act('assess', { all: true, skipSignedOut: true, limitToGranted: true }).then(function (r) { if (r && r.ok !== false && !r.message) { toast('Refreshing all signed-in customers in the background - nothing opens, the dashboard updates by itself.'); } }); }), btn('Printable report', '', function () { var w = null; try { w = window.open('about:blank', '_blank'); } catch (e) { w = null; } toast('Building the printable report in the background...'); api('POST', 'dashboard', {}).then(awaitAsync).then(function (r) { if (r && r.ok !== false && r.url) { if (w) { w.location = r.url; } else { location.href = r.url; } } else { try { w.close(); } catch (e) { } toast((r && r.error) || 'The printable report could not be built.', true); } }); }), btn('Reports folder', '', function () { api('POST', 'openfolder', { what: 'reports' }).then(handle); })])]);
    m.appendChild(head);
    m.appendChild(el('h2', { class: 'opsh', text: 'Needs attention' })); view.dops = el('div', { class: 'opsstrip' }); m.appendChild(view.dops); view.dopsSig = null; drawOpsStrip();
    view.dstamp = el('p', { class: 'muted', text: 'Loading...' }); m.appendChild(view.dstamp);
    view.dtiles = el('div', { class: 'tiles wide eq' }); m.appendChild(view.dtiles);
    view.DF = dashState(); view.dfilter = el('div', { class: 'afbar card' }); m.appendChild(view.dfilter); view.dcustom = el('div', { class: 'card dcpanel', style: 'display:none' }); m.appendChild(view.dcustom);
    view.dsections = el('div'); m.appendChild(view.dsections);
    view.ddetail = el('div', { class: 'card detail' }); m.appendChild(view.ddetail);
    view.dalertsBox = el('div'); m.appendChild(view.dalertsBox);
    view.dalerts = makeTable({ key: 'k', search: false, max: 240, columns: [{ k: 'severity', l: 'Severity', t: 'badge', f: function (v) { return alertPretty('severity', v); } }, { k: 'tenant', l: 'Customer' }, { k: 'title', l: 'Alert' }, { k: 'source', l: 'Source', f: function (v) { return alertPretty('source', v); } }, { k: 'ageHours', l: 'Age (h)', num: true }, { k: 'status', l: 'Status', t: 'badge', f: function (v) { return alertPretty('status', v); } }, { k: 'link', l: 'Defender', t: 'link' }], empty: 'No open high-severity alerts.' });
    view.dalertsBox.appendChild(el('h2', { text: 'Critical and high Defender alerts' })); view.dalertsBox.appendChild(view.dalerts.el);
    view.dattnBox = el('div'); m.appendChild(view.dattnBox);
    view.dattnBox.appendChild(el('h2', { text: 'Needs attention now - critical first' }));
    view.dattn = makeTable({ key: 'k', max: 360, columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'catName', l: 'Category' }, { k: 'area', l: 'Area' }, { k: 'title', l: 'Finding' }, { k: 'count', l: 'Items', num: true }, { k: 'detail', l: 'Detail' }, { k: 'rec', l: 'What to do' }, { k: 'tenantId', l: 'Report', render: reportCell }], empty: 'No critical or high findings for this filter. Run an assessment to check again.' });
    view.dattnBox.appendChild(view.dattn.el);
    m.appendChild(el('h2', { text: 'Customers - highest risk first' }));
    view.dcustBox = el('div'); m.appendChild(view.dcustBox);
  },
  undo: function (m) {
    m.appendChild(heading('UNDO / DELETE', 'Undo / Delete', 'Undo what ALSecuro changed, or delete items in a customer tenant. A preview always comes first.'));
    var ron_undo = readOnlyNote(); if (ron_undo) { m.appendChild(ron_undo); }
    function big(title, text, fn) { return el('button', { class: 'bigbtn', type: 'button', onclick: fn }, [el('b', { text: title }), el('span', { text: text })]); }
    m.appendChild(el('div', { class: 'bigbtns' }, [
      big('Undo', 'Takes back what ALSecuro changed: removes what it created and puts changed settings back. Covers deployments, restores, deletes, Purview and Azure remediation. A preview comes first.', subTool('undo', 'undo')),
      big('Delete', 'Deletes or changes items in a customer tenant - Intune, Conditional Access, tenant-wide settings, users, groups, apps, devices, Exchange, Defender and Purview. A copy is kept so Undo can bring most of them back (not Purview objects, devices or apps). A preview comes first.', subTool('undo', 'delete'))]));
    var lrd = lastRunNote('delete', 'Last deletion', function (ids) { openDeleteWizard({ tenantIds: ids }); }); if (lrd) { m.appendChild(lrd); }
  },
  packages: function (m) {
    m.appendChild(heading('POLICIES', 'Remediation / Deployment', 'Deploy the ALSO baseline to your customers safely: Conditional Access policies are created OFF and Intune policies unassigned, so nothing is switched on or assigned until you do it. Every deployment can be undone.'));
    var ron_packages = readOnlyNote(); if (ron_packages) { m.appendChild(ron_packages); }
    function big(title, text, fn) { return el('button', { class: 'bigbtn', type: 'button', onclick: fn }, [el('b', { text: title }), el('span', { text: text })]); }
    m.appendChild(el('div', { class: 'bigbtns' }, [
      big('Automatic - by licence', 'All ALSO policies for Entra, Intune, Defender, Purview, Azure and tenant-wide settings. ALSecuro scans each customer\u2019s tenant and licences and recommends what can be deployed and what cannot. You tick what to include; a preview comes before anything changes.', subTool('packages', 'auto')),
      big('Manually', 'You pick the ALSO packages yourself, and their tier (Business Premium, E5 and so on) - for example only Windows, only Conditional Access or only Defender for Office 365. A preview comes before anything changes.', subTool('packages', 'manual')),
      big('Import your own JSON files', 'Your own policy JSON files for Intune, Defender and Entra (Conditional Access): choose a folder, compare it with the customers and deploy what is missing.', subTool('packages', 'import'))]));
    m.appendChild(baselineCard());
    var lr = lastRunNote('deploy', 'Last deployment', function (ids, v) { openDeployWizard({ mode: v.mode === 'manual' ? 'manual' : 'auto', fixedMode: true, tenantIds: ids, title: v.mode === 'manual' ? 'Manual deployment' : 'Automatic deployment - by licence' }); }); if (lr) { m.appendChild(lr); }
    m.appendChild(el('p', { class: 'muted', text: 'Policies come from the ALSO GitHub repositories (see the status line at the bottom for the last sync).' }));

  },
  activityHistory: function (m) {
    m.appendChild(el('p', { class: 'muted', text: 'The full report per customer: every assessment with its findings and detailed tables (admins, apps and permissions, MFA, devices, Conditional Access, alerts, tenant settings), score history and remediation restore points. Reports are rebuilt from the latest results every time you open one.' }));
    view.RF = repState(); view.rfBar = el('div', { class: 'afbar card' }); m.appendChild(view.rfBar); view.repCats = []; drawRepFilter(); var rv = view; api('GET', 'categories').then(function (r) { if (view !== rv) { return; } view.repCats = (r && r.categories) || []; drawRepFilter(); });
    view.rep = makeTable({ key: 'tenantId', select: 'single', max: 260, columns: [{ k: 'name', l: 'Customer' }, { k: 'score', l: 'Findings score (100 = no findings)', t: 'score', go: function (r) { openReport(r.tenantId); } }, { k: 'critical', l: 'Critical', num: true, go: function (r) { openReport(r.tenantId); } }, { k: 'high', l: 'High', num: true, go: function (r) { openReport(r.tenantId); } }, { k: 'lastAssessed', l: 'Last assessed', render: lastAssessedCell }, { k: 'tenantId', l: 'Report', render: reportCell }], empty: 'No customers yet.', onChange: function (ids) { if (ids.length) { openReport(ids[0]); } } });   // reports always open in their own browser tab
    m.appendChild(view.rep.el);
    view.repbar = el('div', { class: 'toolbar' }); m.appendChild(view.repbar);
    view.repframe = el('iframe', { class: 'iframe tall', title: 'Customer report', sandbox: 'allow-scripts allow-popups allow-popups-to-escape-sandbox allow-downloads allow-modals allow-top-navigation-by-user-activation' });   /* the report runs without access to the console's API */ view.repbox = el('div', { class: 'card flush', style: 'display:none' }, [view.repframe]); m.appendChild(view.repbox);
    m.appendChild(healthCard());
    if (window.AsoDash && window.AsoDash.enhanceReportsPage) { window.AsoDash.enhanceReportsPage(m); }
  },
  docs: function (m) {
    m.appendChild(heading('DOCUMENTATION', 'Document customer configuration', 'Create a complete, setting-level document of what is configured in a customer tenant.'));
    m.appendChild(workspaceOverview([
      ['docs', 'Configuration', 'Read-only', 'Document the selected customer configuration.'],
      ['docs', 'Export formats', 'Word & print / PDF', 'Use your documentation branding from Settings.'],
      ['activity', 'Change reports', 'Local history', 'Build reports from changes recorded on this PC.']
    ]));
    view.dsel2 = makeTable({ key: 'tenantId', select: 'multi', max: 220, columns: [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }], empty: 'No customers yet.' });
    view.docs = makeTable({ key: 'name', max: 420, columns: [{ k: 'customer', l: 'Customer' }, { k: 'name', l: 'File' }, { k: 'kind', l: 'Format' }, { k: 'sizeKB', l: 'KB', num: true }, { k: 'modifiedUtc', l: 'Created' }, { k: 'url', l: 'Open', render: function (td, r) { var pdf = r.kind.indexOf('PDF') === 0; td.appendChild(el('a', { href: r.url + (pdf ? '#print' : ''), target: '_blank', rel: 'noopener noreferrer', text: pdf ? 'Open and save as PDF' : 'Download Word file' })); } }], empty: 'No documents yet.' });
    m.appendChild(card([el('h2', { text: 'Customer configuration' }), el('p', { class: 'muted', text: 'Documents the configuration of the ticked customers at setting level: every Conditional Access policy (users, apps, conditions, grant and session controls with names resolved), every Intune / Defender policy (compliance, device configuration, settings catalog and endpoint security with readable setting names and values, app protection) with its assignments, the tenant-wide settings and - for customers with Azure - the Azure settings. Output: a Word file and a print-ready page you can save as PDF. Read-only.' }), view.dsel2.el, el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Create documentation for ticked customers', 'primary', function () { var s = view.dsel2.selected(); if (!s.length) { toast('Tick one or more customers.', true); return; } act('docs/build', { tenantIds: s }).then(function () { setTimeout(function () { pageRefresh.docs(); }, 4000); }); }), btn('Select all', '', function () { view.dsel2.selectAll(); }), btn('Refresh list', '', function () { pageRefresh.docs(); })])]));
    m.appendChild(card([el('h2', { text: 'Generated documents' }), view.docs.el]));
    // change report: what ALSecuro changed, per run and customer, from the history on this PC
    var cr = card([el('h2', { text: 'Change report' }), el('p', { class: 'muted', text: 'One document for the runs you tick: per customer what was created, changed and deleted, and what was undone since - for your own records or for the customer. It is built from the change history on this computer; nothing is read from Microsoft and nothing is sent anywhere.' })]); m.appendChild(cr);
    var ht = makeTable({ key: 'id', select: 'multi', max: 300, columns: [{ k: 'when', l: 'When' }, { k: 'tenant', l: 'Customer' }, { k: 'what', l: 'Run' }, { k: 'createdN', l: 'Created', num: true }, { k: 'changedN', l: 'Changed', num: true }, { k: 'deletedN', l: 'Deleted', num: true }, { k: 'status', l: 'Status', t: 'badge' }], empty: 'No changes were made with ALSecuro yet.' });
    var made = makeTable({ key: 'name', search: false, max: 200, columns: [{ k: 'created', l: 'Created' }, { k: 'name', l: 'File' }, { k: 'url', l: 'Open', render: function (td, r) { td.appendChild(el('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer', text: 'Open (print or save as PDF)' })); td.appendChild(document.createTextNode('   ')); td.appendChild(el('a', { href: r.csv, target: '_blank', rel: 'noopener noreferrer', text: 'CSV' })); } }], empty: 'No change report yet.' });
    function loadMade() { api('GET', 'changereports').then(function (r) { made.set((r && r.rows) || []); }); }
    cr.appendChild(el('div', { class: 'toolbar' }, [btn('Create change report', 'primary', function () { var ids = ht.selected(); if (!ids.length) { toast('Tick the runs to include first.', true); return; } act('changereport', { ids: ids }).then(function (r) { if (r && r.ok !== false && r.url) { window.open(r.url, '_blank', 'noopener'); loadMade(); } }); }), btn('Tick the last 30 days', 'sm', function () { var lim = Date.now() - 30 * 86400000; ht.setSelected(histRows.filter(function (x) { return new Date(x.whenUtc) >= lim; }).map(function (x) { return x.id; })); })]));
    var histRows = []; cr.appendChild(ht.el); cr.appendChild(el('h3', { text: 'Created reports' })); cr.appendChild(made.el);
    api('GET', 'history').then(function (r) { histRows = (r && r.rows) || []; ht.set(histRows); }); loadMade();
    m.appendChild(evidenceCard());
  },
  vulns: function (m) {
    m.appendChild(heading('MONITORING', 'Vulnerabilities across customers', 'Critical and high vulnerabilities (CVEs) that Microsoft Defender Vulnerability Management finds on your customers’ devices. Customers without Defender for Endpoint / Defender Vulnerability Management are skipped automatically.'));
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh now', 'primary', function () { var s = selIds(); act('assess', { tenantIds: s, all: !s.length, ids: ['Vulnerabilities', 'SecureScore'], skipSignedOut: true }); })]));
    view.vtiles = el('div', { class: 'tiles wide' }); m.appendChild(view.vtiles);
    view.vdetail = el('div', { class: 'detail' }); m.appendChild(view.vdetail);   // a clicked box shows its details here (like the dashboard and the customer reports)
    m.appendChild(el('h2', { text: 'Customers - most critical first' }));
    view.vcust = makeTable({ key: 'tenantId', columns: [{ k: 'name', l: 'Customer' }, { k: 'critical', l: 'Critical CVEs', num: true, render: hot('critical', 'hotc') }, { k: 'high', l: 'High CVEs', num: true, render: hot('high', 'hoth') }, { k: 'exploitable', l: 'With known exploit', num: true, render: hot('exploitable', 'hotc') }, { k: 'devicesCritical', l: 'Devices with a critical CVE', num: true }, { k: 'exposedDevices', l: 'Devices with any CVE', num: true }, { k: 'state', l: 'Status' }, { k: 'updated', l: 'Updated' }, { k: 'tenantId', l: 'Report', render: reportCell }], empty: 'No customers yet.' });
    m.appendChild(view.vcust.el);
    m.appendChild(el('h2', { text: 'Vulnerabilities to fix first (known exploit, then CVSS)' }));
    view.vcves = makeTable({ key: 'cve', max: 420, columns: [{ k: 'cve', l: 'CVE' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'cvss', l: 'CVSS', num: true }, { k: 'exploit', l: 'Exploit available' }, { k: 'customers', l: 'Customers', num: true }, { k: 'devices', l: 'Exposed devices', num: true }, { k: 'software', l: 'Software' }, { k: 'description', l: 'Description' }], empty: 'No critical or high vulnerabilities found.' });
    m.appendChild(view.vcves.el);
    m.appendChild(el('h2', { text: 'Top vulnerable software' }));
    view.vsoft = makeTable({ key: 'software', max: 320, columns: [{ k: 'software', l: 'Software' }, { k: 'vendor', l: 'Vendor' }, { k: 'critical', l: 'Critical CVEs', num: true }, { k: 'high', l: 'High CVEs', num: true }, { k: 'devices', l: 'Devices', num: true }, { k: 'customers', l: 'Customers', num: true }], empty: 'Nothing to show.' });
    m.appendChild(view.vsoft.el);
    m.appendChild(el('h2', { text: 'Most vulnerable devices' }));
    view.vdev = makeTable({ key: 'k', max: 320, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'device', l: 'Device' }, { k: 'os', l: 'OS' }, { k: 'critical', l: 'Critical CVEs', num: true }, { k: 'high', l: 'High CVEs', num: true }], empty: 'Nothing to show.' });
    m.appendChild(view.vdev.el);
  },
  alerts: function (m) {
    m.appendChild(heading('MONITORING', 'Defender alerts across customers', 'Pulled automatically from every signed-in customer’s Microsoft Defender XDR - new alerts are fetched every ~90 seconds and new high and critical ones pop up here. Filter like in the Defender portal: customer, status, severity, sources, category, classification, assigned to, time range. Read-only.'));
    view.AF = alertState(); view.asum = el('p', { class: 'muted' }); view.afBar = el('div', { class: 'afbar card' });
    view.alerts = makeTable({ key: 'k', max: 560, columns: [{ k: 'severity', l: 'Severity', t: 'badge', f: function (v) { return alertPretty('severity', v); } }, { k: 'tenant', l: 'Customer' }, { k: 'title', l: 'Alert' }, { k: 'status', l: 'Status', t: 'badge', f: function (v) { return alertPretty('status', v); } }, { k: 'source', l: 'Service source', f: function (v) { return alertPretty('source', v); } }, { k: 'detectionSource', l: 'Detection source', f: function (v) { return v ? alertPretty('detectionSource', v) : ''; } }, { k: 'category', l: 'Category', f: function (v) { return v ? alertPretty('category', v) : ''; } }, { k: 'created', l: 'Created' }, { k: 'ageHours', l: 'Age (h)', num: true }, { k: 'assignedTo', l: 'Assigned to' }, { k: 'classification', l: 'Classification', f: function (v) { return v ? alertPretty('classification', v) : ''; } }, { k: 'determination', l: 'Determination', f: function (v) { return v ? alertPretty('determination', v) : ''; } }, { k: 'threat', l: 'Threat' }, { k: 'assets', l: 'Impacted assets' }, { k: 'incidentId', l: 'Incident' }, { k: 'link', l: 'Defender', t: 'link' }], empty: 'No alerts match the filters (or no alert data yet - it appears within a minute of signing in).' });
    // desktop notifications: the button shows the real state and sits on the right of the toolbar (it was cramped against Export CSV)
    var nState = function () { return !window.Notification ? 'none' : Notification.permission; };
    var nb = btn('', 'sm', function () {
      if (nState() === 'none') { toast('This browser does not support desktop notifications.', true); return; }
      if (nState() === 'denied') { toast('Notifications are blocked for this page in the browser. Allow them in the site settings (lock icon in the address bar), then reload.', true); return; }
      if (nState() === 'granted') { try { new Notification('ALSecuro', { body: 'Test: desktop notifications work. New high and critical alerts appear like this.' }); } catch (e) { } return; }
      Notification.requestPermission().then(function (p) { toast(p === 'granted' ? 'Desktop notifications on for new high and critical alerts.' : 'Notifications were not allowed.', p !== 'granted'); upd(); });
    });
    function upd() { var st = nState(); nb.textContent = st === 'granted' ? '🔔 Desktop notifications on - send a test' : st === 'denied' ? '🔕 Desktop notifications blocked' : st === 'none' ? 'Desktop notifications not supported' : '🔔 Turn on desktop notifications'; }
    upd();
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh now', '', function () { act('alerts/refresh', { tenantIds: selIds(), all: !selIds().length }); }), alertPresetBtn('open', 'Open'), alertPresetBtn('high', 'High and critical, open'), alertPresetBtn('unassigned', 'Unassigned'), alertPresetBtn('new24', 'New in 24 h'), alertPresetBtn('all', 'All'), btn('Export CSV', 'sm', exportAlertsCsv), el('span', { style: 'flex:1 1 auto' }), nb]));
    m.appendChild(view.afBar); m.appendChild(view.asum); m.appendChild(view.alerts.el);
  },
  incidents: function (m) {
    m.appendChild(heading('THREAT DETECTION', 'Defender XDR incidents across customers', 'Incidents grouped by Microsoft Defender XDR for every signed-in customer. Read-only: ALSecuro never changes an incident. Data refreshes together with the alerts (about every 90 seconds).'));
    view.IF = incState(); view.incSum = el('p', { class: 'muted' }); view.ifBar = el('div', { class: 'afbar card' }); view.incCards = el('div', { class: 'incstats' }); view.incState = el('div', {});
    view.inc = makeTable({ key: 'k', max: 560, columns: [{ k: 'severity', l: 'Severity', t: 'badge', f: function (v) { return alertPretty('severity', v); } }, { k: 'name', l: 'Incident' }, { k: 'tenant', l: 'Customer' }, { k: 'status', l: 'Status', t: 'badge', f: function (v) { return incPretty('status', v); } }, { k: 'classification', l: 'Classification / determination', f: function (v, r) { return incClass(r); } }, { k: 'assignedTo', l: 'Assigned to' }, { k: 'alertCount', l: 'Alerts', num: true }, { k: 'created', l: 'Created' }, { k: 'updated', l: 'Last updated' }, { k: 'link', l: 'Defender', t: 'link' }, { k: 'id', l: 'Details', render: function (td, r) { td.appendChild(btn('View details', 'sm', function () { incDetail(r); })); } }], empty: 'No incidents match the filters (or no incident data yet - it appears within a minute of signing in).' });
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh now', '', function () { act('alerts/refresh', { tenantIds: selIds(), all: !selIds().length }); }), btn('Export CSV', 'sm', exportIncidentsCsv)]));
    m.appendChild(view.incCards); m.appendChild(view.incState); m.appendChild(view.ifBar); m.appendChild(view.incSum); m.appendChild(view.inc.el);
  },
  clone: function (m) {
    m.appendChild(heading('CONFIGURATION AS CODE', 'Clone & Backup', 'Copy a well configured customer (golden tenant) to other customers, or back up and restore a customer. You see every difference before anything changes, nothing is deleted, and every change can be undone.'));
    var ron_clone = readOnlyNote(); if (ron_clone) { m.appendChild(ron_clone); }
    function big(title, text, fn) { return el('button', { class: 'bigbtn', type: 'button', onclick: fn }, [el('b', { text: title }), el('span', { text: text })]); }
    m.appendChild(el('div', { class: 'bigbtns' }, [
      big('1  Create golden tenant', 'Pick ONE well configured customer and save a portable snapshot of its configuration (read-only).', subTool('clone', 'golden')),
      big('2  Compare and apply golden', 'Choose a golden configuration and the customers to compare with, review the differences and apply what is missing.', subTool('clone', 'compare')),
      big('3  Back up customers', 'Choose a trusted location, pick customers and save an exact copy of their configuration.', subTool('clone', 'backup')),
      big('4  Restore from a backup', 'Choose a customer and one of its backups, compare it with the live tenant and bring back what changed or was deleted.', subTool('clone', 'restore')),
      big('Undo', 'Undo a previous apply or restore. A preview comes first.', subTool('clone', 'undo')),
      big('Golden configurations', 'Import, export or delete golden configuration files.', subTool('clone', 'manage'))]));
    view.bkloc = el('p', { class: 'muted', text: '' }); m.appendChild(view.bkloc);
    var bks = card([el('h2', { text: 'Backup status' }), el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(bks);
    api('GET', 'backups/status').then(function (r) {
      if (!r || r.ok === false || !bks.isConnected) { return; } var rows = r.rows || []; bks.textContent = ''; bks.appendChild(el('h2', { text: 'Backup status' }));
      var old = rows.filter(function (x) { return x.days < 0 || x.days > 30; });
      bks.appendChild(note(rows.length ? (old.length ? old.length + ' of ' + rows.length + ' customer(s) have no backup in the last 30 days.' : 'Every customer has a backup from the last 30 days.') : 'No customers yet.', old.length ? 'warn' : 'ok'));
      if (old.length) { bks.appendChild(el('div', { class: 'toolbar' }, [btn('Back up these ' + old.length + ' customer(s)', 'primary', function () { openBackupWizard({ tenantIds: old.map(function (x) { return x.tenantId; }) }); })])); }
      var outs = rows.filter(function (x) { return x.outside > 0; }), errs = rows.filter(function (x) { return x.error; }), dmg = rows.filter(function (x) { return (x.keptDamaged || []).length; });
      if (outs.length) { bks.appendChild(note(outs.length + ' customer(s) were changed outside ALSecuro between their two newest backups: ' + outs.slice(0, 5).map(function (x) { return x.name + ' (' + x.outside + ')'; }).join(', ') + (outs.length > 5 ? ' ...' : '') + '. Tick a customer and press "Show what changed".', 'warn')); }
      if (errs.length) { bks.appendChild(note('The last scheduled backup failed for ' + errs.length + ' customer(s): ' + errs.slice(0, 3).map(function (x) { return x.name + ' - ' + x.error; }).join(' | ') + '. It is tried again after 6 hours. No older backup was removed.', 'warn')); }
      if (dmg.length) { bks.appendChild(note('Kept although older than the retention: ' + dmg.map(function (x) { return x.name + ': ' + x.keptDamaged.join(', '); }).join(' | ') + '. These scheduled backups are damaged or were changed after they were saved - check them and delete them yourself.', 'warn')); }
      var bt = makeTable({ key: 'tenantId', select: 'multi', search: rows.length > 12, max: 320, columns: [{ k: 'name', l: 'Customer' }, { k: 'last', l: 'Last backup' }, { k: 'age', l: 'Age', t: 'badge' }, { k: 'kind', l: 'Made' }, { k: 'next', l: 'Next scheduled' }, { k: 'chg', l: 'Changed since the backup before' }, { k: 'ret', l: 'Removed by retention', num: true }] });
      bt.set(rows.map(function (x) { x.age = x.days < 0 ? 'No backup' : x.days === 0 ? 'Today' : x.days + ' day(s)'; if (!x.last) { x.last = '-'; } x.chg = x.changes === null || x.changes === undefined ? '' : x.changes === 0 ? 'Nothing' : x.changes + ' item(s), ' + x.outside + ' not by ALSecuro'; x.ret = x.removed || ''; return x; }).sort(function (a, b) { return (b.outside || 0) - (a.outside || 0) || (b.days < 0 ? 99999 : b.days) - (a.days < 0 ? 99999 : a.days); }));
      bks.appendChild(el('div', { class: 'toolbar' }, [btn('Show what changed', '', function () { var s2 = bt.selected(); if (s2.length !== 1) { toast('Tick exactly one customer.', true); return; } backupChanges(s2[0]); }), btn('Back up the ticked customers', '', function () { var s2 = bt.selected(); if (!s2.length) { toast('Tick customers first.', true); return; } openBackupWizard({ tenantIds: s2 }); })]));
      bks.appendChild(bt.el);
      bks.appendChild(el('p', { class: 'muted', text: 'Read from the backup files in the backup location on this PC. ' + (r.days > 0 ? 'Scheduled: every signed-in customer is backed up ' + r.days + ' day(s) after its newest backup, while ALSecuro is open and idle, with the read sign-in only. The newest ' + r.keep + ' scheduled backups per customer are kept; backups you made by hand are never removed by the schedule, and neither is the newest backup of a customer. Change it in config\\app.json (backupSchedule.days, backupSchedule.keep; days 0 switches it off).' : 'The backup schedule is switched off (config\\app.json, backupSchedule.days).') + ' "Changed since the backup before" compares the two newest backups on this PC - it shows what changed in the customer between them, and which of it was done with ALSecuro.' }));
    });
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Open golden folder', 'sm', function () { api('POST', 'openfolder', { what: 'golden' }).then(handle); })]));
  },
  assessment: function (m) {
    m.appendChild(el('p', { class: 'sub', text: 'One security score per customer: tenant-wide settings (including email authentication), apps and permissions, admin roles, MFA, inactive users, devices, Conditional Access, licences and Defender alerts. Azure is added automatically for customers that have subscriptions. Assessments also refresh in the background. The selection is shared with Onboard customers.' }));
    var checks = el('div', { class: 'checks' }); view.ac = {}; var saved = S.ui.assess || {};
    ((S.state && S.state.assessments) || []).forEach(function (a) { var c = check(a.title, saved[a.id] !== false); c.input.onchange = function () { var o = {}; Object.keys(view.ac).forEach(function (k) { o[k] = view.ac[k].checked; }); saveUi({ assess: o }); }; view.ac[a.id] = c.input; checks.appendChild(c.el); });
    function run(all) { var ids = Object.keys(view.ac).filter(function (k) { return view.ac[k].checked; }); if (!ids.length) { toast('Tick at least one section to assess.', true); return; } var s = all ? [] : needSel(); if (!all && !s.length) { return; } act('assess', { tenantIds: s, all: all, ids: ids, skipSignedOut: true }); }
    m.appendChild(card([el('div', { class: 'toolbar' }, [btn('Assess selected customers', 'primary', function () { run(false); }), btn('Assess all customers', '', function () { run(true); }), btn('Open dashboard', '', function () { location.hash = '#dashboard?view=overview'; })]), el('details', {}, [el('summary', { text: 'Choose what to assess (all selected by default)' }), checks]), el('p', { class: 'muted', text: 'Read-only. Takes a few minutes per customer. Customers that need a re-authentication are skipped and flagged.' })]));
    view.saWarn = el('div'); m.appendChild(view.saWarn);
    var pctCell = function (field, reasonField) {
      return function (td, row) {
        var v = row[field];
        if (v === null || v === undefined || v === '') {
          var sp = el('span', { class: 'muted', text: 'n/a', title: (reasonField && row[reasonField]) || 'No data available yet.' });
          td.appendChild(sp);
        } else {
          td.textContent = v + '%';
        }
      };
    };
    var numOrNa = function (field) {
      return function (td, row) {
        var v = row[field];
        if (v === null || v === undefined || v === '') { td.appendChild(el('span', { class: 'muted', text: 'n/a', title: 'Not assessed yet.' })); }
        else { td.textContent = String(v); }
      };
    };
    var whenCell = function (td, row) {
      td.appendChild(document.createTextNode(row.when || 'n/a'));
      if (row.stale) { td.appendChild(document.createTextNode(' ')); td.appendChild(el('span', { class: 'badge b-warn', text: 'Stale' })); }
      if (row.refreshError) { td.appendChild(document.createTextNode(' ')); td.appendChild(el('span', { class: 'badge b-bad', text: 'Error', title: row.refreshError })); }
    };
    var cols = [
      { k: 'name', l: 'Customer' },
      { k: 'secureScore', l: 'Microsoft Secure Score %', num: true, render: pctCell('secureScore', 'secureScoreReason') },
      { k: 'm365Score', l: 'ALSecuro Score M365 %', num: true, render: pctCell('m365Score', 'm365Reason') },
      { k: 'settings', l: 'Tenant settings with drift', num: true, render: numOrNa('settings') },
      { k: 'hasAzure', l: 'Azure' },
      { k: 'azure', l: 'Azure findings', num: true },
      { k: 'covers', l: 'Covers' },
      { k: 'when', l: 'Last run', render: whenCell },
      { k: 'tenantId', l: 'Report', render: reportCell }
    ];
    view.sa = makeTable({ key: 'tenantId', columns: cols, empty: 'No assessment yet. Click Assess.' });
    m.appendChild(el('h2', { text: 'Results per customer' })); m.appendChild(view.sa.el);
  },
  security: function (m) {
    m.appendChild(heading('SECURITY INFO', 'Security and data locations', 'ALSecuro runs only on this computer. This page shows exactly where data and sign-in tokens are stored, what is kept in memory only, and what ever leaves the PC.'));
    m.appendChild(workspaceOverview([
      ['security', 'Data locations', 'On this computer', 'Review local storage and outbound connections below.'],
      ['security', 'Access requirements', 'Permissions & roles', 'Both must allow an action before it can run.'],
      ['security', 'Sign-ins for changes', 'Memory only', 'Read sign-ins have separate storage settings.']
    ]));
    view.sec = el('div', { class: 'workspace-sections' }, [el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(view.sec);
    var perm = card([el('h2', { text: 'Permissions and GDAP roles' }), el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(perm);
    var many = card([el('h2', { text: 'Changes for many customers' }),
      el('p', { class: 'muted', text: 'Deploy, Delete, Undo and Compare/Apply can run for several customers in one go. Before the run a table shows per customer whether it is ready and why not. The ready customers run, the others are listed as not started. With more than one customer the change first runs for ONE customer you pick; you look at the result and then start the rest. A run stops by itself when 3 customers in a row fail completely.' }),
      el('h3', { text: 'Three ways a customer gets ready' }),
      el('ul', {}, [
        el('li', { text: 'GDAP customer with the ALSecuro write app approved: ONE partner sign-in covers all of them. The approval is done once, for many customers in one run, through Partner Center (Settings, or the button in the readiness table). Microsoft still checks your GDAP roles on every change.' }),
        el('li', { text: 'GDAP customer where your GDAP roles do not cover a kind of change: the covered kinds run, the others are skipped and named with the role that is missing. A sign-in with an admin of the customer covers them too.' }),
        el('li', { text: 'Direct customer, or GDAP without the write app: one sign-in with an admin of the customer (Microsoft Graph Command Line Tools). Several customers are asked one after the other; a failed or cancelled sign-in only leaves that customer out.' })]),
      el('h3', { text: 'What is stored' }),
      el('p', { class: 'muted', text: 'Nothing for changes. Sign-ins for changes are kept in memory only and never written to disk. The partner sign-in for changes ends by itself after 60 minutes without a change (config\\app.json, changes.partnerSignInMinutes), when ALSecuro quits, or with "End the sign-ins for changes" in Settings.' }),
      el('h3', { text: 'Remove the write app from a customer' }),
      el('p', { class: 'muted', text: 'In the customer\'s Microsoft Entra admin center: Enterprise applications, open the ALSecuro write app (the Write app ID is shown in Settings) and delete it. ALSecuro then asks for approval again before the next change for that customer.' }),
      note('Not yet verified against Microsoft: the GDAP route (partner sign-in to the write app, changes in a customer through it, approval through Partner Center) is built on Microsoft\'s documented methods and tested with stand-ins only. Test it with one test customer before you rely on it. The sign-in per customer is the route that was tested on real tenants.', 'warn')]);
    m.appendChild(many);
    m.appendChild(onboardingCard());
    m.appendChild(teamCard());
    api('GET', 'permissions').then(function (r) {
      if (!r || r.ok === false) { return; } perm.textContent = '';
      perm.appendChild(el('h2', { text: 'Permissions and GDAP roles' }));
      perm.appendChild(el('p', { class: 'muted', text: 'Two things must allow every action: the Microsoft permissions of the ALSecuro app (approved once per customer - read permissions at onboarding, write permissions only when you change something), and the role of the admin who signs in. For GDAP customers that role comes from the GDAP relationship. ' + (r.gdapNote || '') }));
      perm.appendChild(el('h3', { text: 'GDAP roles per feature (least privilege)' }));
      var g = makeTable({ key: 'k', search: false, max: 600, columns: [{ k: 'feature', l: 'Feature' }, { k: 'roles', l: 'GDAP / Azure role' }, { k: 'note', l: 'Note' }] }); g.set((r.gdap || []).map(function (x, i) { x.k = i; return x; })); perm.appendChild(g.el);
      perm.appendChild(el('h3', { text: 'Read permissions (Microsoft Graph, delegated) - ' + r.onboarding + ' asked once at onboarding' }));
      perm.appendChild(el('p', { class: 'muted', text: 'Always: ' + r.base }));
      var rt = makeTable({ key: 'section', search: false, max: 600, columns: [{ k: 'section', l: 'Section' }, { k: 'scopes', l: 'Permissions' }] }); rt.set(r.read || []); perm.appendChild(rt.el);
      perm.appendChild(el('h3', { text: 'Write permissions - asked only when that kind of change is made' }));
      var wt = makeTable({ key: 'type', search: true, max: 600, columns: [{ k: 'type', l: 'Kind of change' }, { k: 'scopes', l: 'Permissions' }] }); wt.set(r.write || []); perm.appendChild(wt.el);
    });
  },
  activity: function (m) {
    m.appendChild(heading('ACTIVITY', 'Activity log', 'Changes, information and diagnostics recorded by this ALSecuro instance.'));
    m.appendChild(workspaceOverview([
      ['activity', 'Recorded activity', 'This instance', 'Local records, not a complete Microsoft audit.'],
      ['activity', 'Change verification', 'SHA-256 chain', 'Check the chain; review its limits below.'],
      ['activity', 'Technical messages', 'Separate views', 'Job information and diagnostics are not change audits.']
    ]));
    var tabs = el('div', { class: 'toolbar workspace-tabs', 'aria-label': 'Activity views' }), content = el('div');
    function open(which) {
      content.textContent = ''; tabs.textContent = '';
      ACT_CATS.forEach(function (name) { var tab = btn(name, name === which ? 'primary' : '', function () { open(name); }); tab.setAttribute('aria-pressed', name === which ? 'true' : 'false'); tabs.appendChild(tab); });
      if (which === 'All activity') { content.appendChild(activitySummary(open)); return; }
      if (which === 'Assessments & history') { pageBuilders.activityHistory(content); pageRefresh.activity(); return; }
      if (which === 'Remediation progress') { content.appendChild(remediationProgressCard()); return; }
      if (which === 'Changes') { content.appendChild(changeLogCard()); return; }
      var box = card([el('h2', { text: which }), el('p', { class: 'muted', text: 'Loading...' })]); content.appendChild(box);
      if (which === 'Information') {
        api('GET', 'messages').then(function (r) {
          box.textContent = ''; box.appendChild(el('h2', { text: 'Information' }));
          box.appendChild(el('p', { class: 'muted', text: 'Recent job history on this instance, limited to 200 jobs. This is not a complete change audit.' }));
          if (!r || r.ok === false) { box.appendChild(note('Job history could not be loaded.', 'warn')); return; }
          var t = makeTable({ key: 'id', columns: [{ k: 'started', l: 'Started' }, { k: 'name', l: 'Job' }, { k: 'outcome', l: 'Outcome' }, { k: 'summary', l: 'Summary' }], empty: 'No job history.' });
          t.set((r.jobs || []).map(function (j, i) { return { id: i, started: j.started, name: j.name, outcome: j.outcome || j.state, summary: j.summary }; })); box.appendChild(t.el);
        }).catch(function () { box.textContent = 'Job history could not be loaded.'; });
      } else {
        api('GET', 'log?pos=0').then(function (r) {
          box.textContent = ''; box.appendChild(el('h2', { text: 'Diagnostics' }));
          box.appendChild(el('p', { class: 'muted', text: 'Recent technical messages from today on this instance. This is not a complete change audit.' }));
          if (!r || r.ok === false) { box.appendChild(note('Diagnostics could not be loaded.', 'warn')); return; }
          box.appendChild(el('pre', { class: 'log', text: r.text || 'No diagnostics today.' }));
        }).catch(function () { box.textContent = 'Diagnostics could not be loaded.'; });
      }
    }
    var cm = /[?&]cat=(history|remediation|changes|information|diagnostics|all)(?:&|$)/.exec(location.hash); var CAT = { history: 'Assessments & history', remediation: 'Remediation progress', changes: 'Changes', information: 'Information', diagnostics: 'Diagnostics', all: 'All activity' };
    m.appendChild(tabs); m.appendChild(content); open(cm ? CAT[cm[1]] : 'All activity');
  },
  settings: function (m) {
    m.appendChild(heading('SETTINGS', 'Settings', 'Policy sync and thresholds. Activity and security information have their own pages.'));
    m.appendChild(workspaceOverview([
      ['settings', 'Preferences & branding', 'Local workspace', 'Manage this installation and new document exports.'],
      ['packages', 'Policy repositories', 'One-way sync', 'Download the ALSO policy sources from GitHub.'],
      ['activity', 'API diagnostics', 'Session counters', 'In-memory metrics reset when ALSecuro restarts.']
    ]));
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Security and data locations', '', function () { location.hash = '#security'; })]));
    view.set = el('div', { class: 'workspace-sections' }, [el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(view.set);
    view.src = makeTable({ key: 'Id', search: false, columns: [{ k: 'Name', l: 'Policy repository (GitHub)' }, { k: 'Repo', l: 'Repository' }, { k: 'Type', l: 'Type' }, { k: 'Commit', l: 'Commit' }, { k: 'Cached', l: 'Cached' }] });
    view.sinfo = el('span', { class: 'muted' });
    m.appendChild(card([el('h2', { text: 'Policy repositories and licensing guides' }), el('p', { class: 'muted', text: 'One-way sync from GitHub.' }), view.src.el, el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Sync policies now', 'primary', function () { act('sync', { force: true }); }), view.sinfo])]));
    // API diagnostics: counters of this app's own Microsoft calls since start (no data, no tokens; paths without query)
    var ms = function (td, r, k) { td.textContent = r[k] === undefined || r[k] === null ? '' : Number(r[k]).toLocaleString() + ' ms'; };
    view.apiInfo = el('p', { class: 'muted', text: 'Loading...' });
    view.apiSvc = makeTable({ key: 'service', search: false, empty: 'No Microsoft calls since ALSecuro started.', columns: [{ k: 'service', l: 'Service' }, { k: 'calls', l: 'Calls' }, { k: 'failed', l: 'Failed' }, { k: 'avgMs', l: 'Average', render: function (td, r) { ms(td, r, 'avgMs'); } }, { k: 'maxMs', l: 'Slowest', render: function (td, r) { ms(td, r, 'maxMs'); } }, { k: 'throttled', l: 'Throttled (429)' }, { k: 'errors4xx', l: '4xx' }, { k: 'errors5xx', l: '5xx' }, { k: 'network', l: 'Network' }, { k: 'retried', l: 'Retries' }] });
    view.apiTen = makeTable({ key: 'tenant', search: false, max: 25, empty: 'No calls per customer yet.', columns: [{ k: 'tenant', l: 'Customer' }, { k: 'calls', l: 'Calls' }, { k: 'failed', l: 'Failed' }, { k: 'throttled', l: 'Throttled (429)' }] });
    view.apiSlow = makeTable({ key: 'k', search: false, empty: 'No calls yet.', columns: [{ k: 'service', l: 'Service' }, { k: 'method', l: 'Method' }, { k: 'path', l: 'Path (no query)' }, { k: 'ms', l: 'Duration', render: function (td, r) { ms(td, r, 'ms'); } }, { k: 'status', l: 'Status' }] });
    m.appendChild(card([el('h2', { text: 'API diagnostics' }), view.apiInfo, view.apiSvc.el,
      el('details', { style: 'margin-top:8px' }, [el('summary', { text: 'Per customer and slowest calls' }), el('h3', { text: 'Per customer (top 25)' }), view.apiTen.el, el('h3', { text: 'Slowest calls' }), view.apiSlow.el]),
      el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Refresh', 'sm', function () { loadApiDiag(); })])]));
  }
};

function loadApiDiag() {
  api('GET', 'diagnostics/api').then(function (r) {
    if (!view.apiSvc || !document.body.contains(view.apiSvc.el)) { return; }
    if (!r || r.ok === false || !r.metrics) { view.apiInfo.textContent = 'API diagnostics are not available: ' + ((r && r.error) || 'no answer'); return; }
    var x = r.metrics; view.apiInfo.textContent = 'Microsoft calls made by this ALSecuro window since ' + new Date(x.sinceUtc).toLocaleString() + '. Counted in memory only (no data, no tokens) and reset when ALSecuro restarts. Calls made by the Purview fallback in a separate PowerShell process are not counted.';
    view.apiSvc.set(x.services || []); view.apiTen.set(x.tenants || []); view.apiSlow.set((x.slowest || []).map(function (y, i) { var o = Object.assign({}, y); o.k = i; return o; }));
  }).catch(function () { if (view.apiInfo) { view.apiInfo.textContent = 'API diagnostics could not be loaded.'; } });
}
var pageRefresh = {
  home: function () {
    var rows = customerRows(); var t = $('#homestatus'); if (!t) { return; }
    var assessed = rows.filter(function (r) { return r.score !== null && r.score !== undefined; }); var crit = rows.reduce(function (a, r) { return a + (r.critical || 0); }, 0);
    t.textContent = rows.length ? rows.length + ' customer' + (rows.length === 1 ? '' : 's') + ' - ' + assessed.length + ' assessed - ' + crit + ' critical finding' + (crit === 1 ? '' : 's') + (S.state && S.state.fixQueue && S.state.fixQueue.customers ? ' - fix queue: ' + S.state.fixQueue.customers + ' customer(s), ' + S.state.fixQueue.items + ' item(s) (Remediation / Deployment, Baseline status)' : '') : 'No customers yet - onboard your first customer above.';
  },
  activity: function () { if (view.rep && S.cache.repSig !== JSON.stringify(customerRows())) { S.cache.repSig = JSON.stringify(customerRows()); applyRepFilter(); drawRepFilter(); } },
  customers: function () { var rows = customerRows(), sig = JSON.stringify(rows) + '|' + selIds().join(','); var wsig = JSON.stringify(rows.map(function (c) { return [c.name, !!c.action, c.missingPerms || null]; })); if (view.custwarn && view.custwarnSig !== wsig) { view.custwarnSig = wsig; var ra = rows.filter(function (c) { return c.action; }); view.custwarn.textContent = ''; if (ra.length) { view.custwarn.appendChild(note(ra.length + ' customer(s) need a sign-in before their data can refresh: ' + ra.map(function (c) { return c.name; }).join(', ') + '. Use the Re-authenticate button in the table.', 'warn')); } var rp = rows.filter(function (c) { return c.missingPerms; }); if (rp.length) { var pn = note(rp.length + ' customer(s) miss permissions that this ALSecuro version uses (' + rp.map(function (c) { return c.name; }).join(', ') + '). Until they are approved these reports are not refreshed: ' + Object.keys(rp.reduce(function (m, c) { (c.missingPerms.sections || []).forEach(function (x) { m[x] = 1; }); return m; }, {})).join(', ') + '. ', 'warn'); pn.appendChild(btn('Update permissions (' + rp.length + ')', 'sm primary', function () { act('perms/update', { tenantIds: rp.map(function (c) { return c.tenantId; }) }); })); view.custwarn.appendChild(pn); } } var cf = S.ui.custFilter || ''; sig += '|' + cf + '|' + ((S.state && S.state.refreshHours) || ''); if (view.tbl && S.cache.custSig !== sig) { S.cache.custSig = sig; S.cache.custInit = true; var all = withStatus(rows); drawCustChips(all, cf); drawGdapPanel(all, cf); var vis = all.filter(custFilterFn(cf)); view.custVisible = vis; view.tbl.set(vis); view.tbl.setSelected(selIds().filter(function (i) { return vis.some(function (c) { return c.tenantId === i; }); })); } if (S.ui.custTab === 'assess' && pageRefresh.assessment) { pageRefresh.assessment(); } },
  dashboard: function () {
    drawOpsStrip();
    api('GET', 'dashboard').then(function (r) {
      if (r && r.ok === false && view.dstamp) { view.dstamp.textContent = 'The dashboard could not be loaded: ' + (r.error || 'unknown error'); return; }
      if (!view.dtiles || !r) { return; }
      if (!view.dashRefreshPending && view.dlast && view.dlast.generatedUtc && view.dlast.generatedUtc === r.generatedUtc && view.dsections && view.dsections.childNodes.length) { return; }
      // Avoid interrupting an open filter dropdown, text search input or modal while the user is interacting
      if (view.dlast) {
        if (document.querySelector('.catmodal')) { return; }
        if (view.dfilter && (view.dfilter.querySelector('details[open]') || view.dfilter.contains(document.activeElement))) { return; }
        if (view.dashRoot && view.dashRoot.querySelector('.facet[open]')) { return; }
        if (window.AsoDash && window.AsoDash.shouldDeferOverviewRefresh()) {
          view.dlast = r; view.dashRefreshPending = true; return;
        }
        if (view.dashRoot && document.activeElement && view.dashRoot.contains(document.activeElement) && /^(INPUT|SELECT)$/.test(document.activeElement.tagName)) { return; }
      }
      view.dashRefreshPending = false;
      view.dlast = r;
      if (view.dstamp) { view.dstamp.textContent = 'Updated ' + (r.generatedUtc ? new Date(r.generatedUtc).toLocaleTimeString() : r.generated) + ' - data refreshes in the background every ' + r.refreshHours + ' h, Defender alerts every ~90 s.'; }
      drawDashboard();
    });
  },
  packages: function () { },
  docs: function () {
    if (view.dsel2) { var cr = customerRows(); var cs = JSON.stringify(cr.map(function (c) { return c.tenantId; })); if (S.cache.dsel2 !== cs) { S.cache.dsel2 = cs; view.dsel2.set(cr); } }
    api('GET', 'docs').then(function (r) { if (view.docs) { view.docs.set(r.rows || []); } });
  },
  vulns: function () {
    api('GET', 'vulns').then(function (r) {
      if (!view.vtiles || !r || r.ok === false) { return; } var t = r.totals; view.vtiles.textContent = '';
      view.vlast = r;
      [['Critical vulnerabilities', t.critical, t.critical ? 'bad' : 'ok', 'critical'], ['High vulnerabilities', t.high, t.high ? 'warn' : 'ok', 'high'], ['With a known exploit', t.exploitable, t.exploitable ? 'bad' : 'ok', 'exploit'], ['Devices with a critical CVE', t.devicesCritical, t.devicesCritical ? 'bad' : 'ok', 'devCrit'], ['Devices with any CVE', t.exposedDevices, '', 'devAny'], ['Customers with data', t.withData + ' / ' + t.customers, 'first', 'customers']].forEach(function (x) {
        var tl = el('div', { class: 'tile click ' + (x[2] || ''), tabindex: '0', role: 'button', title: 'Click for details' }, [el('div', { class: 'v', text: String(x[1]) }), el('div', { class: 'l', text: x[0] }), el('div', { class: 'hint', text: 'Click for details' })]);
        var go = function () { vulnDetail(x[3], x[0], x[1]); }; tl.onclick = go; tl.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
        view.vtiles.appendChild(tl);
      });
      if (view.vopen) { vulnDetail(view.vopen.kind, view.vopen.label, view.vopen.total, true); }   // refreshed data: the open details follow
      view.vcust.set(r.customers || []); view.vcves.set(r.cves || []); view.vsoft.set(r.software || []); view.vdev.set((r.devices || []).map(function (x, i) { x.k = i; return x; }));
    });
  },
  alerts: function () {
    api('GET', 'alerts?filter=all').then(function (r) {
      if (!view.alerts) { return; } S.cache.alertsHigh = r.high; updateChrome();
      var rows = r.rows || []; var sig = JSON.stringify(rows.map(function (x) { return [x.tenantId, x.link, x.title, x.status, x.severity, x.assignedTo, x.classification, x.determination, Math.floor((x.ageHours || 0) / 6)]; }));
      if (sig === view.alertSig) { return; }   // unchanged: keep filters, focus and scroll as they are
      var b = view.afBar; if (b && (b.contains(document.activeElement) && /^(INPUT|SELECT)$/.test(document.activeElement.tagName) || b.querySelector('details[open]'))) { return; }   // the user is filtering right now: the next refresh draws it
      view.alertSig = sig; view.alertRows = rows; drawAlertFilters();
    });
  },
  incidents: function () {
    api('GET', 'incidents').then(function (r) {
      if (!view.inc || !r || r.ok === false) { return; } S.cache.incOpen = r.open; updateChrome();
      view.incState.textContent = '';
      var bad = (r.customers || []).filter(function (c) { return c.state === 'Error' || c.state === 'No access'; });
      if (bad.length) { view.incState.appendChild(note(bad.length + ' customer(s) have no incident data: ' + bad.slice(0, 4).map(function (c) { return c.name + ' (' + (c.state === 'No access' ? 'no access - check licence or permission' : 'read failed') + ')'; }).join(' | '), 'warn')); }
      var none = (r.customers || []).filter(function (c) { return c.state === 'No incidents'; }); if (none.length) { view.incState.appendChild(note('No incidents for: ' + none.map(function (c) { return c.name; }).join(', ') + '.', 'info')); }
      var upd = (r.customers || []).map(function (c) { return c.updated; }).filter(Boolean).sort().pop(); if (upd) { view.incState.appendChild(el('p', { class: 'muted', text: 'Last updated: ' + upd })); }
      var b = view.ifBar; if (b && (b.contains(document.activeElement) && /^(INPUT|SELECT)$/.test(document.activeElement.tagName) || b.querySelector('details[open]'))) { return; }
      view.incRows = r.rows || []; drawIncFilters();
    });
  },
  clone: function () {
    api('GET', 'backup/location').then(function (r) { if (view.bkloc && r) { view.bkloc.textContent = 'Backups are stored in: ' + (r.dir ? r.dir + '  (trusted location confirmed)' : 'the ALSecuro data folder on this PC (' + r.effective + ')  - choose a trusted location in "Back up customers".'); } });
  },
  assessment: function () {
    api('GET', 'secassess').then(function (r) {
      if (r && r.ok === false) { toast(r.error, true); return; }
      var rows = (r && r.rows) || [];
      if (view.sa) { view.sa.set(rows.map(function (x) { return x; })); }
      if (view.saWarn) {
        view.saWarn.textContent = '';
        var errs = rows.filter(function (x) { return x.refreshError || (x.sourceErrors && x.sourceErrors.length); });
        var stales = rows.filter(function (x) { return x.stale; });
        if (errs.length) {
          view.saWarn.appendChild(note(errs.length + ' customer(s) had source refresh error(s) — last good data is kept where available: ' + errs.slice(0, 3).map(function (x) { return x.name + ' (' + (x.refreshError || x.sourceErrors[0].message) + ')'; }).join(' | '), 'warn'));
        }
        if (stales.length) {
          view.saWarn.appendChild(note(stales.length + ' customer(s) have stale assessment data (older than ' + ((r && r.staleHours) || 9) + ' hours). Click Assess to refresh.', 'warn'));
        }
      }
    });
  },
  security: function () {
    api('GET', 'security').then(function (r) {
      if (!view.sec || !r || r.ok === false) { return; } var c = view.sec; c.textContent = '';
      c.appendChild(el('h2', { text: 'Where your data and sign-in tokens live' }));
      var t = el('table', { class: 'kvt' }); r.locations.forEach(function (l) { t.appendChild(el('tr', {}, [el('th', { text: l.what }), el('td', { class: 'pre', text: l.path }), el('td', { text: l.size || '' }), el('td', { class: 'muted', text: l.note })])); }); c.appendChild(el('div', { class: 'tw' }, [t]));
      c.appendChild(el('p', { class: 'muted', text: 'The data folder is locked to your Windows account (and SYSTEM). Customer data never leaves this computer except as listed below. Tip: keep the disk encrypted (BitLocker).' }));
      var rem = check('Remember read-only sign-ins on this PC (encrypted, so you do not have to sign in every time)', r.remember); rem.input.disabled = !r.canRemember;
      rem.input.onchange = function () { var want = rem.input.checked; act('security/remember', { enabled: want }).then(function (x) { if (!x || x.ok === false) { rem.input.checked = !want; } }); };
      c.appendChild(el('div', { class: 'toolbar' }, [rem.el, btn('Forget all sign-ins', 'danger', function () { act('security/forget', {}).then(function () { pageRefresh.security(); }); }), btn('Open data folder', '', function () { api('POST', 'openfolder', { what: 'data' }).then(handle); })]));
      // remembered READ sign-ins and their health (no tokens are ever sent to the page)
      c.appendChild(el('h3', { text: 'Remembered sign-ins (read only)' }));
      c.appendChild(el('p', { class: 'muted', text: r.keepAlive || '' }));
      if (r.appUse) { c.appendChild(el('p', { class: 'muted', text: r.appUse })); }
      var sw = el('div', { class: 'tw' }); c.appendChild(sw);
      c.appendChild(el('div', { class: 'toolbar' }, [btn('Check sign-ins now', '', function () { act('security/keepalive', {}).then(function () { setTimeout(drawSess, 4000); }); }), btn('Re-authenticate on the Customers page', '', function () { show('customers'); })]));
      var drawSess = function () {
        api('GET', 'security/sessions').then(function (q) {
          sw.textContent = ''; var rows = (q && q.sessions) || [];
          if (!rows.length) { sw.appendChild(el('p', { class: 'muted', text: r.remember ? 'No sign-in is remembered yet - sign in to a customer (or use Partner sign-in for GDAP) and it appears here.' : 'Remember sign-ins is off - sign-ins are kept in memory until ALSecuro closes.' })); return; }
          var t2 = el('table', {}); t2.appendChild(el('tr', {}, ['Sign-in', 'Tenant', 'Account', 'Last renewed', 'State'].map(function (h) { return el('th', { text: h }); })));
          rows.forEach(function (x) { var ok = x.state === 'OK'; t2.appendChild(el('tr', {}, [el('td', { text: x.kind }), el('td', { text: x.tenant }), el('td', { text: x.account || '' }), el('td', { text: x.lastRenewed ? new Date(x.lastRenewed).toLocaleString() : 'not yet (renewed at the next check)' }), el('td', {}, [el('span', { class: ok ? 'badge b-ok' : 'badge b-warn', text: ok ? 'OK' : 'Re-authenticate' }), ok ? null : el('div', { class: 'muted', text: x.state.replace(/^Re-authenticate: /, '') })])])); });
          sw.appendChild(t2);
        });
      };
      drawSess();
      c.appendChild(el('h3', { text: 'Only in memory (never written to disk)' })); var ul = el('ul'); r.memoryOnly.forEach(function (x) { ul.appendChild(el('li', { text: x })); }); c.appendChild(ul);
      c.appendChild(el('h3', { text: 'What leaves this computer' })); var ul2 = el('ul'); r.leaves.forEach(function (x) { ul2.appendChild(el('li', { text: x })); }); c.appendChild(ul2);
      c.appendChild(el('p', { class: 'muted', text: r.network }));
      c.appendChild(el('details', {}, [el('summary', { text: 'Permissions requested from Microsoft - only when the section needs them' }), el('p', { class: 'muted', text: 'Sign-in asks only for: ' + (r.scopes || []).join(', ') + '. Each section asks for its own read-only permissions the first time you use it; changes ask for the write permission of that kind of policy only.' }), el('p', { class: 'pre', text: (r.sectionScopes || []).map(function (x) { return x.section + ': ' + x.scopes.join(', '); }).join('\n') + '\n\nWhen deploying or changing:\n' + (r.writeScopes || []).map(function (x) { return x.type + ': ' + x.scopes.join(', '); }).join('\n') })]));
      workspaceSections(c);
    });
  },
  settings: function () {
    loadApiDiag();
    api('GET', 'sources').then(function (r) { if (view.src) { view.src.set(r.sources || []); view.sinfo.textContent = '  ' + r.text; } });
    api('GET', 'settings').then(function (r) {
      if (!view.set) { return; } var ssig = JSON.stringify(r); if (view.setSig === ssig) { return; } view.setSig = ssig; view.set.textContent = '';   // unchanged settings: keep the page
      var ap = r.apps || {}; view.set.appendChild(el('div', { class: 'kv' }, [el('b', { text: 'Version' }), el('span', { text: 'ALSecuro ' + (r.version || '') }), el('b', { text: 'Data folder' }), el('span', { text: r.dataDir }), el('b', { text: 'PowerShell' }), el('span', { text: r.pwsh })]));
      view.set.appendChild(el('div', { class: 'toolbar' }, [btn('Edit thresholds and refresh intervals (config\\app.json)', '', function () { api('POST', 'openconfig', {}).then(handle); }), btn('Quit ALSecuro', 'danger', function () { modal('Quit ALSecuro', 'Stop the local server and close the tool? Running jobs will be cancelled.', { ok: 'Quit' }).then(function (ok) { if (ok) { api('POST', 'quit', {}).then(function () { document.body.textContent = 'ALSecuro has stopped. You can close this tab.'; }); } }); })]));
      var brand = r.branding || {}, brandName = el('input', { type: 'text', value: brand.name || 'ALSO', maxlength: 120 }), brandColor = el('input', { type: 'color', value: '#' + (brand.accent || 'FF7731') }), brandFooter = el('input', { type: 'text', value: brand.footer || '', maxlength: 200 });
      var logoFile = el('input', { type: 'file', accept: 'image/png' }), templateFile = el('input', { type: 'file', accept: '.dotx' }), clearLogo = false, clearTemplate = false;
      var logoStatus = el('span', { text: brand.hasLogo ? 'Custom logo saved' : 'ALSO logo' }), templateStatus = el('span', { text: brand.hasTemplate ? 'Custom template saved' : 'ALSO template' });
      logoFile.onchange = function () { clearLogo = false; }; templateFile.onchange = function () { clearTemplate = false; };
      view.set.appendChild(el('h3', { text: 'Documentation branding' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'Applied to new Word and print/PDF documentation. PNG logos must be at most 2 MB. Optional Word templates must be based on the ALSO template with its cover, contents and styles intact; unsupported templates are rejected without changing your saved selection.' }));
      if (brand.templateWarning) { view.set.appendChild(note(brand.templateWarning, 'warn')); }
      view.set.appendChild(el('div', { class: 'kv' }, [
        el('b', { text: 'Company / display name' }), brandName, el('b', { text: 'Accent colour' }), brandColor, el('b', { text: 'Footer / contact text' }), brandFooter,
        el('b', { text: 'Logo (PNG)' }), el('span', {}, [logoFile, logoStatus, btn('Use ALSO logo', 'sm', function () { logoFile.value = ''; clearLogo = true; logoStatus.textContent = 'ALSO logo selected'; })]),
        el('b', { text: 'Advanced Word template (.dotx)' }), el('span', {}, [templateFile, templateStatus, btn('Use ALSO template', 'sm', function () { templateFile.value = ''; clearTemplate = true; templateStatus.textContent = 'ALSO template selected'; })])
      ]));
      function brandRead(file, max) { return new Promise(function (resolve, reject) { if (!file) { resolve(null); return; } if (file.size > max) { reject(new Error('File is too large.')); return; } var reader = new FileReader(); reader.onload = function () { resolve(String(reader.result).split(',')[1]); }; reader.onerror = function () { reject(new Error('The selected file could not be read.')); }; reader.readAsDataURL(file); }); }
      view.set.appendChild(el('div', { class: 'toolbar' }, [
        btn('Save branding', 'primary', function () {
          Promise.all([brandRead(logoFile.files[0], 2 * 1024 * 1024), brandRead(templateFile.files[0], 5 * 1024 * 1024)]).then(function (files) {
            var data = { name: brandName.value, accent: brandColor.value, footer: brandFooter.value };
            if (files[0] !== null || clearLogo) { data.logo = files[0] || ''; } if (files[1] !== null || clearTemplate) { data.template = files[1] || ''; }
            return api('POST', 'branding/set', data);
          }).then(function (result) { handle(result); if (result && result.ok) { view.setSig = ''; pageRefresh.settings(); } }).catch(function (err) { toast(err.message || 'Branding could not be saved.', true); });
        }),
        btn('Reset to ALSO default', '', function () { modal('Reset documentation branding?', 'The custom name, colour, footer, logo and template will be removed.', { ok: 'Reset' }).then(function (ok) { if (ok) { api('POST', 'branding/set', { reset: true }).then(function (result) { handle(result); if (result && result.ok) { view.setSig = ''; pageRefresh.settings(); } }); } }); })
      ]));
      // ALSecuro apps for GDAP customers (opt-in, off by default; direct customers always keep the Microsoft sign-in)
      var ga = r.gdapApps || {};
      view.set.appendChild(el('h3', { text: 'ALSecuro apps for GDAP customers (optional)' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'Off (default): GDAP customers are read and changed with Microsoft Graph Command Line Tools through your partner sign-in, like direct customers. On: GDAP customers are read with the ALSecuro read app (read permissions only) and changed with the separate ALSecuro write app, so the remembered partner sign-in cannot make changes. Direct customers are never affected. This route could not be tested against real tenants by the developer; switching it off returns to the Microsoft sign-in at the next Partner sign-in and removes nothing from customers.' }));
      var gsw = check('Use the ALSecuro apps for GDAP customers', ga.enabled);
      gsw.input.onchange = function () { var want = gsw.input.checked; act('gdap/ownapps', { enabled: want }).then(function (x) { if (!x || x.ok === false) { gsw.input.checked = !want; } view.setSig = ''; pageRefresh.settings(); }); };
      view.set.appendChild(el('div', { class: 'toolbar' }, [gsw.el]));
      if (ga.forAll) { view.set.appendChild(note('The ALSecuro apps are switched on for ALL customers in config\\app.json (entraApps.enabled) - this switch then changes nothing.')); }
      if (ga.enabled) {
        var gst = !ga.registered ? 'Step 1 of 3: the two ALSecuro apps are not registered in your partner tenant yet.' : ga.needsUpdate ? 'Step 1 of 3: this ALSecuro version needs more permissions - update the apps.' : !ga.partnerUsesApp ? 'Step 2 of 3: use Partner sign-in again (Customers page) so it signs in with the ALSecuro read app.' : 'Step 3 of 3: the partner sign-in uses the ALSecuro read app. Approve the write app in the customers you want to make changes in (select them on the Customers page first).';
        view.set.appendChild(el('div', { class: 'kv' }, [el('b', { text: 'Status' }), el('span', { text: gst }), el('b', { text: 'Read app ID' }), el('span', { text: ga.assessmentAppId || '-' }), el('b', { text: 'Write app ID' }), el('span', { text: ga.enforceAppId || '-' })]));
        view.set.appendChild(el('div', { class: 'toolbar' }, [
          btn(ga.registered ? 'Update the ALSecuro apps' : 'Register the ALSecuro apps', ga.registered && !ga.needsUpdate ? '' : 'primary', function () { act('apps/register', {}).then(function () { view.setSig = ''; }); }),
          btn('Enter app IDs by hand', '', function () { showAppSetup().then(function () { view.setSig = ''; pageRefresh.settings(); }); }),
          btn('Approve the write app in selected GDAP customers', '', function () { act('gdap/consentwrite', { tenantIds: selIds() }); }, { disabled: !ga.writeReady })]));
      }
      // read-only mode: a switch on this PC that refuses every change to a customer
      view.set.appendChild(el('h3', { text: 'Read-only mode' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'On: ALSecuro on this computer can only read. Assessments, previews, backups, reports and documentation work; deploying, undoing, deleting and every other change to a customer is refused, sign-ins for changes cannot be started and nothing is fixed by itself. Useful for new colleagues, demos and a PC used only for reviews. It is a safety switch, not a lock: whoever can open this page can switch it off.' }));
      var rsw = check('Read-only mode on this computer', !!r.readOnly);
      rsw.input.onchange = function () { var want = rsw.input.checked; act('readonly/set', { on: want }).then(function (x) { if (!x || x.ok === false) { rsw.input.checked = !want; } S.stateAt = 0; view.setSig = ''; pageRefresh.settings(); }); };
      view.set.appendChild(el('div', { class: 'toolbar' }, [rsw.el]));
      view.set.appendChild(el('h3', { text: 'Customer groups' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'Groups let you tick many customers with one click wherever customers are chosen (Deploy, Delete, Undo, Backup, the customer chooser at the top). Groups by licence and by route (GDAP / Direct) are made automatically. Your own groups are listed here. Deleting a group changes nothing for the customers.' }));
      var own = groupRows().filter(function (g) { return g.kind === 'manual'; }); var gl = el('div', { class: 'kv' });
      own.forEach(function (g) {
        gl.appendChild(el('b', { text: g.name })); gl.appendChild(el('span', {}, [document.createTextNode(g.members.length + ' customer(s)  '), btn('Change', 'sm', function () { openGroupEditor(g).then(function (ok) { if (ok) { view.setSig = ''; setTimeout(function () { pageRefresh.settings(); }, 800); } }); }), document.createTextNode(' '),
          btn('Delete', 'sm', function () { modal('Delete the group "' + g.name + '"?', 'Only the group is deleted. The customers and their data are unchanged.', { ok: 'Delete group' }).then(function (ok) { if (ok) { act('groups/delete', { id: g.id }).then(function () { poll(); view.setSig = ''; setTimeout(function () { pageRefresh.settings(); }, 800); }); } }); })]));
      });
      if (own.length) { view.set.appendChild(gl); }
      view.set.appendChild(el('div', { class: 'toolbar' }, [btn('New group', '', function () { openGroupEditor(null).then(function (ok) { if (ok) { view.setSig = ''; setTimeout(function () { pageRefresh.settings(); }, 800); } }); })]));
      // start with Windows + alerts: read-only work without the window open, and a message when something needs attention
      var bg = r.background || {}, nf = r.notify || {}; var again = function () { view.setSig = ''; pageRefresh.settings(); };
      view.set.appendChild(el('h3', { text: 'Background and alerts' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'Start with Windows: ALSecuro starts without a window when you log on to Windows and keeps running, so the read-only schedules run without you: baseline check, scheduled backup, assessment refresh. It uses your remembered read sign-ins only. It never asks for a sign-in and never changes a customer - changes still need you and a sign-in for changes. Open the window any time with Start.cmd; Quit stops it until the next logon.' }));
      var bsw = check('Start ALSecuro with Windows and keep it running in the background', bg.enabled); bsw.input.disabled = !bg.available;
      bsw.input.onchange = function () { var want = bsw.input.checked; act('background/set', { enabled: want }).then(function (x) { if (!x || x.ok === false) { bsw.input.checked = !want; } again(); }); };
      view.set.appendChild(el('div', { class: 'toolbar' }, [bsw.el]));
      if (!bg.available) { view.set.appendChild(note('Starting with Windows needs Windows. On this operating system ALSecuro runs while it is open; it stops ' + (bg.idleMinutes || 480) + ' minutes after the last browser window was closed.')); }
      else if (bg.enabled && !bg.current) { view.set.appendChild(el('div', { class: 'toolbar' }, [el('span', { class: 'muted', text: 'The shortcut in your Startup folder points to another ALSecuro folder or PowerShell. ' }), btn('Repair', 'sm', function () { act('background/set', { enabled: true }).then(again); })])); }
      if (bg.available && bg.enabled && !bg.remember) { view.set.appendChild(note('"Remember sign-ins" is off, so after a restart there is no sign-in the background checks could use.')); }
      view.set.appendChild(el('p', { class: 'muted', text: 'Alerts are sent when a scheduled check finds new deviations from the baseline, a customer was changed outside ALSecuro, a scheduled backup failed, read sign-ins have ended, or the change log fails its daily check. An alert holds the kind of event, the number of customers and their names - nothing else. All channels are optional.' }));
      var wsw = check('Windows notification on this PC', nf.windows); wsw.input.disabled = !nf.windowsAvailable;
      wsw.input.onchange = function () { var want = wsw.input.checked; act('notify/set', { windows: want }).then(function (x) { if (!x || x.ok === false) { wsw.input.checked = !want; } again(); }); };
      view.set.appendChild(el('div', { class: 'toolbar' }, [wsw.el]));
      var chan = function (key, label, isSet, host, help) {
        var ask = function () { modal(label, help + ' Only https addresses are accepted. ' + (nf.stored ? 'The address is stored encrypted for your Windows account and is not shown again.' : 'The address is kept until ALSecuro closes and is not shown again.'), { ok: 'Save', input: true, value: '' }).then(function (v) { if (v === null || v === undefined || v === false) { return; } v = String(v).trim(); if (!v) { toast('No address entered - nothing was changed.', true); return; } var b = {}; b[key] = v; act('notify/set', b).then(again); }); };
        var row = [el('b', { text: label + ': ' }), el('span', { text: isSet ? 'set (' + host + ')  ' : 'not set  ' }), btn(isSet ? 'Replace address...' : 'Set address...', 'sm', ask)];
        if (isSet) { row.push(document.createTextNode(' ')); row.push(btn('Remove', 'sm', function () { var b = {}; b[key] = ''; act('notify/set', b).then(again); })); }
        view.set.appendChild(el('div', { class: 'toolbar' }, row));
      };
      chan('teams', 'Teams channel', nf.teamsSet, nf.teamsHost, 'Paste the address of a Teams workflow of the kind "Post to a channel when a webhook request is received". ALSecuro posts one card per alert.');
      chan('webhook', 'Webhook for a ticket system', nf.webhookSet, nf.webhookHost, 'Paste the address that receives a JSON message (fields: product, version, kind, title, count, customers, more, utc).');
      if (!nf.stored && (nf.teamsSet || nf.webhookSet)) { view.set.appendChild(note('On this operating system an address cannot be stored encrypted, so it is kept only until ALSecuro closes.')); }
      var la = nf.last, lastTxt = 'Last alert: none yet.';
      if (la && la.utc) { var ps = []; if (la.windows !== null && la.windows !== undefined) { ps.push('Windows notification ' + (la.windows ? 'shown' : 'not shown')); } [['Teams', la.teams], ['webhook', la.webhook]].forEach(function (x) { if (x[1]) { ps.push(x[0] + (x[1].ok ? ' delivered' : ' failed - ' + (x[1].error || 'no answer'))); } }); lastTxt = 'Last alert: ' + (la.title || la.kind) + ', ' + new Date(la.utc).toLocaleString() + ' - ' + (ps.join('; ') || 'no channel'); }
      view.set.appendChild(el('div', { class: 'toolbar' }, [btn('Send test alert', '', function () { act('notify/test', {}).then(function () { setTimeout(again, 4000); setTimeout(again, 20000); }); }, { disabled: !(nf.windows || nf.teamsSet || nf.webhookSet) }), el('span', { class: 'muted', text: '  ' + lastTxt })]));
      // approved fix rule: one standing approval to create MISSING baseline policies (unassigned) while a sign-in for changes is active
      var fr = r.fixRule || {};
      view.set.appendChild(el('h3', { text: 'Approved fix rule (optional)' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'Off (default): nothing is changed unless you start it. On: baseline policies that are missing in a customer are created without asking you again - only the kinds you tick here, only for the customers you choose, and only while a sign-in for changes is active (you signed in for changes and ALSecuro is still running). New policies are created unassigned, so nothing reaches a device until you assign them. The first run is for one customer; any failure stops the rule until you resume it. Every run writes a restore point (Undo) and a change-log entry marked "automatic rule". The rule never deletes, never changes an existing policy and never touches Conditional Access, tenant-wide settings, break-glass accounts, Purview, Exchange, Defender or Azure. Accepted deviations are left alone.' }));
      var fbox = el('div', { class: 'toolbar' }); var fchk = {};
      (fr.allFamilies || []).forEach(function (f) { var c = check(f.name || f.id, (fr.families || []).indexOf(f.id) >= 0); fchk[f.id] = c.input; fbox.appendChild(c.el); });
      view.set.appendChild(fbox);
      var fsel = el('select', {}, [el('option', { value: 'all', text: 'All customers' })].concat((fr.groups || []).map(function (g) { return el('option', { value: g.id, text: 'Group: ' + g.name + ' (' + g.members + ')' }); }))); fsel.value = fr.scope && (fr.scope === 'all' || (fr.groups || []).some(function (g) { return g.id === fr.scope; })) ? fr.scope : 'all';
      var fpick = function () { return Object.keys(fchk).filter(function (k) { return fchk[k].checked; }); };
      var ftools = [el('span', { text: 'For: ' }), fsel, btn(fr.enabled ? 'Approve again with these choices' : 'Approve the rule...', fr.enabled ? '' : 'primary', function () { act('fixrule/set', { enabled: true, families: fpick(), scope: fsel.value }).then(again); })];
      if (fr.enabled) { ftools.push(btn('Switch off', '', function () { act('fixrule/set', { enabled: false }).then(again); })); }
      if (fr.stopped) { ftools.push(btn('Resume', 'primary', function () { act('fixrule/resume', {}).then(again); })); }
      view.set.appendChild(el('div', { class: 'toolbar' }, ftools));
      var fl = fr.last, ftxt = 'Status: ' + (fr.status || 'Off.');
      if (fr.enabled && fr.approvedUtc) { ftxt += ' Approved ' + new Date(fr.approvedUtc).toLocaleString() + (fr.approvedBy ? ' by ' + fr.approvedBy : '') + '.'; }
      if (fl && fl.utc) { ftxt += ' Last run ' + new Date(fl.utc).toLocaleString() + (fl.pilot ? ' (pilot)' : '') + ': ' + (fl.created || 0) + ' item(s) created for ' + (fl.customers || 0) + ' customer(s)' + (fl.failedCustomers ? ', failed for ' + fl.failedCustomers : '') + '.'; }
      view.set.appendChild(fr.stopped ? note(ftxt, 'warn') : el('p', { class: 'muted', text: ftxt }));
      view.set.appendChild(el('h3', { text: 'Sign-ins for changes' }));
      view.set.appendChild(el('p', { class: 'muted', text: 'Sign-ins for changes are kept in memory only. They end when ALSecuro quits; the partner sign-in for GDAP customers also ends after 60 minutes without a change. Read sign-ins are not touched.' }));
      view.set.appendChild(el('div', { class: 'toolbar' }, [btn('End the sign-ins for changes', '', function () { act('writesignout', {}); })]));
      workspaceSections(view.set, 'General & preferences');
    });
  }
};

/* ---------- boot ---------- */
if (window.AsoMsp) { window.AsoMsp.init({ el: el, api: api, customerRows: customerRows }); }
if (window.AsoDash && window.AsoDash.init) {
  window.AsoDash.init({
    $: $, el: el, btn: btn, note: note, card: card, heading: heading, api: api, act: act, toast: toast, modal: modal,
    makeTable: makeTable, facetPicker: facetPicker, captureFacetOpen: captureFacetOpen, restoreFacetOpen: restoreFacetOpen, singlePicker: singlePicker, badgeClass: badgeClass, fmtLocal: fmtLocal,
    ageText: ageText, reportCell: reportCell, openReport: openReport, dashDetail: dashDetail, dashAction: dashAction,
    dashOpen: dashOpen, dashLayout: dashLayout, saveUi: saveUi, flushUi: flushUi, customerRows: customerRows, withStatus: withStatus,
    isStaleRow: isStaleRow, jobBad: jobBad, setCustFilter: setCustFilter, S: S, getView: function () { return view; },
    mountVulns: function (host) { pageBuilders.vulns(host); pageRefresh.vulns(); },
    show: show, refreshPage: refreshPage, updateChrome: updateChrome, setAlertTitle: setAlertTitle, alertPretty: alertPretty, PAGES: PAGES, NAVICON: NAVICON,
    openPrintableDashboard: function () {
      var w = null; try { w = window.open('about:blank', '_blank'); } catch (e) { w = null; }
      toast('Building the printable report in the background...');
      api('POST', 'dashboard', {}).then(awaitAsync).then(function (r) {
        if (r && r.ok !== false && r.url) { if (w) { w.location = r.url; } else { location.href = r.url; } }
        else { try { if (w) { w.close(); } } catch (e) { } toast((r && r.error) || 'The printable report could not be built.', true); }
      });
    }
  });
}
buildNav();
themeIcon(document.documentElement.getAttribute('data-theme'));
$('#themebtn').onclick = function () { setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); };
$('#selchip').onclick = openCustomerPicker;
window.addEventListener('hashchange', function () { show(location.hash.replace('#', '')); });
// The logo word is SVG text: its width depends on the font this computer has, so the box is fitted to the text
// (otherwise "by ALSO Group" overlaps the word or leaves a gap).
(function () {
  try {
    var t = document.getElementById('lt'), g = t && t.ownerSVGElement;
    if (!g) { return; }
    var w = Math.ceil(t.getBBox().width);
    if (w > 40 && w < 400) { g.setAttribute('width', w); g.setAttribute('viewBox', '0 0 ' + w + ' 30'); }
  } catch (e) { /* keeps the size from the page */ }
}());
setInterval(function () { if (S.page === 'dashboard' || S.page === 'alerts') { refreshPage(); } }, 30000);
// Heartbeat: an open window keeps the local server running, and a server that is gone is said clearly (instead of pages that silently stay empty or show old data).
(function () {
  var miss = 0, bar = null;
  function show(on) {
    if (on && !bar) { bar = el('div', { id: 'srvdown', role: 'alert', style: 'position:fixed;left:0;right:0;top:0;z-index:9999;padding:10px 16px;background:#8a1c1c;color:#fff;font-weight:600;text-align:center', text: 'ALSecuro is no longer running on this computer, so nothing on this page is current. Start ALSecuro again from the Start shortcut - it opens a new window; this one can be closed.' }); document.body.appendChild(bar); }
    else if (!on && bar) { bar.remove(); bar = null; refreshPage(); }
  }
  function beat() { fetch('/api/ping', { credentials: 'same-origin', headers: { 'X-ALSecuro': '1' } }).then(function (r) { if (r.status === 403) { miss = 2; show(true); return; } miss = 0; show(false); }).catch(function () { miss++; if (miss >= 2) { show(true); } else { setTimeout(beat, 3000); } }); }
  setInterval(beat, 60000); document.addEventListener('visibilitychange', function () { if (!document.hidden) { beat(); } }); window.addEventListener('focus', beat);
})();
Promise.all([api('GET', 'state'), api('GET', 'uistate')]).then(function (rs) {
  var r = rs[0]; S.state = r; S.ui = (rs[1] && rs[1].state) || {};
  buildNav();
  (r.jobs || []).forEach(function (j) { S.seen[j.id] = true; }); if (r.alertSeq !== undefined) { S.alertSeq = r.alertSeq; }
  (S.ui.selected || []).forEach(function (i) { S.selected[i] = true; });
  var start = location.hash.replace('#', '') || ((r.customers || []).length ? S.ui.page : '') || 'home';
  show(start); updateChrome(); poll();
});

/* ---------- ALSO policy templates: guided deployment, manual (JSON) deployment and undo - Next / Back windows ---------- */
// the rows of ONE job. Without a job (it was not found, or took over an hour) the result is unknown - never the rows of whatever ran last
function applyLog(job) {
  if (!job || !job.id) { return Promise.resolve({ ok: false, unknown: true, rows: [{ outcome: 'Failed', tenant: '', type: 'Result', name: 'Result not available', detail: 'ALSecuro could not find the job of this run, so its result is not known. See the activity log (bell) for what it did before you run it again.' }] }); }
  return api('GET', 'applylog?job=' + job.id).then(function (a) { return a || { rows: [] }; }).catch(function (e) {
    return { ok: false, unknown: true, rows: [{ outcome: 'Failed', tenant: '', type: 'Result', name: 'Result could not be read', detail: 'The run finished, but ALSecuro did not answer when its result was read (' + ((e && e.message) || 'connection lost') + '). See the activity log (bell) for what it did.' }] };
  });
}
// what makes a result NOT plain "done": Partial rows and a job that ended with an error (also when it wrote no rows)
function wzProblem(rows, job) {
  var part = (rows || []).filter(function (x) { return x.outcome === 'Partial'; }).length, jf = !!(job && job.state === 'failed');
  return { partial: part, jobFailed: jf, any: part > 0 || jf, text: (part ? part + ' only partly done (see Details)' : '') + (part && jf ? '; ' : '') + (jf ? 'the run ended with an error' : '') };
}
// the heading of a result step: never a plain "Done" above a failure
function wzDoneTitle(rows, job) { var bad = (rows || []).some(function (x) { return x.outcome === 'Failed' || x.outcome === 'Partial'; }) || !!(job && job.state === 'failed'); return bad ? 'Finished - not everything worked' : 'Done'; }
function wzWaitJob(namePrefix, t0, onTick, alive) {
  return new Promise(function (resolve) {
    var seen = false, start = Date.now(), net = {};
    (function wait() {
      if (alive && !alive()) { resolve({ gone: true }); return; }   // the window was closed or the step left: stop polling
      freshState().then(function (s) {
        netOk(net); var js = (s.jobs || []).filter(function (j) { return j.name.indexOf(namePrefix) === 0 && Date.parse(j.started) >= t0 - 3000; });
        var run = js.filter(function (j) { return (j.state === 'running' || j.state === 'queued'); })[0]; if (run) { seen = true; }
        if (onTick) { onTick(run, s.progress || {}, Date.now() - start); }
        if (!run && (seen || Date.now() - start > 6000)) { resolve(js.sort(function (a, b) { return b.id - a.id; })[0] || null); }
        else if (Date.now() - start > 3600000) { resolve(null); } else { setTimeout(wait, 1200); }
      }).catch(function () {
        if (Date.now() - start > 3600000) { resolve(null); return; }
        netRetry(net, wait, function () { if (!net.warned) { net.warned = true; toast(LOST_TEXT + ' Still trying - the result is shown when it is back.', true); } if (onTick) { onTick({ lost: true }, { text: LOST_TEXT + ' Still trying...' }, Date.now() - start); } });
      });
    })();
  });
}
function purviewLogBox(kind, tids, onFinish) {
  // Live output of the hidden Purview run (no console window): polls the log until it is finished.
  var box = el('div', { class: 'card' }), status = el('div', { class: 'muted', text: 'Starting in the background...' }), pre = el('pre', { class: 'log', style: 'max-height:260px;overflow:auto;display:none' }); box.appendChild(status); box.appendChild(pre);
  var t0 = Date.now(), stopped = false, fin = false, attached = false, net = {};
  (function poll() {
    if (stopped) { return; } if (!document.body.contains(box)) { if (!attached && Date.now() - t0 < 10000) { setTimeout(poll, 300); } return; } attached = true;
    api('GET', 'purview/log?kind=' + kind + '&tenants=' + encodeURIComponent(tids.join(','))).then(function (r) {
      var logs = (r && r.logs) || []; var txt = logs.map(function (l) { return (logs.length > 1 ? '== ' + l.name + ' ==\n' : '') + (l.text || '(waiting for output...)'); }).join('\n\n');
      var has = logs.some(function (l) { return (l.text || '').trim(); }); pre.style.display = has ? '' : 'none'; pre.textContent = has ? txt : ''; pre.scrollTop = pre.scrollHeight;
      var allDone = logs.length && logs.every(function (l) { return l.done; }), anyFail = logs.some(function (l) { return l.failed; });
      if (allDone) {
        status.textContent = ''; status.appendChild(note(anyFail ? 'Finished with a problem - see the output below.' : 'Finished.', anyFail ? 'warn' : 'ok'));
        if (!fin) { fin = true; if (onFinish) { onFinish(anyFail, logs); } }
      } else { status.textContent = 'Running in the background (' + Math.round((Date.now() - t0) / 1000) + ' s) - nothing opens on screen.'; if (Date.now() - t0 < 3600000) { setTimeout(poll, 2500); } }
      netOk(net);
    }).catch(function () { if (Date.now() - t0 < 3600000) { netRetry(net, poll, function () { status.textContent = LOST_TEXT + ' Still trying...'; }); } });
  })();
  box.stop = function () { stopped = true; }; return box;
}
function purviewRunBox(tids, whatIf, onFinish) {
  // Purview preview / deployment shown as results in the window (one card per customer, a table of what was found / would be created) - no console text, no extra page to open.
  var box = el('div', { class: 'pvrun' }), t0 = Date.now(), stopped = false, attached = false, fin = false, net = {};
  var ob = function (o) { return /fail/i.test(o) ? 'badge b-bad' : /would|skip/i.test(o) ? 'badge b-warn' : /created|changed/i.test(o) ? 'badge b-ok' : 'badge'; };
  var rank = function (o) { return /fail/i.test(o) ? 0 : /would|skip/i.test(o) ? 1 : /created|changed/i.test(o) ? 2 : 3; };
  var openLog = {};
  function draw(logs) {
    box.textContent = '';
    logs.forEach(function (l) {
      var c = el('div', { class: 'card azcard' }), head = el('div', { class: 'azcard-head' }, [el('b', { text: l.name })]); c.appendChild(head);
      var rows = l.rows || [], cnt = {}; rows.forEach(function (r) { cnt[r.outcome] = (cnt[r.outcome] || 0) + 1; });
      Object.keys(cnt).sort(function (a, b) { return rank(a) - rank(b); }).forEach(function (k) { head.appendChild(el('span', { class: ob(k), text: cnt[k] + ' ' + k.toLowerCase() })); });
      if (!l.done) { c.appendChild(el('p', { class: 'muted' }, [el('span', { class: 'spin' }), document.createTextNode(' Checking ' + (rows.length ? rows.length + ' item(s) so far' : 'the customer') + ' - ' + Math.round((Date.now() - t0) / 1000) + ' s. Runs in the background; each Microsoft admin call takes a few seconds.')])); }
      else if (l.failed) { c.appendChild(note('Finished with a problem - see the details below.', 'warn')); }
      else { var nf = cnt.Failed || 0; c.appendChild(note(whatIf ? (nf ? 'Preview finished with ' + nf + ' problem(s). Nothing was changed.' : 'Preview done - nothing was changed. "Would create" / "Would change" happens on Deploy now; "Exists" stays as it is.') : (nf ? 'Finished with ' + nf + ' failure(s) - see the table.' : 'Deployment finished.'), nf ? 'warn' : 'ok')); }
      if (rows.length) {
        var tb = makeTable({ key: 'k', search: false, max: 360, columns: [{ k: 'area', l: 'Area' }, { k: 'name', l: 'Item' }, { k: 'outcome', l: 'Result', render: function (td, r) { td.appendChild(el('span', { class: ob(r.outcome), text: r.outcome })); } }, { k: 'detail', l: 'Details' }], rows: [], empty: '' });
        tb.set(rows.map(function (r, i) { var o = Object.assign({}, r); o.k = i; o.rk = rank(r.outcome); return o; }).sort(function (a, b) { return a.rk - b.rk || a.k - b.k; })); c.appendChild(tb.el);
      }
      var acts = el('div', { class: 'pvacts' });
      // no report link / console text on a normal run: the table is the result; the log is only shown when the run itself ended with a problem
      if (l.done && l.failed && (l.text || '').trim()) { var d = el('details', {}, [el('summary', { text: 'Technical details' }), el('pre', { class: 'log', style: 'max-height:200px;overflow:auto', text: l.text })]); if (openLog[l.tenantId]) { d.open = true; } d.addEventListener('toggle', function () { openLog[l.tenantId] = d.open; }); acts.appendChild(d); }
      c.appendChild(acts); box.appendChild(c);
    });
  }
  (function poll() {
    if (stopped) { return; } if (!document.body.contains(box)) { if (!attached && Date.now() - t0 < 10000) { setTimeout(poll, 300); } return; } attached = true;
    api('GET', 'purview/log?kind=run&tenants=' + encodeURIComponent(tids.join(','))).then(function (r) {
      var logs = (r && r.logs) || []; draw(logs);
      var allDone = logs.length && logs.every(function (l) { return l.done; });
      if (allDone) { if (!fin) { fin = true; if (onFinish) { onFinish(logs.some(function (l) { return l.failed; }), logs); } } }
      else if (Date.now() - t0 < 3600000) { setTimeout(poll, 2000); }
      netOk(net);
    }).catch(function () { if (Date.now() - t0 < 3600000) { netRetry(net, poll, function () { if (!net.warned) { net.warned = true; box.insertBefore(note(LOST_TEXT + ' Still trying - the results are shown when it is back.', 'warn'), box.firstChild); } }); } });
  })();
  box.stop = function () { stopped = true; }; return box;
}
function wzShell(title) {
  var sh = { busy: false, steps: [], idx: 0 };
  var ov = el('div', { class: 'modal' }), box = el('div', { class: 'modalbox wizard' }); ov.appendChild(box);
  sh.head = el('div', { class: 'wzsteps' }); sh.body = el('div', { class: 'wzbody' }); sh.foot = el('div', { class: 'mactions' }); sh.statusEl = el('div', { class: 'wzstatus' });
  box.appendChild(el('h3', { text: title })); box.appendChild(sh.head); box.appendChild(sh.body); box.appendChild(sh.statusEl); box.appendChild(sh.foot); document.body.appendChild(ov);
  sh.alive = function () { return document.body.contains(ov); };
  sh.closed = false; S.activeWz = sh;
  sh.close = function () { sh.closed = true; if (S.activeWz === sh) { S.activeWz = null; } if (sh.busy || sh.signingIn) { api('POST', 'signin/cancel', {}); } ov.remove(); persistSelected(); refreshPage(); };
  sh.setStatus = function (t, cls) { sh.statusEl.textContent = ''; if (t) { sh.statusEl.appendChild(el('div', { class: 'note ' + (cls || '') }, [cls === 'busy' ? el('span', { class: 'spin' }) : null, document.createTextNode(t)])); } };
  sh.drawHead = function () { sh.head.textContent = ''; sh.steps.forEach(function (n, i) { sh.head.appendChild(el('div', { class: 'wzstep' + (i === sh.idx ? ' on' : '') + (i < sh.idx ? ' done' : '') }, [el('span', { class: 'wzn', text: i < sh.idx ? '✓' : String(i + 1) }), el('span', { text: n[1] })])); }); };
  sh.nav = function (back, next, nextLabel, nextDisabled, cancelLabel) {
    sh.foot.textContent = '';
    sh.foot.appendChild(btn(cancelLabel || 'Cancel', 'ghost', function () { if (sh.busy) { modal('Close this window?', 'The job keeps running in the background. Its result appears under the bell at the top right.', { ok: 'Close' }).then(function (ok) { if (ok) { sh.close(); } }); return; } sh.close(); }));
    if (back) { sh.foot.appendChild(btn('Back', '', back)); }
    if (next) { var b = btn(nextLabel || 'Next', 'primary', next); b.disabled = !!nextDisabled; sh.foot.appendChild(b); return b; }
    return null;
  };
  return sh;
}
// Defender for Endpoint not approved for ALSecuro in a customer: a button that opens Microsoft's consent screen (an admin of the customer approves it there)
var MDE_CONSENT_RX = /Defender for Endpoint has not been approved|need the Defender for Endpoint permission|no Defender for Endpoint permission/;
function mdeConsentBox(texts, after) {
  var hit = (texts || []).filter(function (t) { return MDE_CONSENT_RX.test(t || ''); }); if (!hit.length) { return null; }
  var ids = customerRows().filter(function (c) { return c.name && hit.some(function (t) { return t.indexOf(c.name) >= 0; }); }).map(function (c) { return c.tenantId; });
  if (!ids.length) { return null; }
  var b = btn('Approve Defender for Endpoint access', 'primary', function () {
    b.disabled = true;
    api('POST', 'mde/consent', { tenantIds: ids }).then(function (r) {
      if (!r || r.ok === false) { b.disabled = false; toast((r && r.error) || 'Could not start the approval.', true); return; }
      toast(r.message || 'A Microsoft consent tab opens.');
      return waitJobs('Defender for Endpoint approval', 8000).then(function () { b.disabled = false; if (after) { after(); } });
    }).catch(function () { b.disabled = false; toast(LOST_TEXT, true); });
  });
  return el('div', { class: 'note warn' }, [el('p', { text: 'Defender for Endpoint (custom indicators) is not approved for ALSecuro in ' + ids.length + ' customer(s). An administrator of the customer approves the permission "Ti.ReadWrite" on Microsoft\'s own consent screen (once for reading, once for changes) - nothing is approved without it.' }), b]);
}
function wzResultTable(rows) {
  var t = makeTable({ key: 'k', search: false, max: 260, columns: [{ k: 'res', l: 'Result', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'typeShown', l: 'Type' }, { k: 'name', l: 'Item' }, { k: 'detail', l: 'Details', pre: true }], empty: 'No results.' });
  t.set((rows || []).map(function (x, i) { x.k = i; x.res = outcomeText(x.outcome); x.typeShown = x.typeTitle || x.type || ''; return x; }));
  // several customers: one line per customer first (Done / Partly / Failed / Not started), problems first - so a failure in one of 50 customers is seen at once
  var by = {}; (rows || []).forEach(function (x) { var k = x.tenant || '-'; var b = by[k] = by[k] || { tenant: k, ok: 0, failed: 0, skipped: 0, other: 0, wi: 0, ns: 0 }; if (x.outcome === 'WhatIf') { b.wi++; } if (runNotStarted(x)) { b.ns++; } else if (x.outcome === 'Failed' || x.outcome === 'Partial') { b.failed++; } else if (x.outcome === 'Skipped' || x.outcome === 'AlreadyGone') { b.skipped++; } else if (/Created|Updated|Applied|Reverted|Deleted|Deleting|Remediated|RolledBack/.test(x.outcome || '')) { b.ok++; } else { b.other++; } });
  var keys = Object.keys(by);
  var mcb = mdeConsentBox((rows || []).map(function (x) { return (x.tenant || '') + ': ' + (x.detail || ''); }));
  if (mcb && keys.length <= 1) { return { el: el('div', {}, [mcb, t.el]), table: t, set: t.set }; }
  if (keys.length > 1) {
    var RANK = { Failed: 0, Partly: 1, 'Not started': 2, Done: 3, Preview: 4, 'No change': 5, Skipped: 6 };
    var list = keys.map(function (k) { var b = by[k]; b.state = b.failed ? (b.ok ? 'Partly' : 'Failed') : b.ns && !b.ok && !b.wi && !b.other ? 'Not started' : b.ok ? 'Done' : b.wi ? 'Preview' : b.other ? 'No change' : 'Skipped'; return b; }).sort(function (a, b) { return RANK[a.state] - RANK[b.state] || a.tenant.localeCompare(b.tenant); });
    var cn = {}; list.forEach(function (b) { cn[b.state] = (cn[b.state] || 0) + 1; });
    var sum = makeTable({ key: 'tenant', search: false, max: 200, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'state', l: 'Result', t: 'badge' }, { k: 'ok', l: 'Done', num: true }, { k: 'failed', l: 'Failed', num: true }, { k: 'skipped', l: 'Skipped', num: true }, { k: 'other', l: list.some(function (b) { return b.wi; }) ? 'Would change' : 'No change needed', num: true }] });
    sum.set(list);
    var pick = el('select', { class: 'custfilter' }, [el('option', { value: '', text: 'All customers (' + (rows || []).length + ' items)' })].concat(list.map(function (b) { return el('option', { value: b.tenant, text: b.tenant + ' - ' + b.state }); })));
    var prob = el('label', { class: 'pickrow', style: 'display:inline-flex' }, [el('input', { type: 'checkbox' }), el('span', { text: ' Only problems' })]);
    function refilter() { var only = prob.firstChild.checked; t.set((rows || []).filter(function (x) { return (!pick.value || (x.tenant || '-') === pick.value) && (!only || x.outcome === 'Failed' || x.outcome === 'Partial' || runNotStarted(x)); })); }
    pick.onchange = refilter; prob.firstChild.onchange = refilter;
    var head = Object.keys(RANK).filter(function (k) { return cn[k]; }).map(function (k) { return cn[k] + ' ' + k.toLowerCase(); }).join(', ');
    var wrap = el('div', {}, [mcb, el('h4', { text: 'Per customer: ' + head }), sum.el, el('h4', { text: 'Items' }), el('div', { class: 'toolbar' }, [pick, prob]), t.el]); return { el: wrap, table: t, set: t.set };
  }
  return t;
}
// plain words for the result codes of the jobs (the code itself stays in the data)
var OUTCOME_TXT = { Partial: 'Partly done', WhatIf: 'Preview', AlreadyPresent: 'Already set', AlreadyGone: 'Already gone', NoChange: 'No change', RolledBack: 'Rolled back' };
function outcomeText(o) { return OUTCOME_TXT[o] || String(o || ''); }
function wzCounts(rows) { var c = {}; (rows || []).forEach(function (r) { if (r.n) { [['would', 'would change'], ['done', 'Created / updated'], ['same', 'Unchanged']].forEach(function (p) { if (r.n[p[0]]) { c[p[1]] = (c[p[1]] || 0) + r.n[p[0]]; } }); return; } var k = r.outcome === 'WhatIf' ? 'would change' : outcomeText(r.outcome); c[k] = (c[k] || 0) + 1; }); if (!Object.keys(c).length && (rows || []).length) { return 'nothing would change'; } return Object.keys(c).map(function (k) { return c[k] + ' ' + k.toLowerCase(); }).join(', '); }
function wzCustomerStep(sh, W, next, hint) {
  sh.body.appendChild(el('h4', { text: 'Which customers?' })); sh.body.appendChild(el('p', { class: 'muted', text: hint || 'Tick the customers. Nothing changes until you confirm at the end.' }));
  var q = el('input', { type: 'text', placeholder: 'Search customers...', style: 'width:100%;margin:6px 0' }); sh.body.appendChild(q);
  var list = el('div', { class: 'pickerlist' }); var rows = customerRows(); var items = [];
  Object.keys(W.cust).forEach(function (k) { if (!rows.some(function (c) { return c.tenantId === k; })) { delete W.cust[k]; } });   // removed customers never stay ticked
  rows.forEach(function (c) {
    var cb = el('input', { type: 'checkbox' }); cb.checked = !!W.cust[c.tenantId]; cb.onchange = function () { W.cust[c.tenantId] = cb.checked; upd(); };
    var row = el('label', { class: 'pickrow' }, [cb, el('span', { text: c.name }), el('span', { class: 'muted', text: '  ' + (c.domain || '') }), el('span', { class: 'badge', text: c.session || '' })]);
    list.appendChild(row); items.push({ c: c, row: row, cb: cb });
  });
  if (!rows.length) { list.appendChild(el('p', { class: 'muted', text: 'No customers yet - add them on the Customers page first.' })); }
  q.oninput = function () { var t = q.value.toLowerCase(); items.forEach(function (x) { x.row.style.display = (x.c.name + ' ' + (x.c.domain || '')).toLowerCase().indexOf(t) >= 0 ? '' : 'none'; }); };
  var gb = groupBar(function (id) { return !!W.cust[id]; }, function (ids, v) { items.forEach(function (x) { if (ids.indexOf(x.c.tenantId) >= 0) { x.cb.checked = v; W.cust[x.c.tenantId] = v; } }); upd(); });
  sh.body.appendChild(gb); sh.body.appendChild(list);
  var cnt = el('span', { class: 'muted' });
  sh.body.appendChild(el('div', { class: 'toolbar' }, [btn('Select all', 'sm', function () { items.forEach(function (x) { if (x.row.style.display !== 'none') { x.cb.checked = true; W.cust[x.c.tenantId] = true; } }); upd(); }), btn('Select none', 'sm', function () { items.forEach(function (x) { x.cb.checked = false; W.cust[x.c.tenantId] = false; }); upd(); }), cnt]));
  var nb = sh.nav(null, next, 'Next', true);
  function upd() { var n = Object.keys(W.cust).filter(function (k) { return W.cust[k]; }).length; cnt.textContent = n + ' selected'; nb.disabled = !n; if (gb.paint) { gb.paint(); } }
  upd();
}

function wzShowCreds(rows) {
  return new Promise(function (resolve) {
    var ov = el('div', { class: 'modal' }), box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
    box.appendChild(el('h3', { text: 'Emergency account passwords - shown only once' }));
    box.appendChild(note('Copy them now and store them offline (for example printed, in a safe). ALSecuro does not keep them and cannot show them again.', 'warn'));
    var t = el('table', { class: 'kvt' }); var lines = [];
    rows.forEach(function (r) { lines.push(r.tenant + '\t' + r.upn + '\t' + r.password); t.appendChild(el('tr', {}, [el('th', { text: r.tenant }), el('td', { text: r.upn }), el('td', { class: 'pre', text: r.password })])); });
    box.appendChild(t);
    function copy() { try { navigator.clipboard.writeText(lines.join('\n')); toast('Copied.'); } catch (e) { toast('Copy failed - select the text manually.', true); } }
    function save() { var a = el('a', { href: URL.createObjectURL(new Blob([lines.join('\r\n')], { type: 'text/plain' })), download: 'break-glass-accounts.txt' }); document.body.appendChild(a); a.click(); a.remove(); }
    box.appendChild(el('div', { class: 'mactions' }, [btn('Copy all', '', copy), btn('Download .txt', '', save), btn('I have stored them safely', 'primary', function () { ov.remove(); resolve(true); })]));
    document.body.appendChild(ov);
  });
}
/* ----- deployment wizard (guided: 5 modes; manual: JSON folder) ----- */
function openDeployWizard(opts) {
  opts = opts || {};
  var W = { cust: {}, mode: opts.mode || 'auto', rows: [], plan: null, caState: 'off', bg: '', sel: [], setIds: [], preview: null, result: null, importInfo: S.importId ? 'A folder is already imported - compare it, or choose another.' : 'No folder chosen yet.' };
  (opts.tenantIds && opts.tenantIds.length ? opts.tenantIds : selIds()).forEach(function (i) { W.cust[i] = true; });   // a report's "Fix" link brings its customer along
  var sh = wzShell(opts.title || (opts.mode === 'import' ? 'Import your own JSON files' : 'Deployment'));
  var LABEL = { customers: 'Customers', what: opts.mode === 'import' ? 'JSON folder' : 'What to deploy', check: 'Check customers', review: 'Review', options: 'Preview', deploy: 'Deploy', result: 'Result' };
  function flow() { if (W.mode === 'purview' || W.mode === 'azure') { return ['customers', 'what', 'options', 'result']; } return (W.mode === 'settings' || W.mode === 'breakglass' || W.mode === 'indicators') ? ['customers', 'what', 'options', 'deploy', 'result'] : ['customers', 'what', 'check', 'review', 'options', 'deploy', 'result']; }
  var cur = 'customers';
  function chosen() { return Object.keys(W.cust).filter(function (k) { return W.cust[k]; }); }
  function go(n) { cur = n; draw(); }
  function prev(n) { if (n === 'what' && opts.lock && W.addonStarted) { if (W.deployedAny) { return null; } /* something already ran: going back to the first step would mix two runs */ return function () { opts.lock = false; W.mode = W.baseMode || 'manual'; W.pending = null; W.queueAll = null; W.addonStarted = false; go('what'); }; } var f = flow(), i = f.indexOf(n); var t = f[Math.max(0, i - 1)]; if (t === 'check') { t = f[Math.max(0, i - 2)]; } /* 'check' re-runs the comparison and jumps forward again, so Back skips it */ return function () { if (sh.busy && t !== 'check') { sh.busy = false; } go(t); }; }
  function queueBar() {
    // several solutions were ticked: they run one after another - show all of them, which one is open now and which follow
    var now = W.addonStarted ? W.curAddon : 'policies', i = W.queueAll.indexOf(now), bar = el('div', { class: 'wzqueue' }, [el('span', { class: 'muted', text: 'Your choice, one after another:' })]);
    var sk = W.skipped || {};
    W.queueAll.forEach(function (k, n) { bar.appendChild(el('span', { class: 'wzq' + (n < i ? ' done' : n === i ? ' now' : ''), text: (n < i ? (sk[k] ? '\u2013 ' : '\u2713 ') : (n + 1) + '. ') + (k === 'policies' ? 'Policies' : ADDON_LABEL[k]) + (n === i ? ' (now)' : n < i && sk[k] ? ' (skipped)' : '') })); });
    // the next item can be reached without deploying this one (a preview alone must not be a dead end)
    if (W.addonStarted && W.pending && W.pending.length && cur !== 'result' && cur !== 'deploy') {   // the policies step has its own 'Skip the policies' button
      bar.appendChild(btn('Skip to: ' + ADDON_LABEL[W.pending[0]], 'sm', function () {
        if (sh.busy) { toast('A run is still going - wait for it to finish.', true); return; }
        W.skipped = W.skipped || {}; W.skipped[now] = true; startAddons(W.pending);
      }));
    }
    return bar;
  }
  function nextOf(n) { var f = flow(); return f[Math.min(f.length - 1, f.indexOf(n) + 1)]; }
  function draw() {
    var f = flow(); sh.steps = f.map(function (k) { return [k, LABEL[k]]; }); sh.idx = Math.max(0, f.indexOf(cur)); sh.drawHead(); sh.body.textContent = '';
    if (W.queueAll && W.queueAll.length > 1 && (W.addonStarted || (cur !== 'customers' && cur !== 'what'))) { sh.body.appendChild(queueBar()); }
    ({ customers: dCustomers, what: dWhat, check: dCheck, review: dReview, options: (W.mode === 'purview' ? dPurviewOptions : W.mode === 'azure' ? dAzureOptions : dOptions), deploy: dDeploy, result: (W.mode === 'purview' ? dPurviewResult : W.mode === 'azure' ? dAzureResult : dResult) })[cur]();
  }
  function pimBody() { if (!W.pim || !W.pim.on || W.mode !== 'settings' || W.tsArea === 'mdo' || W.pimShown === false) { return null; } var ch = {}; var tk = chosen(); Object.keys(W.pim.choice || {}).forEach(function (k) { if (W.pim.choice[k] && tk.indexOf(k) >= 0) { ch[k] = W.pim.choice[k]; } }); return { roles: W.pim.roles, choices: ch }; }   // only customers that are still ticked
  function pimCard() {
    // PIM: require a Conditional Access authentication context when privileged roles are activated (per customer: Entra ID P2 + a context that a CA policy with a grant control requires)
    W.pim = W.pim || { on: false, roles: ['Global Administrator'], choice: {} };
    var card = el('div', { class: 'pimgroup' }); card.appendChild(el('div', { class: 'pimhead' }, [osIcon('shield'), el('b', { text: 'Privileged Identity Management (PIM)' }), el('span', { class: 'muted', text: ' 1 setting' })])); var inner = el('div');
    var cb = check('PIM: require a Microsoft Entra Conditional Access authentication context when privileged roles are activated (Entra ID P2)', W.pim.on);
    cb.input.onchange = function () { W.pim.on = cb.input.checked; draw2(); };
    card.appendChild(cb.el); card.appendChild(inner);
    function draw2() {
      inner.textContent = ''; if (!W.pim.on) { return; }
      inner.appendChild(el('p', { class: 'muted', text: 'Privileged Identity Management > Microsoft Entra roles > Role settings > Activation > On activation, require: Microsoft Entra Conditional Access authentication context. The ALSO baseline uses the authentication context "Tier 0 Admins", required by the Conditional Access policy E5-ALSO-CA106-Tier0Admins-AllApps-AnyPlatform-Grant-RequirePhishingResistantMFAOnRoleActivation (phishing-resistant MFA) - both come with the ALSO Conditional Access package (E5 tier). Choose the context per customer; customers without Entra ID P2, without the context or without a policy that requires it are skipped.' }));
      inner.appendChild(el('p', { class: 'muted' }, [el('span', { class: 'spin' }), document.createTextNode(' Checking licences, authentication contexts and Conditional Access policies...')]));
      var pimTk = W.pimTok = (W.pimTok || 0) + 1;   // switched off and on quickly: only the newest answer is drawn
      act('pim/authcontext', { tenantIds: chosen() }).then(awaitAsync).then(function (r) {
        if (!sh.alive() || W.pimTok !== pimTk || !W.pim.on) { return; } inner.removeChild(inner.lastChild);
        if (!r || r.ok === false) { inner.appendChild(note((r && r.error) || 'The check could not run.', 'warn')); return; }
        var roles = el('div', { class: 'toolbar' }); (r.roles || []).forEach(function (n) { var c = check(n, W.pim.roles.indexOf(n) >= 0); c.input.onchange = function () { W.pim.roles = W.pim.roles.filter(function (x) { return x !== n; }); if (c.input.checked) { W.pim.roles.push(n); } }; roles.appendChild(c.el); });
        inner.appendChild(el('b', { text: 'Roles' })); inner.appendChild(roles);
        var t = el('table', { class: 'kvt' });
        (r.rows || []).forEach(function (x) {
          var td = el('td');
          if (x.error) { td.appendChild(el('span', { class: 'muted', text: x.error })); }
          else if (!x.p2) { td.appendChild(el('span', { class: 'muted', text: 'No Entra ID P2 licence - skipped.' })); delete W.pim.choice[x.tenantId]; }
          else if (!(x.contexts || []).length) { td.appendChild(el('span', { class: 'muted', text: 'No authentication context exists yet - create one in Conditional Access > Authentication contexts first.' })); delete W.pim.choice[x.tenantId]; }
          else {
            var selEl = el('select', {}); selEl.appendChild(el('option', { value: '', text: 'Do not change' }));
            x.contexts.forEach(function (c) { var pol = (c.policies || []).filter(function (p) { return p.hasGrant; }).map(function (p) { return p.name + (p.state === 'enabled' ? '' : p.state === 'disabled' ? ' - OFF' : ' - report-only'); }); selEl.appendChild(el('option', { value: c.ready ? c.id : '', text: c.id + ' - ' + c.name + (c.ready ? ' (required by: ' + pol.join(', ') + ')' : pol.length ? ' - its policy is not switched On yet (' + pol.join(', ') + ')' : ' - no Conditional Access policy requires it yet (deploy ALSO Conditional Access E5: CA106)'), disabled: !c.ready })); });
            if (x.contexts.some(function (c) { return !c.ready && c.hasPolicy; })) { td.appendChild(el('div', { class: 'muted', text: 'A context can be chosen once the Conditional Access policy that requires it is switched On. Before that PIM would drop its own MFA requirement while nothing enforces the context.' })); }
            if (W.pim.choice[x.tenantId] === undefined) { var rd = x.contexts.filter(function (c) { return c.ready; }); var best = rd.filter(function (c) { return /tier\s*0/i.test(c.name) || (c.policies || []).some(function (p) { return /CA106/i.test(p.name); }); })[0] || rd[0]; W.pim.choice[x.tenantId] = best ? best.id : ''; }
            selEl.value = W.pim.choice[x.tenantId] || ''; selEl.onchange = function () { W.pim.choice[x.tenantId] = selEl.value; }; td.appendChild(selEl);
            if (x.current) { td.appendChild(el('div', { class: 'muted', text: 'Now: ' + x.current })); }
          }
          t.appendChild(el('tr', {}, [el('th', { text: x.name }), td]));
        });
        inner.appendChild(t);
      }).catch(function (e) { if (!sh.alive() || W.pimTok !== pimTk || !W.pim.on) { return; } inner.textContent = ''; inner.appendChild(note('The PIM check could not run: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Untick and tick it to try again.', 'warn')); });
    }
    draw2(); return card;
  }
  function pvOptions() { var p = W.pv || {}; return { skipTenantSettings: !p.tenantSettings, skipLabels: !p.labels, skipDlp: !p.dlp, applyRetention: !!p.retention, skipAi: !p.ai, adoptExisting: !!p.adopt, bpOnly: p.lic === 'bp', licAuto: (p.lic || 'auto') === 'auto' }; }
  function dPurviewOptions() {
    sh.body.appendChild(el('h4', { text: 'Preview and deploy Purview' })); api('POST', 'purview/warm', { tenantIds: chosen() });
    sh.body.appendChild(note('The preview starts by itself: it checks ' + chosen().length + ' customer(s) at the same time and changes nothing; the result appears here per customer. Deploy now creates only what is missing. Needs Compliance Administrator (and Exchange Administrator for the audit log).'));
    var pv = el('div', { class: 'wzpreview' }); sh.body.appendChild(pv);
    var starting = false, nb = null, sig = chosen().join(',') + '|' + JSON.stringify(pvOptions());
    var previewed = W.pvPrevSig === sig;   // Deploy is offered once a preview of exactly this choice was started
    function start(what) {
      if (starting) { return; } starting = true;   // a double click must never start two runs per customer
      sh.foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel') { b.disabled = true; } });
      sh.setStatus(what ? 'Starting the preview in the background...' : 'Starting the deployment in the background...', 'busy');
      act('purview/run', { tenantIds: chosen(), options: pvOptions(), whatIf: what, confirmed: !what }).then(function (r) {
        starting = false; sh.foot.querySelectorAll('button').forEach(function (b) { b.disabled = false; });
        sh.setStatus('');
        if (!r || r.ok === false) { if (nb) { nb.disabled = !previewed; } sh.setStatus((r && r.error) || 'Cancelled.', r && r.error ? 'warn' : ''); return; }
        if (what) { previewed = true; W.pvPrevSig = sig; W.pvPrevMsg = r.message; W.pvPrevT = (r.reports || []).map(function (x) { return x.tenantId; }).filter(Boolean); }
        if (nb) { nb.disabled = !previewed; }
        W.pvMsg = r.message; W.pvReports = r.reports || []; W.pvWhat = what;
        var runT = (r.reports || []).map(function (x) { return x.tenantId; }).filter(Boolean); W.pvRunT = runT;
        if (what) { pv.textContent = ''; pv.appendChild(note(r.message, runT.length ? 'ok' : 'warn')); if (runT.length) { pv.appendChild(purviewRunBox(runT, true)); } }
        else { go('result'); }
      }).catch(function (e) { starting = false; if (!sh.alive()) { return; } sh.foot.querySelectorAll('button').forEach(function (b) { b.disabled = false; }); if (nb) { nb.disabled = !previewed; } sh.setStatus('Purview: no answer from ALSecuro (' + ((e && e.message) || 'connection lost') + '). Check the activity log before you start it again.', 'warn'); });
    }
    nb = sh.nav(function () { go('what'); }, function () { modal('Deploy the Purview baseline?', 'Customer: ' + custNames(chosen()) + '\n\nThe ticked Purview items are created in the customer tenant. Objects that already exist are not changed. You can remove what ALSecuro created later under Undo.', { ok: 'Deploy now' }).then(function (ok) { if (ok) { start(false); } }); }, 'Deploy now');
    sh.foot.insertBefore(btn('Preview again', '', function () { start(true); }), nb);
    // the preview starts by itself: nobody has to find a button first. Coming back with the same customers and items shows the earlier preview.
    if (previewed && (W.pvPrevT || []).length) { pv.appendChild(note(W.pvPrevMsg || 'Preview started.', 'ok')); pv.appendChild(purviewRunBox(W.pvPrevT, true)); }
    else { nb.disabled = true; nb.title = 'The preview runs first'; setTimeout(function () { if (sh.alive() && cur === 'options' && W.mode === 'purview') { start(true); } }, 50); }
  }
  function dPurviewResult() {
    sh.body.appendChild(el('h4', { text: 'Purview deployment' })); sh.body.appendChild(note(W.pvMsg || 'Started.', 'ok'));
    if ((W.pvRunT || []).length) { sh.body.appendChild(purviewRunBox(W.pvRunT, false)); }
    sh.body.appendChild(el('p', { class: 'muted', text: 'To remove what ALSecuro deployed: Undo / Delete > Undo > the "Purview baseline" row (removes only what ALSecuro created).' }));
    var pvClose = sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none'; sh.setStatus(''); addContinue(pvClose);
  }
  var AZ_INPUT_LABEL = { logDest: 'Where to send the logs (Log Analytics workspace or storage account)', la: 'Log Analytics workspace', flow: 'Storage account for flow logs', email: 'Security contact email', vmPlan: 'Defender for Servers plan' };
  var AZ_RISKY = ['HighImpact', 'Irreversible', 'Paid'];
  function azResultsView(box, tenants, whatIf) {
    box.textContent = '';
    (tenants || []).forEach(function (t) {
      var card = el('div', { class: 'card' }); var head = el('div', { class: 'azcard-head' }, [el('b', { text: t.name })]); card.appendChild(head);
      var cnt = t.counts || {}; Object.keys(cnt).sort().forEach(function (k) { head.appendChild(el('span', { class: badgeClass(/fail|error/i.test(k) ? 'failed' : /skip|needs/i.test(k) ? 'warn' : 'ok'), text: cnt[k] + ' ' + k })); });
      if (t.waiting) { card.appendChild(el('p', { class: 'muted' }, [el('span', { class: 'spin' }), document.createTextNode(' Waiting for a free slot - it starts automatically (a few customers run at the same time).')])); }
      else if (!t.done) { card.appendChild(el('p', { class: 'muted' }, [el('span', { class: 'spin' }), document.createTextNode(' Running in the background - nothing opens on screen.')])); }
      else if (t.error) { card.appendChild(note('Not started: ' + t.error.replace(/^NeedsAzureWrite: /, ''), 'warn')); }
      else if (t.failed) { card.appendChild(note('The run ended without a result - read the log below.', 'warn')); }
      else { var nf = Object.keys(cnt).filter(function (k) { return /fail|error/i.test(k); }).reduce(function (n, k) { return n + cnt[k]; }, 0); card.appendChild(note(whatIf ? 'Preview done - nothing was changed. This is what Apply would do.' : nf ? 'Finished with ' + nf + ' failure(s) - see Details. Everything else was applied; the Azure baseline is audited again in the background.' : 'Done. The Azure baseline is checked again in the background so the findings show the new state.', nf ? 'warn' : 'ok')); }
      if ((t.rows || []).length) { var rk = function (x) { return /fail|error/i.test(x.status) ? 0 : /skip|needs/i.test(x.status) ? 1 : 2; }; var tb = makeTable({ key: 'k', search: t.rows.length > 15, max: 320, columns: [{ k: 'control', l: 'Control' }, { k: 'resource', l: 'Resource' }, { k: 'status', l: 'Result', t: 'badge' }, { k: 'action', l: 'What was done' }, { k: 'details', l: 'Details' }], rows: [], empty: '' }); tb.set(t.rows.slice().sort(function (a, b) { return rk(a) - rk(b); }).map(function (r, i) { var o = Object.assign({}, r); o.k = i; return o; })); card.appendChild(tb.el); }
      if (t.log) { card.appendChild(el('details', {}, [el('summary', { text: 'Log' }), el('pre', { class: 'log', style: 'max-height:200px;overflow:auto', text: t.log })])); }
      box.appendChild(card);
    });
  }
  function azPoll(box, whatIf, onDone) {
    var t0 = Date.now(), net = {};
    (function poll() {
      if (!sh.alive() || !document.body.contains(box)) { return; }
      api('GET', 'azure/remediation?tenants=' + encodeURIComponent((W.azRunT || chosen()).join(','))).then(function (r) {
        var ts = (r && r.tenants) || []; azResultsView(box, ts, whatIf); W.azRes = ts;
        var all = ts.length && ts.every(function (x) { return x.done; });
        if (all) { sh.setStatus(''); if (onDone) { onDone(ts); } } else if (Date.now() - t0 < 3600000) { sh.setStatus('Azure ' + (whatIf ? 'preview' : 'remediation') + ' is running in the background (' + Math.round((Date.now() - t0) / 1000) + ' s)...', 'busy'); setTimeout(poll, 2500); }
        netOk(net);
      }).catch(function () { if (Date.now() - t0 < 3600000) { netRetry(net, poll, function () { sh.setStatus(LOST_TEXT + ' Still trying - the Azure run itself is not stopped.', 'warn'); }); } });
    })();
  }
  function azNoFixList(tenants) {
    var box = el('div', { class: 'azlist' });
    tenants.filter(function (t) { return !t.auto; }).forEach(function (t) { box.appendChild(el('div', { class: 'azcard-none' }, [el('b', { text: t.name }), el('span', { class: 'muted', text: ' - ' + t.why })])); });
    return box;
  }
  function azAuditLine(ti) {
    // last Azure audit: when, outcome, age warning and a Re-run button (the audit runs in the background and the list is refreshed when it ends)
    var a = ti.audit || {}, st = a.status || 'none', line = el('div', { class: 'muted' });
    var when = a.dataUtc ? new Date(a.dataUtc).toLocaleString() : '';
    var age = a.dataUtc ? (Date.now() - new Date(a.dataUtc).getTime()) / 3600000 : null;
    var txt = st === 'none' ? 'No Azure audit yet.' : 'Last Azure audit: ' + (a.finishedUtc ? new Date(a.finishedUtc).toLocaleString() : when) + ' - ' + st + (st === 'failed' && when ? ' (data shown is from ' + when + ')' : '') + (a.error ? ' - ' + a.error : '');
    line.appendChild(el('span', { text: txt + (ti.running ? ' - running now...' : '') + ' ' }));
    if (age !== null && age > (W.azStaleH || 24)) { line.appendChild(el('span', { class: 'badge b-warn', text: 'Old data (' + Math.round(age) + ' h)' })); line.appendChild(document.createTextNode(' ')); }
    var b = btn('Re-run Azure assessment', 'sm', function () { b.disabled = true; act('azure', { tenantIds: [ti.tenantId], what: 'Audit' }).then(function () { b.textContent = 'Started - reopen this list when it has finished'; }).catch(function () { b.disabled = false; }); });
    if (ti.running) { b.disabled = true; }
    line.appendChild(b); return line;
  }
  function azPickView(box, rows, tenants) {
    // findings grouped PER CUSTOMER: what fails, how many resources, what the fix changes, its impact; one tick per customer selects all of its fixes
    var sel = {}; (W.azSelIds || []).forEach(function (i) { if (rows.some(function (x) { return x.id === i; })) { sel[i] = true; } });
    function sync() { W.azSelIds = Object.keys(sel).filter(function (k) { return sel[k]; }); W.azControls = Object.keys(rows.filter(function (x) { return sel[x.id]; }).reduce(function (m, x) { m[x.controlId] = 1; return m; }, {})); sum.textContent = W.azSelIds.length + ' fix(es) selected for ' + Object.keys(rows.filter(function (x) { return sel[x.id]; }).reduce(function (m, x) { m[x.tenantId] = 1; return m; }, {})).length + ' customer(s)'; }
    var sum = el('b'); var list = el('div', { class: 'wzscroll azlist' });
    var by = {}, order = []; rows.forEach(function (x) { if (!by[x.tenantId]) { by[x.tenantId] = []; order.push(x.tenantId); } by[x.tenantId].push(x); });
    var tinfo = {}; tenants.forEach(function (t) { tinfo[t.tenantId] = t; });
    var sevRank = { Critical: 0, High: 1, Medium: 2, Low: 3 };
    function draw() {
      list.textContent = '';
      order.forEach(function (tid) {
        var items = by[tid].slice().sort(function (a, b) { return (sevRank[a.severity] === undefined ? 9 : sevRank[a.severity]) - (sevRank[b.severity] === undefined ? 9 : sevRank[b.severity]) || (a.controlId < b.controlId ? -1 : 1); });
        var ti = tinfo[tid] || {}; var nOn = items.filter(function (x) { return sel[x.id]; }).length;
        var all = el('input', { type: 'checkbox' }); all.checked = nOn === items.length; all.indeterminate = nOn > 0 && nOn < items.length;
        all.onchange = function () { items.forEach(function (x) { sel[x.id] = all.checked; }); sync(); draw(); };
        var res = items.reduce(function (n, x) { return n + (x.resources || 0); }, 0), hi = items.filter(function (x) { return x.severity === 'High' || x.severity === 'Critical'; }).length;
        var card = el('div', { class: 'card azcard' });
        card.appendChild(el('label', { class: 'azcard-head' }, [all, el('b', { text: items[0].tenant }), el('span', { class: 'muted', text: items.length + ' fixable control(s) on ' + res + ' resource(s)' + (hi ? ', ' + hi + ' high' : '') + (ti.manual ? ' - plus ' + ti.manual + ' that need a manual fix (Azure report)' : '') + (ti.audited ? ' - audit ' + new Date(ti.audited).toLocaleString() : '') + (ti.access === 'CSP' ? ' - via CSP partner access' : '') })]));
        card.appendChild(azAuditLine(ti));
        items.forEach(function (x) {
          var cb = el('input', { type: 'checkbox' }); cb.checked = !!sel[x.id]; cb.onchange = function () { sel[x.id] = cb.checked; sync(); draw(); };
          var risky = AZ_RISKY.indexOf(x.impact) >= 0;
          card.appendChild(el('label', { class: 'azrow' }, [cb, el('span', { class: 'azctl', text: x.controlId }), el('span', { class: badgeClass(x.severity || ''), text: x.severity || '-' }), el('span', { class: 'azwhat' }, [el('b', { text: x.check }), el('br'), el('span', { class: 'muted', text: (x.change ? 'Fix: ' + x.change : x.hint || '') })]), el('span', { class: 'muted', text: x.resources + ' resource(s)' }), el('span', { class: 'badge ' + (risky ? 'b-bad' : x.impact === 'Safe' ? 'b-ok' : 'b-warn'), text: x.impact || 'Safe' })]));
        });
        list.appendChild(card);
      });
      var none = tenants.filter(function (t) { return !t.auto; }); if (none.length) { list.appendChild(el('h4', { text: 'Nothing to fix automatically' })); list.appendChild(azNoFixList(tenants)); }
    }
    function setAll(f) { rows.forEach(function (x) { sel[x.id] = f(x); }); sync(); draw(); }
    box.appendChild(el('div', { class: 'toolbar' }, [btn('Select all safe fixes', 'sm', function () { setAll(function (x) { return (x.impact || 'Safe') === 'Safe'; }); }), btn('Select everything', 'sm', function () { setAll(function () { return true; }); }), btn('Select none', 'sm', function () { setAll(function () { return false; }); }), sum]));
    box.appendChild(list); sync(); draw();
  }
  function dAzureOptions() {
    // three clear steps: 1 choose the fixes, 2 pick the values some fixes need (from the customer's own Azure resources), 3 preview, then apply
    var selIds = W.azSelIds || [], rows = (W.azRows || []).filter(function (r) { return selIds.indexOf(r.id) >= 0; }); var sel = Object.keys(rows.reduce(function (m, r) { m[r.controlId] = 1; return m; }, {}));
    sh.body.appendChild(el('h4', { text: 'Azure remediation' }));
    if (!sel.length) { sh.body.appendChild(note('No control was ticked. Go back and tick the findings to fix.', 'warn')); sh.nav(function () { go('what'); }, null); return; }
    W.azOn = W.azOn || {}; W.azIn = W.azIn || {}; W.azEmail = W.azEmail || '';
    var byCtl = {}; rows.forEach(function (r) { var c = byCtl[r.controlId] = byCtl[r.controlId] || { id: r.controlId, change: r.change || r.check, impact: r.impact || 'Safe', tenants: {}, needs: (r.needs || []).filter(function (n) { return n; }), rows: [] }; c.tenants[r.tenantId] = r.tenant; c.rows.push(r); });
    var ctls = Object.keys(byCtl).map(function (k) { if (W.azOn[k] === undefined) { W.azOn[k] = true; } return byCtl[k]; });
    var tenants = {}; rows.forEach(function (r) { tenants[r.tenantId] = r.tenant; });
    var s1 = el('div', { class: 'card azstep' }), sr = el('div', { class: 'card azstep' }), s2 = el('div', { class: 'card azstep' }), s3 = el('div', { class: 'card azstep' }), res = el('div', { class: 'wzpreview' });
    sh.body.appendChild(s1); sh.body.appendChild(sr); sh.body.appendChild(s2); sh.body.appendChild(s3); sh.body.appendChild(res);
    var targets = null;
    W.azPick = W.azPick || {};   // tenant -> control -> { resourceId: true }; a resource is only changed when it is ticked here (the server checks it again)
    function picked(r) { var m = (W.azPick[r.tenantId] = W.azPick[r.tenantId] || {}); if (!m[r.controlId]) { m[r.controlId] = {}; (r.items || []).forEach(function (i) { m[r.controlId][i.resourceId] = true; }); } return m[r.controlId]; }
    function on() { return ctls.filter(function (c) { return W.azOn[c.id]; }); }
    function needs() {
      var n = {};
      on().forEach(function (c) {
        c.needs.forEach(function (x) { n[x] = true; });
        c.rows.forEach(function (r) { var pk = picked(r); (r.items || []).forEach(function (i) { if (pk[i.resourceId] && r.subItems && r.subItems[i.sub]) { (r.subItems[i.sub].needs || []).forEach(function (x) { n[x] = true; }); } }); });
      });
      return Object.keys(n);
    }
    function drawS1() {
      s1.textContent = ''; s1.appendChild(el('h3', { text: '1. What will be fixed' }));
      ctls.forEach(function (c) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = !!W.azOn[c.id]; cb.onchange = function () { W.azOn[c.id] = cb.checked; drawSR(); drawS2(); drawS3(); };
        var risky = AZ_RISKY.indexOf(c.impact) >= 0;
        s1.appendChild(el('label', { class: 'azrow' }, [cb, osIcon('azure'), el('span', { class: 'azctl', text: c.id }), el('span', { class: 'azwhat', text: c.change }), el('span', { class: 'badge ' + (risky ? 'b-bad' : c.impact === 'Safe' ? 'b-ok' : 'b-warn'), text: risky ? c.impact + ' - asks for YES' : c.impact }), el('span', { class: 'muted azcust', text: Object.keys(c.tenants).map(function (k) { return c.tenants[k]; }).join(', ') })]));
      });
    }
    function drawSR() {
      sr.textContent = ''; var withItems = on().filter(function (c) { return c.rows.some(function (r) { return (r.items || []).length; }); });
      sr.style.display = withItems.length ? '' : 'none'; if (!withItems.length) { return; }
      sr.appendChild(el('h3', { text: 'Choose resources' }));
      sr.appendChild(el('p', { class: 'muted', text: 'Only ticked resources are changed. Untick what must stay as it is.' }));
      withItems.forEach(function (c) {
        c.rows.forEach(function (r) {
          var items = r.items || []; if (!items.length) { return; }
          var pk = picked(r), q = '';
          var cnt = el('b'), list = el('div', { class: 'azlist', style: 'max-height:220px;overflow:auto' });
          function upd() { cnt.textContent = c.id + ' - ' + r.tenant + ': ' + items.filter(function (i) { return pk[i.resourceId]; }).length + ' of ' + items.length + ' selected'; }
          function drawL() {
            list.textContent = '';
            items.filter(function (i) { return !q || (i.name + ' ' + i.resourceGroup + ' ' + i.subscription + ' ' + (i.subLabel || '')).toLowerCase().indexOf(q) >= 0; }).forEach(function (i) {
              var cb = el('input', { type: 'checkbox' }); cb.checked = !!pk[i.resourceId]; cb.onchange = function () { pk[i.resourceId] = cb.checked; upd(); drawS2(); drawS3(); };
              list.appendChild(el('label', { class: 'azrow' }, [cb, el('span', { class: 'azwhat' }, [el('b', { text: i.subLabel || i.name }), el('br'), el('span', { class: 'muted', text: [i.resourceGroup, i.subscription].filter(function (x) { return x; }).join(' / ') + (i.current || i.expected ? ' - ' + (i.current || '?') + ' -> ' + (i.expected || '?') : '') })])]));
            });
          }
          function setAllR(v) { items.forEach(function (i) { pk[i.resourceId] = v; }); upd(); drawL(); drawS2(); drawS3(); }
          var se = el('input', { type: 'search', placeholder: 'Search' }); se.oninput = function () { q = se.value.trim().toLowerCase(); drawL(); };
          sr.appendChild(el('div', { class: 'toolbar' }, [cnt, btn('Select all', 'sm', function () { setAllR(true); }), btn('Clear', 'sm', function () { setAllR(false); }), se])); sr.appendChild(list); upd(); drawL();
        });
      });
    }
    function pick(tid, key, list, placeholder) {
      W.azIn[tid] = W.azIn[tid] || {};
      var s = el('select', {}); s.appendChild(el('option', { value: '', text: placeholder }));
      (list || []).forEach(function (o) { s.appendChild(el('option', { value: o.id, text: o.name })); });
      if (W.azIn[tid][key] === undefined && list && list.length === 1) { W.azIn[tid][key] = list[0].id; }
      s.value = W.azIn[tid][key] || ''; s.onchange = function () { W.azIn[tid][key] = s.value; drawS3(); }; return s;
    }
    function drawS2() {
      var n = needs(); s2.textContent = ''; s2.style.display = n.length ? '' : 'none'; if (!n.length) { return; }
      s2.appendChild(el('h3', { text: '2. Values some fixes need' }));
      s2.appendChild(el('p', { class: 'muted', text: 'Pick them from the customer\'s own Azure resources. A fix whose value is not chosen is simply skipped for that customer (nothing breaks).' }));
      if (n.indexOf('email') >= 0) { var em = el('input', { type: 'email', placeholder: 'security@customer.com', value: W.azEmail }); em.oninput = function () { W.azEmail = em.value.trim(); drawS3(); }; s2.appendChild(el('label', { class: 'field' }, [el('span', { class: 'muted', text: AZ_INPUT_LABEL.email + ' (MDC-02, all customers)' }), em])); }
      if (n.indexOf('vmPlan') >= 0) { var vp = el('select', {}, [el('option', { value: '', text: '- choose the plan -' }), el('option', { value: 'P1', text: 'Plan 1 - Defender for Endpoint integration, basic protection (lower cost)' }), el('option', { value: 'P2', text: 'Plan 2 - Plan 1 plus vulnerability assessment, file integrity monitoring, just-in-time VM access' })]); vp.value = W.azVmPlan || ''; vp.onchange = function () { W.azVmPlan = vp.value; drawS3(); }; s2.appendChild(el('label', { class: 'field' }, [el('span', { class: 'muted', text: AZ_INPUT_LABEL.vmPlan + ' (MDC-01, all customers - used only where Defender for Servers is turned on; a plan a subscription already has is kept)' }), vp])); }
      if (n.indexOf('retentionDays') >= 0) { var rd = el('input', { type: 'number', min: 30, max: 730, value: W.azRet || 90 }); rd.oninput = function () { W.azRet = rd.value; drawS3(); }; s2.appendChild(el('label', { class: 'field' }, [el('span', { class: 'muted', text: 'Log Analytics retention in days (LOG-04, 30-730, default 90)' }), rd])); }
      var per = n.filter(function (x) { return x !== 'email' && x !== 'vmPlan' && x !== 'retentionDays'; }); if (!per.length) { return; }
      if (!targets) { s2.appendChild(el('p', { class: 'muted' }, [el('span', { class: 'spin' }), document.createTextNode(' Reading the customers\' workspaces and storage accounts...')])); return; }
      var t = el('table', { class: 'kvt' });
      (targets.tenants || []).filter(function (x) { return tenants[x.tenantId]; }).forEach(function (x) {
        var td = el('td');
        if (x.error) { td.appendChild(el('div', { class: 'muted', text: x.error })); }
        per.forEach(function (k) {
          var list = k === 'la' ? x.workspaces : k === 'flow' ? x.storage : (x.workspaces || []).concat(x.storage || []);
          td.appendChild(el('div', { class: 'azpick' }, [el('span', { class: 'muted', text: AZ_INPUT_LABEL[k] }), pick(x.tenantId, k, list, list && list.length ? '- skip these fixes for this customer -' : 'Nothing found in this customer - these fixes are skipped')]));
        });
        t.appendChild(el('tr', {}, [el('th', { text: x.name }), td]));
      });
      s2.appendChild(t);
    }
    function drawS3() {
      s3.textContent = ''; s3.appendChild(el('h3', { text: (needs().length ? '3' : '2') + '. Preview, then apply' }));
      var c = on(), risky = c.filter(function (x) { return AZ_RISKY.indexOf(x.impact) >= 0; });
      s3.appendChild(el('p', { text: c.length + ' fix(es) for ' + Object.keys(tenants).length + ' customer(s). Preview first: it changes nothing and shows per resource what would happen. Apply changes runs in the background (no window), writes a rollback snapshot first and shows the result per resource.' }));
      if (risky.length) { s3.appendChild(note(risky.map(function (x) { return x.id + ' (' + x.impact + ')'; }).join(', ') + ': you will be asked to type YES before these are applied.', 'warn')); }
    }
    drawS1(); drawSR(); drawS2(); drawS3();
    if (ctls.some(function (c) { return c.needs.some(function (n) { return n === 'logDest' || n === 'la' || n === 'flow'; }); })) { api('GET', 'azure/targets?tenants=' + encodeURIComponent(Object.keys(tenants).join(','))).then(awaitAsync).then(function (r) { if (r && r.rows) { r.tenants = r.rows; } targets = r || { tenants: [] }; if (r && r.ok === false) { sh.setStatus('The workspaces / storage accounts of the customers could not be read: ' + (r.error || 'unknown error') + ' - fixes that need one cannot be applied.', 'warn'); } if (sh.alive()) { drawS2(); } }).catch(function (e) { targets = { tenants: [] }; if (sh.alive()) { drawS2(); sh.setStatus('The workspaces / storage accounts of the customers could not be read (' + ((e && e.message) || 'no answer') + ') - go Back and Next to try again.', 'warn'); } }); }
    function run(whatIf) {
      var ctl = on().map(function (x) { return x.id; }); if (!ctl.length) { sh.setStatus('Tick at least one fix.', 'warn'); return; }
      if (!whatIf && needs().indexOf('vmPlan') >= 0 && !W.azVmPlan) { sh.setStatus('Choose the Defender for Servers plan (Plan 1 or Plan 2) first.', 'warn'); return; }
      var rd0 = parseInt(W.azRet || 90, 10); if (needs().indexOf('retentionDays') >= 0 && !(rd0 >= 30 && rd0 <= 730)) { sh.setStatus('Retention must be 30-730 days.', 'warn'); return; }
      var resBy = {}, none = [];
      on().forEach(function (c) { c.rows.forEach(function (r) { if (!(r.items || []).length) { return; } var pk = picked(r), ids = r.items.filter(function (i) { return pk[i.resourceId]; }).map(function (i) { return i.resourceId; }); (resBy[r.tenantId] = resBy[r.tenantId] || {})[r.controlId] = ids; if (!ids.length) { none.push(c.id); } }); });
      if (none.length && none.length === on().length) { sh.setStatus('No resource is ticked.', 'warn'); return; }
      sh.setStatus(whatIf ? 'Starting the preview...' : 'Starting the remediation...', 'busy'); lockAz(true);   // Back / Preview / Apply wait until this run has ended - a second press never starts a second run
      var byT = {}; rows.forEach(function (r) { if (ctl.indexOf(r.controlId) >= 0) { (byT[r.tenantId] = byT[r.tenantId] || []).push(r.controlId); } }); act('azure', { tenantIds: Object.keys(byT), what: 'Remediate', whatIf: whatIf, controls: ctl, controlsByTenant: byT, resourcesByTenant: resBy, inputs: { email: W.azEmail, vmPlan: W.azVmPlan || '', retentionDays: String(rd0) }, inputsByTenant: W.azIn }).then(function (r) {
        if (!r || r.ok === false) { lockAz(false); sh.setStatus((r && r.error) || 'Cancelled.', r && r.error ? 'warn' : ''); return; }
        W.azMsg = r.message; W.azWhatIf = whatIf; W.azRunT = r.tenantIds || null; azPoll(res, whatIf, function () { lockAz(false); if (!whatIf) { go('result'); } });
      }).catch(function (e) { lockAz(false); if (sh.alive()) { sh.setStatus('Azure: no answer from ALSecuro (' + ((e && e.message) || 'connection lost') + '). Check the activity log before you try again.', 'warn'); } });
    }
    function lockAz(v) { sh.busy = v; sh.foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel') { b.disabled = v; } }); }
    var nb = sh.nav(function () { go('what'); }, function () { run(false); }, 'Apply changes');
    sh.foot.insertBefore(btn('Preview (changes nothing)', '', function () { run(true); }), nb);
  }
  function dAzureResult() {
    sh.body.appendChild(el('h4', { text: 'Azure remediation finished' })); sh.body.appendChild(note('Results per customer. A rollback snapshot was saved first - roll back under Undo / Delete > Undo.', 'ok'));
    var box = el('div'); sh.body.appendChild(box); azResultsView(box, W.azRes || [], false);
    var azClose = sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none'; sh.setStatus(''); addContinue(azClose);
  }
  function dCustomers() { wzCustomerStep(sh, W, function () { W.preview = null; W.result = null; go('what'); }); }
  function addonList() { var l = [], a = W.addon || {}; if (a.bg) { l.push('breakglass'); } if (a.ts) { l.push('settings'); } if (a.mdo) { l.push('mdo'); } if (a.pv) { l.push('purview'); } if (a.mi) { l.push('indicators'); } if (a.az) { l.push('azure'); } return l; }
  var ADDON_LABEL = { breakglass: 'Break-glass accounts', settings: 'Tenant-wide settings', mdo: 'Defender for Office 365', purview: 'Purview', indicators: 'Defender for Endpoint indicators', azure: 'Azure remediation' };
  function addContinue(anchor) {
    if (!(W.pending && W.pending.length)) { return; }
    var nextKey = W.pending[0]; sh.body.appendChild(note('Next: ' + ADDON_LABEL[nextKey] + (W.pending.length > 1 ? ' (then ' + W.pending.slice(1).map(function (k) { return ADDON_LABEL[k]; }).join(', ') + ')' : '') + '. Press "Continue" when you are ready.', 'ok'));
    anchor.classList.remove('primary'); sh.foot.insertBefore(btn('Continue: ' + ADDON_LABEL[nextKey], 'primary', function () { W.deployedAny = true; startAddons(W.pending); }), anchor);
  }
  // ----- "What to deploy": one tree of categories with tick boxes, used by Automatic and Manually -----
  var TS_AREAS = [['Users', 'App registration, security groups, tenant creation, email sign-up, MSOnline PowerShell, agent blueprints'], ['Groups', 'Guests as owners of Microsoft 365 groups'], ['External collaboration', 'Guest access, invitations, self-service sign-up, leaving the organization'], ['Applications', 'User consent, admin consent requests, app password and certificate rules'], ['Agents', 'Inactivity lifecycle for agent identities'], ['Sign-in', 'Security defaults (only when Conditional Access is on)'], ['Sign-in methods', 'Passkeys, Authenticator, SMS, voice, Temporary Access Pass, OATH tokens, registration campaign'], ['Devices', 'MFA to join, LAPS, personal enrollment, BitLocker keys, compliance default'], ['SharePoint and OneDrive', 'Sharing, guests, legacy apps, idle sign-out, OneDrive retention'], ['Exchange Online', 'SMTP AUTH, external tag, auditing, MailTips, forwarding, storage providers']];   // the unified audit log is under Purview
  var PV_ITEMS = [['tenantSettings', 'Unified audit log', 'Needed for investigations and most alerts. Usually already on.'], ['labels', 'Sensitivity labels + label policy', 'Public, General, Confidential, Highly Confidential - published to all users.'], ['dlp', 'Data loss prevention (test mode)', 'Credit cards, IBAN and national ID numbers. Starts in test mode - nothing is blocked.'], ['retention', 'Keep mail 7 years (optional)', 'Retention policy for all mailboxes. Only when the customer wants it.']];
  var FAM_DESC = { ConditionalAccess: 'MFA, blocked legacy sign-in, risky sign-ins and admin protection. Created OFF - nothing is enforced until you switch it on.', Windows: 'Settings Catalog and administrative template policies, Defender controls, attack surface reduction (audit and block profiles), Autopilot and enrollment status page, Defender for Endpoint compliance, Windows Update rings, device health scripts, Company Portal and Microsoft 365 Apps. Created unassigned.', AIWindows11: 'Hardened Windows 11 for corporate-owned Intune devices, to limit unauthorized third-party AI access: app installation and execution controls, Microsoft Edge as the approved browser, Microsoft Store and proxy-bypass blocking, compliance policies and Conditional Access for compliant devices. Agent 365 Conditional Access policies (agent identity risk, resource access, compliant devices and networks) where the tenant has Agent 365. Created unassigned.', MacOS: 'Defender for Endpoint onboarding (replace the onboarding file in "MDE Auto Onboarding" with the customer\'s own: Defender portal > Settings > Endpoints > Onboarding > macOS), compliance, restrictions, updates, SSO, FileVault and Gatekeeper, Microsoft Edge and Microsoft 365 Apps settings. Created unassigned.', iOS: 'Defender onboarding and app configuration, app protection for BYOD and corporate devices, compliance (OS version, jailbreak, PIN, device risk) and Conditional Access. Created unassigned.', Android: 'Compliance for Android Enterprise, BYOD work profile and AOSP, app protection, Defender app configuration and automatic enrollment, Settings Catalog and Conditional Access. Created unassigned.', WindowsServer: 'Defender for Endpoint settings and security policies for Windows servers.', LinuxServer: 'Defender for Endpoint settings for Linux servers.', LinuxDesktop: 'Compliance and configuration for Linux desktops. Created unassigned.' };
  var DEV_FAMS = ['Windows', 'AIWindows11', 'MacOS', 'iOS', 'Android', 'WindowsServer', 'LinuxServer', 'LinuxDesktop'];
  function solState() {
    // automatic: nothing ticked at first, each solution with the tier from the licence (a fresh copy per wizard); manually: the operator's saved choice
    if (W.mode === 'auto') { if (!W.autoSol) { W.autoSol = {}; (W.lib || []).forEach(function (r) { W.autoSol[r.family] = W.autoSol[r.family] || { on: false, tier: 'auto' }; }); } return W.autoSol; }
    view.solSel = view.solSel || S.ui.sol || {}; return view.solSel;
  }
  function savedSelBar() {
    // saved selections (manual mode): which solutions are ticked and their tier, under a name. Add-ons (break-glass, tenant-wide settings, Purview, Azure) are not part of it - they are ticked per run.
    var list = (S.ui.solSaved || []).slice(), bar = el('div', { class: 'groupbar' }, [el('span', { class: 'muted', text: 'Saved selections:' })]);
    var sel = el('select', { class: 'custfilter' }, [el('option', { value: '', text: list.length ? 'Choose...' : 'None saved yet' })].concat(list.map(function (x, i) { return el('option', { value: String(i), text: x.name + ' (' + Object.keys(x.sol || {}).length + ' solution(s))' }); })));
    function cur() { return sel.value === '' ? null : list[+sel.value]; }
    bar.appendChild(sel);
    bar.appendChild(btn('Load', 'sm', function () {
      var x = cur(); if (!x) { toast('Choose a saved selection first.', true); return; }
      var known = {}; (W.lib || []).forEach(function (r) { known[r.family] = true; }); var sol = solState(), gone = [];
      Object.keys(sol).forEach(function (f) { if (sol[f]) { sol[f].on = false; } });
      Object.keys(x.sol || {}).forEach(function (f) { if (!known[f]) { gone.push(f); return; } sol[f] = { on: true, tier: (x.sol[f] && x.sol[f].tier) || 'auto' }; });
      saveSol(); draw(); toast('Selection "' + x.name + '" loaded' + (gone.length ? ' - no longer available and left out: ' + gone.join(', ') : '') + '. Nothing is changed until the preview is confirmed.', gone.length > 0);
    }, { disabled: !list.length }));
    bar.appendChild(btn('Save current selection...', 'sm', function () {
      var sol = solState(), keep = {}; Object.keys(sol).forEach(function (f) { if (sol[f] && sol[f].on) { keep[f] = { on: true, tier: sol[f].tier || 'auto' }; } });
      if (!Object.keys(keep).length) { toast('Tick at least one solution first.', true); return; }
      modal('Save this selection', 'Name for the ' + Object.keys(keep).length + ' ticked solution(s) and their tier. Add-ons such as break-glass accounts, tenant-wide settings, Purview and Azure are not saved - tick them per run.', { ok: 'Save', input: true, value: (cur() || {}).name || '' }).then(function (name) {
        if (name === null || name === undefined || name === false) { return; } name = String(name).trim();
        if (!/^[\p{L}\p{N} _.,&()+#/-]{1,40}$/u.test(name)) { toast('Use 1 to 40 letters, digits, spaces or . , & ( ) + # / - for the name.', true); return; }
        var rest = list.filter(function (y) { return y.name.toLowerCase() !== name.toLowerCase(); }); if (rest.length >= 20) { toast('At most 20 selections can be saved. Delete one first.', true); return; }
        rest.push({ name: name, sol: keep }); rest.sort(function (a, b) { return a.name.localeCompare(b.name); }); saveUi({ solSaved: rest }); toast('Selection "' + name + '" saved.'); draw();
      });
    }));
    bar.appendChild(btn('Delete', 'sm ghost', function () { var x = cur(); if (!x) { toast('Choose a saved selection first.', true); return; } modal('Delete the saved selection?', '"' + x.name + '" is removed from the list. Nothing else changes.', { ok: 'Delete' }).then(function (ok) { if (!ok) { return; } saveUi({ solSaved: list.filter(function (y) { return y !== x; }) }); draw(); }); }, { disabled: !list.length }));
    return bar;
  }
  function saveSol() { if (W.mode === 'manual') { saveUi({ sol: view.solSel }); } if (W.ccSync) { W.ccSync(); } }
  function syncAddons() {
    var a = W.addon; a.ts = Object.keys(W.tsAreas).some(function (k) { return W.tsAreas[k]; }); a.pv = PV_ITEMS.some(function (x) { return W.pv[x[0]]; });
  }
  function deployTree() {
    if (W.addonFor !== W.mode) { W.addon = null; W.addonFor = W.mode; W.tsAreas = null; W.pv = null; }
    var isAuto = W.mode === 'auto';
    W.addon = W.addon || { bg: false, ts: false, mdo: false, pv: false, mi: false, az: false };   // nothing is ticked at first - the operator ticks what to deploy
    W.tsAreas = W.tsAreas || {};
    W.pv = W.pv || { tenantSettings: false, labels: false, dlp: false, retention: false, ai: false, adopt: false, lic: 'auto' };
    var wrap = el('div', { class: 'dtree' }); var counters = [];
    var fams = {}; (W.lib || []).forEach(function (r) { var f = fams[r.family] = fams[r.family] || { id: r.family, title: r.title, tiers: [] }; f.tiers.push({ tier: r.tier, files: r.deployable }); });
    var sol = solState();
    // item = { name, desc, get(), set(v), extra }
    function famItem(f) {
      var fam = fams[f]; if (!fam) { return null; }
      var cur = sol[f] = sol[f] || { on: false, tier: 'auto' };
      var sel = el('select', { class: 'dtier', title: 'Which ALSO tier' }, [el('option', { value: 'auto', text: 'Tier from licence' })].concat(/Server$/.test(f) ? [['MDBS', 'Defender for Business servers'], ['MDES', 'Defender for Endpoint Server'], ['DFS', 'Defender for Servers (Azure)']].map(function (v) { return el('option', { value: v[0], text: v[0] + ' - ' + v[1] }); }) : fam.tiers.map(function (t) { return el('option', { value: t.tier, text: 'Tier ' + t.tier + (t.files != null && t.files !== '' ? ' (' + t.files + ' policies)' : '') }); })));   // servers: one variant, never all three
      sel.value = cur.tier || 'auto'; if (sel.value !== (cur.tier || 'auto')) { sel.value = 'auto'; cur.tier = 'auto'; } sel.onchange = function () { cur.tier = sel.value; saveSol(); };
      if (isAuto) { cur.tier = 'auto'; }   // automatic: the tier always comes from each customer's licences - no tier choice
      return { name: fam.title, desc: FAM_DESC[f], icon: FAMILY_ICON[f], get: function () { return !!cur.on; }, set: function (v) { cur.on = v; saveSol(); }, extra: isAuto ? null : sel };
    }
    function addonItem(k, name, desc, icon) { return { name: name, desc: desc, icon: icon, get: function () { return !!W.addon[k]; }, set: function (v) { W.addon[k] = v; } }; }
    var cats = [
      { t: 'Users and sign-in', icon: 'shield', d: 'Who can sign in and how', items: [famItem('ConditionalAccess'), addonItem('bg', 'Break-glass accounts', 'Two emergency Global Administrator accounts and the group every ALSO Conditional Access policy excludes.', 'key')] },
      { t: 'Devices', icon: 'windows', d: 'Intune policies per platform - compliance, configuration, updates, security baselines', items: DEV_FAMS.concat(Object.keys(fams).filter(function (f) { return f !== 'ConditionalAccess' && DEV_FAMS.indexOf(f) < 0; })).map(famItem) },
      { t: 'Tenant-wide settings', icon: 'settings', d: 'Settings that apply to the whole tenant. You see each setting and choose its value in a later window.', items: TS_AREAS.map(function (x) { return { name: x[0], desc: x[1], get: function () { return !!W.tsAreas[x[0]]; }, set: function (v) { W.tsAreas[x[0]] = v; syncAddons(); } }; }) },
      { t: 'Defender', icon: 'shield', d: 'Microsoft Defender protection', items: [addonItem('mdo', 'Defender for Office 365 - email protection', 'Anti-spam, anti-phishing, impersonation, anti-malware, Safe Links, Safe Attachments, external forwarding. Plan 1 items are skipped for customers without it.', 'mail'), addonItem('mi', 'Defender for Endpoint indicators', 'Import IP addresses, URLs, domains, file hashes or certificates from a file. Needs Defender for Endpoint.')] },
      { t: 'Purview', icon: 'shield', d: 'Information protection - matched to each customer’s licence', items: PV_ITEMS.map(function (x) { return { name: x[1], desc: x[2], get: function () { return !!W.pv[x[0]]; }, set: function (v) { W.pv[x[0]] = v; syncAddons(); if (v) { api('POST', 'purview/warm', { tenantIds: chosen() }); } } }; }) },
      { t: 'Azure', icon: 'azure', d: 'Azure subscriptions of the customer - the Defender for Cloud plans are scanned before you choose the fixes', items: [addonItem('az', 'Azure remediation', 'Fixes the failing Azure baseline controls that can be fixed automatically, per customer and subscription (Defender for Cloud plans detected per subscription). A preview comes first.', 'azure')] }
    ];
    var total = el('span', { class: 'muted' });
    function refresh() { var n = 0; counters.forEach(function (c) { n += c(); }); total.textContent = n + ' item(s) ticked'; if (W.onTreeChange) { W.onTreeChange(); } }
    var allItems = [];
    cats.forEach(function (c) {
      if (!c) { return; } var items = c.items.filter(Boolean); if (!items.length) { return; }
      var det = el('details', { class: 'dcat' }); det.open = true;
      var hcb = el('input', { type: 'checkbox', title: 'Tick or untick everything in ' + c.t }); hcb.onclick = function (e) { e.stopPropagation(); };
      var cnt = el('span', { class: 'dcount' });
      det.appendChild(el('summary', {}, [hcb, osIcon(c.icon), el('div', { class: 'dcat-t' }, [el('b', { text: c.t }), el('span', { class: 'muted', text: c.d })]), cnt]));
      var list = el('div', { class: 'ditems' }); var cbs = [];
      items.forEach(function (it) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = it.get();
        var row = el('label', { class: 'ditem' + (cb.checked ? ' on' : '') }, [cb, it.icon ? osIcon(it.icon) : el('span', { class: 'osico' }), el('div', { class: 'ditem-b' }, [el('b', { text: it.name }), it.desc ? el('span', { class: 'muted', text: it.desc }) : null])]);
        if (it.extra) { it.extra.onclick = function (e) { e.stopPropagation(); }; row.appendChild(it.extra); }
        cb.onchange = function () { it.set(cb.checked); row.classList.toggle('on', cb.checked); upd(); refresh(); };
        cbs.push({ cb: cb, it: it, row: row }); list.appendChild(row);
      });
      function upd() { var n = cbs.filter(function (x) { return x.cb.checked; }).length; hcb.checked = n === cbs.length; hcb.indeterminate = n > 0 && n < cbs.length; cnt.textContent = n + ' of ' + cbs.length; cnt.classList.toggle('on', n > 0); return n; }
      hcb.onchange = function () { var v = hcb.checked; cbs.forEach(function (x) { if (x.cb.checked !== v) { x.cb.checked = v; x.it.set(v); x.row.classList.toggle('on', v); } }); upd(); refresh(); };
      det.appendChild(list); wrap.appendChild(det); counters.push(upd); allItems = allItems.concat(cbs);
    });
    var setAll = function (v) { allItems.forEach(function (x) { if (x.cb.checked !== v) { x.cb.checked = v; x.it.set(v); x.row.classList.toggle('on', v); } }); refresh(); };
    var head = el('div', { class: 'toolbar dtree-bar' }, [btn('Tick everything', 'sm', function () { setAll(true); }), btn('Untick everything', 'sm', function () { setAll(false); }), total]);
    var hint = isAuto ? 'Tick what to deploy. Each solution gets the tier that fits each customer’s licences.' : 'Tick what to deploy. Each solution gets the tier that fits each customer’s licences, unless you pick a tier.';
    var out = el('div', {}, [el('p', { class: 'muted', text: hint }), head, wrap]); refresh(); return out;
  }
  function addonMode(n) { W.curAddon = n; if (n === 'mdo') { W.mode = 'settings'; W.tsArea = 'mdo'; } else { W.mode = n; W.tsArea = n === 'settings' ? 'ts' : W.tsArea; } }
  function startAddons(list) { W.baseMode = W.baseMode || W.mode; W.addonStarted = true; W.pending = list.slice(); addonMode(W.pending.shift()); opts.lock = true; W.rows = []; W.sel = []; W.preview = null; W.result = null; go('what'); }
  function manualFams() { if (W.mode !== 'auto' && W.mode !== 'manual') { return []; } var sol = solState(), f = []; Object.keys(sol).forEach(function (k) { if (sol[k] && sol[k].on) { f.push(k); } }); return f; }
  function mdeWhat() {
    // Defender for Endpoint custom indicators: one file (Defender portal import CSV, JSON or a plain list) for all chosen customers
    W.mdeDef = W.mdeDef || { action: 'Block', fileAction: 'BlockAndRemediate', severity: 'Medium', expirationDays: 0, generateAlert: true };
    sh.body.appendChild(el('p', { class: 'muted', text: 'Choose a file in the Defender portal import format (CSV with the columns IndicatorType, IndicatorValue, ExpirationTime, Action, Severity, Title, Description, RecommendedActions, RbacGroups, Category, MitreTechniques, GenerateAlert), a JSON list, or a plain text list with one IP address, URL, domain or file hash per line (the type is detected). Empty columns get the defaults below. Defender allows at most 15,000 indicators per customer.' }));
    var sel = function (key, opts2) { var s2 = el('select', {}, opts2.map(function (o) { return el('option', { value: o[0], text: o[1] }); })); s2.value = String(W.mdeDef[key]); s2.onchange = function () { W.mdeDef[key] = key === 'expirationDays' ? parseInt(s2.value, 10) : s2.value; if (W.mdeText) { parse(); } }; return s2; };
    var al = check('Generate an alert when an indicator is hit', W.mdeDef.generateAlert); al.input.onchange = function () { W.mdeDef.generateAlert = al.input.checked; if (W.mdeText) { parse(); } };
    sh.body.appendChild(el('div', { class: 'toolbar' }, [el('span', { class: 'muted', text: 'Defaults:' }),
      sel('action', [['Block', 'IP / URL / domain: Block'], ['Warn', 'IP / URL / domain: Warn'], ['Audit', 'Audit only'], ['Allowed', 'Allow']]),
      sel('fileAction', [['BlockAndRemediate', 'Files: Block and remediate'], ['Block', 'Files: Block execution'], ['Audit', 'Files: Audit only'], ['Allowed', 'Files: Allow']]),
      sel('severity', [['Informational', 'Severity: Informational'], ['Low', 'Severity: Low'], ['Medium', 'Severity: Medium'], ['High', 'Severity: High']]),
      sel('expirationDays', [['0', 'Never expires'], ['30', 'Expires in 30 days'], ['90', 'Expires in 90 days'], ['180', 'Expires in 180 days'], ['365', 'Expires in 1 year']])]));
    sh.body.appendChild(al.el);
    var fin = el('input', { type: 'file', accept: '.csv,.txt,.json', style: 'display:none' }); var info = el('div');
    function show() {
      info.textContent = ''; var p = W.mdeParse; if (!p) { info.appendChild(el('p', { class: 'muted', text: 'No file chosen yet.' })); return; }
      var bt = Object.keys(p.byType || {}).map(function (k) { return p.byType[k] + ' ' + k; }).join(', ');
      info.appendChild(note(W.mdeFile + ': ' + p.valid + ' valid indicator(s)' + (bt ? ' (' + bt + ')' : '') + (p.duplicates ? ', ' + p.duplicates + ' duplicate(s) ignored' : '') + (p.invalidCount ? ', ' + p.invalidCount + ' invalid row(s) left out' : '') + '.', p.invalidCount ? 'warn' : 'ok'));
      if (p.invalidCount) { var it = makeTable({ key: 'line', max: 200, columns: [{ k: 'line', l: 'Line', num: true }, { k: 'value', l: 'Value' }, { k: 'type', l: 'Type' }, { k: 'reason', l: 'Why it was left out' }] }); it.set(p.invalid || []); info.appendChild(el('details', {}, [el('summary', { text: 'Show the invalid rows' }), el('div', { class: 'wzscroll' }, [it.el])])); }
      if ((p.sample || []).length) { var st = makeTable({ key: 'value', max: 200, columns: [{ k: 'type', l: 'Type' }, { k: 'value', l: 'Value' }, { k: 'action', l: 'Action' }, { k: 'severity', l: 'Severity' }, { k: 'title', l: 'Title' }, { k: 'expires', l: 'Expires' }, { k: 'alert', l: 'Alert' }] }); st.set(p.sample.map(function (x) { var c = {}; Object.keys(x).forEach(function (k) { c[k] = x[k]; }); c.expires = x.expires || 'Never'; return c; })); info.appendChild(el('p', { class: 'muted', text: p.valid > p.sample.length ? 'First ' + p.sample.length + ' of ' + p.valid + ':' : 'Indicators:' })); info.appendChild(el('div', { class: 'wzscroll' }, [st.el])); }
    }
    function parse() {
      info.textContent = ''; info.appendChild(el('p', { class: 'muted', text: 'Checking the file...' }));
      var mdeTk = W.mdeTok = (W.mdeTok || 0) + 1;   // defaults changed quickly: an older answer never replaces a newer one
      api('POST', 'mde/parse', { text: W.mdeText, fileName: W.mdeFile, defaults: W.mdeDef }).then(function (r) { if (!sh.alive() || W.mdeTok !== mdeTk) { return; } if (!r || r.ok === false) { W.mdeParse = null; info.textContent = ''; info.appendChild(note((r && r.error) || 'The file could not be read.', 'warn')); return; } W.mdeParse = r; show(); });
    }
    fin.onchange = function () { var f = fin.files[0]; fin.value = ''; if (!f) { return; } if (f.size > 20 * 1024 * 1024) { toast('The file is too large (over 20 MB).', true); return; } var rd = new FileReader(); rd.onload = function () { W.mdeText = String(rd.result); W.mdeFile = f.name; parse(); }; rd.readAsText(f); };
    sh.body.appendChild(el('div', { class: 'toolbar' }, [btn('Choose indicator file...', '', function () { fin.click(); }), fin]));
    sh.body.appendChild(info); show();
  }
  function dWhat() {
    var isImport = opts.mode === 'import';
    if (W.mode !== 'azure') { sh.body.appendChild(el('h4', { text: isImport ? 'Choose the folder with the JSON files' : 'What should be deployed?' })); }
    if (!isImport && !opts.lock && !opts.fixedMode) {
      var modes = [['auto', 'Automatic - by licence', 'All ALSO policies for Entra, Intune, Defender, Purview, Azure and tenant-wide settings. ALSecuro scans each customer\u2019s tenant and licences and recommends what can be deployed and what cannot. You tick what to include; a preview comes before anything changes.'], ['manual', 'Manually', 'You pick the ALSO packages yourself, and their tier (Business Premium, E5 and so on) - for example only Windows, only Conditional Access or only Defender for Office 365. A preview comes before anything changes.']];
      var cards = el('div', { class: 'wzmodes' });
      modes.forEach(function (m) { cards.appendChild(el('div', { class: 'wzmode' + (W.mode === m[0] ? ' on' : ''), onclick: function () { W.mode = m[0]; draw(); } }, [el('b', { text: m[1] }), el('span', { class: 'muted', text: m[2] })])); });
      sh.body.appendChild(cards);
    }
    var cc = check(W.mode === 'import' ? 'Also compare policy content (recommended for imports)' : 'Also compare policy content (Intune, Conditional Access and Defender policies: find settings that differ, not only missing policies)', W.content === undefined ? W.mode === 'import' : W.content); cc.input.onchange = function () { W.content = cc.input.checked; };
    // Purview, settings and the other add-ons never use it: they always check what exists and only create what is missing
    W.ccSync = function () { if (W.mode !== 'auto' && W.mode !== 'manual') { return; } var sol = solState(), any = Object.keys(sol).some(function (f) { return sol[f] && sol[f].on; }); cc.input.disabled = !any; cc.el.style.opacity = any ? '' : '0.55'; cc.el.title = any ? '' : 'Only used for policies (Intune, Conditional Access, Defender). Purview and the other items always check what already exists.'; };
    if (W.mode === 'auto' || W.mode === 'manual') {
      sh.body.appendChild(el('div', { class: 'wzcompare' }, [cc.el]));   // on top: it changes what the check finds, so it is seen before the long list
      W.ccSync();
      if (W.mode === 'manual') { sh.body.appendChild(savedSelBar()); }
      var treeBox = el('div'); sh.body.appendChild(treeBox);
      if (W.lib) { treeBox.appendChild(deployTree()); } else { treeBox.appendChild(el('p', { class: 'muted', text: 'Loading the list of solutions...' })); api('GET', 'library').then(function (r) { if (!sh.alive() || cur !== 'what') { return; } if (!r || r.ok === false) { treeBox.textContent = ''; treeBox.appendChild(note('The list of solutions could not be loaded: ' + ((r && r.error) || 'no answer from ALSecuro') + '. Go Back and Next to try again.', 'warn')); return; } W.lib = r.rows || []; draw(); }).catch(function (e) { if (!sh.alive() || cur !== 'what') { return; } treeBox.textContent = ''; treeBox.appendChild(note('The list of solutions could not be loaded: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Go Back and Next to try again.', 'warn')); }); }
    }
    if (W.mode === 'import') {
      var info = el('p', { class: 'muted', text: W.importInfo });
      var folderIn = el('input', { type: 'file', webkitdirectory: true, multiple: true, style: 'display:none' });
      folderIn.onchange = function () {
        var fl = Array.prototype.filter.call(folderIn.files, function (f) { return /\.json$/i.test(f.name); }); if (!fl.length) { toast('No JSON files in that folder.', true); return; }
        var name = (fl[0].webkitRelativePath || '').split('/')[0] || 'folder'; var out = [], done = 0, total = 0; fl.forEach(function (f) { total += f.size; }); if (total > 38 * 1024 * 1024) { toast('That folder is too large (over 38 MB).', true); return; }
        info.textContent = 'Reading ' + fl.length + ' file(s)...';
        fl.forEach(function (f) { var rd = new FileReader(); rd.onload = function () { out.push({ path: f.webkitRelativePath || f.name, content: String(rd.result) }); if (++done === fl.length) { api('POST', 'pkg/import', { name: name, files: out }).then(function (r) { if (r && r.ok) { S.importId = r.importId; W.importInfo = 'Imported "' + name + '": ' + r.summary; } else { W.importInfo = (r && r.error) || 'Import failed.'; toast(W.importInfo, true); } if (sh.alive() && cur === 'what') { draw(); } }).catch(function (e) { W.importInfo = 'Import failed: ' + ((e && e.message) || 'no answer from ALSecuro') + ' - nothing was imported.'; toast(W.importInfo, true); if (sh.alive() && cur === 'what') { draw(); } }); } }; rd.onerror = function () { if (done < 0) { return; } done = -1e9; W.importInfo = 'The file "' + f.name + '" could not be read - nothing was imported.'; toast(W.importInfo, true); if (sh.alive() && cur === 'what') { draw(); } }; rd.readAsText(f); });
        folderIn.value = '';
      };
      sh.body.appendChild(el('p', { class: 'muted', text: 'Choose a policy folder with export sub-folders such as ConditionalAccess, SettingsCatalog, CompliancePolicies, Groups, NamedLocations. Groups and named locations the policies need are created automatically.' }));
      sh.body.appendChild(el('div', { class: 'toolbar' }, [btn('Choose folder...', '', function () { folderIn.click(); }), folderIn])); sh.body.appendChild(info);
    }
    if (W.mode === 'settings') {
      // tsArea: 'mdo' = only Defender for Office 365 (email protection), 'ts' = the other tenant-wide settings, none = everything (a report's Fix link)
      var isMdo = W.tsArea === 'mdo'; var areas = W.tsArea === 'ts' ? Object.keys(W.tsAreas || {}).filter(function (k) { return W.tsAreas[k]; }) : [];   // the areas ticked under "Tenant-wide settings"
      var tsKey = (W.tsArea || '') + '|' + areas.join(','); if (W.tsetArea !== tsKey) { W.tset = null; W.tsetArea = tsKey; }
      if (isMdo) { sh.body.appendChild(el('h4', { text: 'Defender for Office 365 - email protection' })); }
      var fresh = !W.tset; W.tset = W.tset || makeTSView(); sh.body.appendChild(el('p', { class: 'muted', text: isMdo ? 'Anti-spam, anti-phishing, anti-malware and automatic forwarding are changed in the built-in default policies (every Exchange Online tenant). Impersonation protection, Safe Links and Safe Attachments need Defender for Office 365 Plan 1 (Business Premium, E5 or the add-on): customers without it are skipped and shown in the result. Safe Links / Safe Attachments are only created when no enabled policy covers the recipients yet. The previous values are saved so the change can be undone.' : 'Tick the settings to change and pick the value. The old values are saved for Undo.' }));
      // PIM is an Entra ID setting: only offered when Entra areas are part of the list (not for Exchange Online or SharePoint alone)
      W.pimShown = !isMdo && (!areas.length || areas.some(function (a) { return ['SharePoint and OneDrive', 'Exchange Online'].indexOf(a) < 0; }));
      sh.body.appendChild(el('div', { class: 'wzscroll' }, W.pimShown ? [W.tset.el, pimCard()] : [W.tset.el])); sh.body.appendChild(el('div', { class: 'toolbar' }, [btn('Select all', 'sm', function () { W.tset.selectAll(); })]));
      var tsv = W.tset; api('GET', 'tsettings?tenants=' + encodeURIComponent(chosen().join(','))).then(function (r) {
        if (!sh.alive() || W.tset !== tsv || cur !== 'what') { return; }
        if (r && r.error) { tsv.fail(r.error); return; } var rows = (r.rows || []).filter(function (x) { return W.tsArea === 'mdo' ? x.area === 'Defender for Office 365' : W.tsArea === 'ts' ? x.area !== 'Defender for Office 365' && (!areas.length || areas.indexOf(x.area) >= 0) : true; });
        W.tset.set(rows, isMdo ? [] : (r.manual || []).filter(function (m) { return !areas.length || !m.area || areas.indexOf(m.area) >= 0; })); if ((isMdo || areas.length) && fresh) { W.tset.selectAll(); }   // the operator chose "Defender for Office 365": every item is ticked, untick what is not wanted
      }).catch(function (e) { if (W.tset === tsv) { tsv.fail(String(e && e.message || e)); } });
    }
    if (W.mode === 'indicators') { mdeWhat(); }
    if (W.mode === 'breakglass') {
      var nAcc = el('select', {}, [el('option', { value: '2', text: '2 emergency accounts (recommended)' }), el('option', { value: '1', text: '1 emergency account' }), el('option', { value: '3', text: '3 emergency accounts' })]); nAcc.value = String(W.bgN || 2); nAcc.onchange = function () { W.bgN = parseInt(nAcc.value, 10); };
      var mkAcc = check('Create the emergency accounts (svr_ea_01, svr_ea_02 ...) as cloud-only Global Administrators with long random passwords, and add them to the group', W.bgAcc === undefined ? true : W.bgAcc); mkAcc.input.onchange = function () { W.bgAcc = mkAcc.input.checked; };
      sh.body.appendChild(note('The group "ALSO-CA-BreakGlass-Exclude" is created if missing. Existing accounts and groups are not changed. Passwords are shown once at the end - store them offline. Can be undone.'));
      sh.body.appendChild(el('div', { class: 'toolbar' }, [nAcc])); sh.body.appendChild(mkAcc.el);
    }
    if (W.mode === 'azure') {
      sh.body.appendChild(el('h4', { text: 'Which Azure findings should be remediated?' }));
      sh.body.appendChild(el('p', { class: 'muted', text: 'Failing Azure controls that ALSecuro can fix automatically, per customer. Tick what to fix. The next step shows what each fix changes; HighImpact, Irreversible and Paid changes need you to type YES.' }));
      var azBox = el('div'); sh.body.appendChild(azBox);
      var azLic = (W.baseMode || opts.mode) === 'auto';   // only Automatic (by licence) reads the licences / Defender for Cloud plans; Manual scans just the Azure controls
      // scan first: the Defender for Cloud plans (Licensing) and the Azure baseline controls are read again, so the list shows today's state - not the last audit
      var azKey = (azLic ? 'lic|' : '') + chosen().join(','), azTk = W.azTok = (W.azTok || 0) + 1;   // a late answer of an earlier visit (other customers) never fills this list
      var azScan = W.azScanned === azKey ? Promise.resolve(true) : (function () {
        var line = el('p', { class: 'muted', text: 'Scanning Azure: ' + (azLic ? 'Defender for Cloud plans and baseline controls' : 'baseline controls') + ' of ' + chosen().length + ' customer(s)... This can take a few minutes.' });
        var skip = btn('Show the last audit now', 'sm', function () { skip.disabled = true; skipNow(); }); var skipNow = null;
        azBox.appendChild(el('div', { class: 'toolbar' }, [line, skip]));
        return new Promise(function (res) {
          skipNow = function () { res(false); };
          api('POST', 'assess', { tenantIds: chosen(), ids: azLic ? ['AzureBaseline', 'Licensing'] : ['AzureBaseline'], limitToGranted: true, skipSignedOut: true }).then(function () { return waitJobs('Assessment', 3000); }).then(function (ok) { if (ok) { W.azScanned = azKey; } res(ok); }, function () { res(false); });
        });
      })();
      azScan.then(function (fresh) { return api('GET', 'azure/plan?tenants=' + encodeURIComponent(chosen().join(','))).then(function (r) { r.fresh = fresh; return r; }); }).then(function (r) {
        if (!sh.alive() || cur !== 'what' || W.azTok !== azTk) { return; } azBox.textContent = '';
        if (!r || r.ok === false) { W.azRows = []; azBox.appendChild(note('The Azure findings could not be read: ' + ((r && r.error) || 'no answer from ALSecuro') + '. Go Back and Next to try again.', 'warn')); return; }
        if (!r.fresh) { azBox.appendChild(note('The scan did not finish - this list is from the last Azure audit (date per customer ' + (azLic ? 'below' : 'in each customer line') + '). ' + (azLic ? 'Plans or controls' : 'Controls') + ' changed since then are not shown.', 'warn')); }
        if (azLic) {   // the plans table belongs to Automatic only (it chooses by licence); Manual goes straight to the findings
          var pt = makeTable({ key: 'tenantId', max: 200, columns: [{ k: 'name', l: 'Customer' }, { k: 'plans', l: 'Defender for Cloud plans' }, { k: 'auditedTxt', l: 'Azure audit' }] }); pt.set((r.tenants || []).map(function (x) { return Object.assign({}, x, { auditedTxt: x.audited ? new Date(x.audited).toLocaleString() : 'No audit yet' }); }));
          azBox.appendChild(el('div', { class: 'wzscroll', style: 'margin-bottom:10px' }, [pt.el]));
        } W.azStaleH = r.staleHours || 24; W.azPlanAll = r.rows || []; var rows = (r.rows || []).filter(function (x) { return x.auto; }); W.azRows = rows.sort(function (a, b) { return a.tenant < b.tenant ? -1 : a.tenant > b.tenant ? 1 : 0; });
        if (!rows.length) { azBox.appendChild(note('None of the selected customers has an Azure finding that ALSecuro can fix automatically.', 'warn')); azBox.appendChild(azNoFixList(r.tenants || [])); W.azControls = []; W.azSelIds = []; return; }
        azPickView(azBox, rows, r.tenants || []);
      }).catch(function (e) { if (!sh.alive() || cur !== 'what' || W.azTok !== azTk) { return; } azBox.textContent = ''; W.azRows = []; azBox.appendChild(note('The Azure findings could not be read: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Go Back and Next to try again.', 'warn')); });
    }
    if (W.mode === 'purview') {
      W.pv = W.pv || { tenantSettings: true, labels: true, dlp: true, retention: false, ai: false, adopt: false, lic: 'auto' };
      sh.body.appendChild(note('Tick what the customers should get. Anything that already exists (also a label with the same name) is left alone. The preview shows per customer what would be created. Runs in the background over Microsoft\'s Security & Compliance admin API.'));
      var PV_GROUPS = [
        { t: 'Auditing', items: [{ k: 'tenantSettings', n: 'Unified audit log', tag: 'Recommended', d: 'Turns on Microsoft 365 audit logging, needed for investigations and for most alerts. Usually already on.', need: 'Exchange Administrator' }] },
        { t: 'Information protection', items: [{ k: 'labels', n: 'Sensitivity labels + label policy', tag: 'Recommended', d: 'Public, General, Confidential, Highly Confidential (footer marking on the confidential ones). Published to all users with General as the default label.', need: 'Compliance Administrator' }] },
        { t: 'Data loss prevention', items: [{ k: 'dlp', n: 'DLP for financial and national ID data', tag: 'Test mode', d: 'Credit cards, IBAN, EU debit cards and Nordic national ID numbers in Exchange, SharePoint, OneDrive and Teams. Starts in test mode with notifications - nothing is blocked.', need: 'Compliance Administrator' }] },
        { t: 'Data lifecycle', items: [{ k: 'retention', n: 'Keep mail 7 years', tag: 'Optional', d: 'Retention policy for all mailboxes: mail is kept for 7 years, even when users delete it. Only tick it when the customer wants this.', need: 'Compliance Administrator' }] }
      ];
      var grid = el('div', { class: 'pvgrid' });
      PV_GROUPS.forEach(function (g) {
        g.items.forEach(function (x) {
          var cb = el('input', { type: 'checkbox' }); cb.checked = !!W.pv[x.k];
          var lab = el('label', { class: 'pvopt' + (cb.checked ? ' on' : '') }, [cb, el('div', { class: 'pvopt-b' }, [el('div', { class: 'pvopt-g', text: g.t }), el('div', { class: 'pvopt-h' }, [el('b', { text: x.n }), (x.tag === 'Recommended' ? null : el('span', { class: x.tag === 'Optional' ? 'badge' : 'badge b-warn', text: x.tag }))]), el('div', { class: 'pvopt-d', text: x.d }), el('div', { class: 'muted pvopt-n', text: 'Needs: ' + x.need })])]);
          cb.onchange = function () { W.pv[x.k] = cb.checked; lab.classList.toggle('on', cb.checked); };
          grid.appendChild(lab);
        });
      });
      sh.body.appendChild(grid);
      var pvAuto = (W.baseMode || opts.mode) === 'auto';   // automatic: every customer gets the package that fits its own licences - no manual licence choice
      if (pvAuto) { W.pv.lic = 'auto'; }
      sh.body.appendChild(el('div', { class: 'pvopt-g', style: 'margin:14px 0 6px', text: pvAuto ? 'Purview package per customer - from the ALSO Purview licensing guide' : 'Licence of the customers' }));
      var lic = el('div', { class: 'pvlic' }), licTb = el('div');
      (pvAuto ? [] : [['auto', 'From each customer\u2019s licences (recommended)', 'Matched with the licensing table of the ALSO Purview repo, like every other solution: E5 tag (E5, E7, E3 or Business Premium + Purview Suite) = full baseline with Teams DLP; BP tag (Business Premium, E3, F3, F1 / F3 + Purview Suite FLW) = the subset without Teams; Microsoft 365 F1 alone = manual sensitivity labels only. See the table below.'], ['e5', 'Microsoft 365 E5 / E5 Compliance for all', 'Full baseline, DLP includes Teams.'], ['bp', 'Business Premium for all', 'Business Premium subset: no Teams location in DLP.']]).forEach(function (o) {
        var rb = el('input', { type: 'radio', name: 'pvlic' }); rb.checked = (W.pv.lic || 'auto') === o[0]; rb.onchange = function () { if (rb.checked) { W.pv.lic = o[0]; } };
        lic.appendChild(el('label', { class: 'pvlic-o' }, [rb, el('div', {}, [el('b', { text: o[1] }), el('div', { class: 'muted', text: o[2] })])]));
      });
      if (!pvAuto) { sh.body.appendChild(lic); } sh.body.appendChild(licTb);
      api('GET', 'purview/licences?tenants=' + encodeURIComponent(chosen().join(','))).then(function (r) {
        if (!sh.alive() || !r || !r.rows) { return; } var lt = makeTable({ key: 'tenantId', max: 300, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'inTenant', l: 'Already in the tenant' }, { k: 'licence', l: 'Licences detected' }, { k: 'package', l: 'Purview package (automatic)' }, { k: 'guide', l: 'From the licensing guide' }] }); lt.set(r.rows); licTb.appendChild(el('div', { class: 'wzscroll', style: 'max-height:220px' }, [lt.el]));
      });
    }
    if (W.mode === 'import') { sh.body.appendChild(cc.el); }
    var nextBtn = sh.nav(prev('what'), function () {
      W.preview = null; W.result = null;   // a preview of an earlier choice must never be shown for this one
      var pend = (W.mode === 'auto' || W.mode === 'manual') ? addonList() : null;
      if (pend && !W.lib) { toast('The list of solutions is still loading.', true); return; }
      if (pend && !manualFams().length) { if (pend.length) { W.queueAll = pend.slice(); startAddons(pend); return; } toast('Tick at least one item.', true); return; }
      if (pend) { W.pending = pend; W.baseMode = W.mode; W.queueAll = ['policies'].concat(pend); }
      if (W.mode === 'import' && !S.importId) { toast('Choose a folder first.', true); return; }
      if (W.mode === 'purview' && !PV_ITEMS.some(function (x) { return W.pv && W.pv[x[0]]; })) { toast('Tick at least one Purview item.', true); return; }
      if (W.mode === 'indicators' && !(W.mdeParse && W.mdeParse.valid)) { toast('Choose an indicator file with at least one valid indicator first.', true); return; }
      if (W.mode === 'settings') { W.setIds = W.tset.selected(); var pb = pimBody(); if (!W.setIds.length && !(pb && Object.keys(pb.choices).length)) { toast('Tick at least one setting.', true); return; } }
      go(nextOf('what'));
    }, (W.mode === 'settings' || W.mode === 'breakglass' || W.mode === 'indicators' || W.mode === 'purview' || W.mode === 'azure') ? 'Next: preview' : 'Next: check the customers');
    if (W.mode === 'azure' && nextBtn) {
      // nothing ticked = nothing to preview: Next stays off until at least one fix is ticked
      var azSync = function () { var n = (W.azSelIds || []).length; nextBtn.disabled = !n; nextBtn.title = n ? '' : 'Tick at least one fix to continue'; };
      sh.body.addEventListener('change', function () { setTimeout(azSync, 0); }); sh.body.addEventListener('click', function () { setTimeout(azSync, 0); }); azSync();
    }
    if ((W.mode === 'auto' || W.mode === 'manual') && nextBtn) {
      var sync = function () { if (!W.lib) { nextBtn.disabled = true; return; } var none = !manualFams().length && !addonList().length; nextBtn.disabled = none; nextBtn.title = none ? 'Tick at least one item to continue' : ''; var al = addonList(); nextBtn.textContent = !manualFams().length && al.length ? 'Next: start ' + ADDON_LABEL[al[0]] : 'Next: check the customers'; };
      W.onTreeChange = sync; sync();
    } else { W.onTreeChange = null; }
  }
  function dCheck() {
    var fixes = W.mode === 'fixes';
    sh.body.appendChild(el('h4', { text: fixes ? 'Building the remediation plan' : 'Reading the customers' }));
    sh.body.appendChild(el('p', { class: 'muted', text: fixes ? 'ALSecuro turns the assessment findings of ' + chosen().length + ' customer(s) into a list of fixes. Nothing is changed.' : 'ALSecuro compares ' + chosen().length + ' customer(s) with the ALSO templates. This only reads - nothing is changed.' }));
    var bar = el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill' })]); sh.body.appendChild(bar); var fillEl = bar.firstChild; fillEl.style.width = '8%';
    sh.busy = true; sh.nav(prev('check'), null); var t0 = Date.now(); sh.setStatus('Starting...', 'busy');
    S.lastConsentMsg = ''; var tok = W.checkTok = (W.checkTok || 0) + 1;
    function stale() { return W.checkTok !== tok || cur !== 'check' || !sh.alive(); }   // Back (and Next again) starts a new visit: answers of the old one are ignored
    function fail(msg) { if (stale()) { return; } sh.busy = false; if (S.lastConsentMsg) { msg = S.lastConsentMsg; S.lastConsentMsg = ''; } sh.setStatus(msg, 'warn'); sh.nav(prev('check'), function () { go('check'); }, 'Try again'); }
    if (fixes) {
      api('POST', 'fix/build', { tenantIds: chosen() }).then(function (r) { if (stale()) { return; } sh.busy = false; if (!r || r.ok === false) { fail((r && r.error) || 'The remediation plan could not be built.'); return; } W.rows = r.rows || []; sh.setStatus(''); go('review'); }).catch(function (e) { fail('The remediation plan could not be built: ' + ((e && e.message) || 'no answer from ALSecuro') + '.'); });
      return;
    }
    var req = { tenantIds: chosen() };
    if (W.mode === 'import') { req.importId = S.importId; req.contentCompare = W.content === undefined ? true : W.content; }
    else { req.all = true; req.contentCompare = !!W.content; var sol = solState(), fam = [], ov2 = []; Object.keys(sol).forEach(function (f) { var x = sol[f]; if (x && x.on) { fam.push(f); if (x.tier && x.tier !== 'auto') { ov2.push(f + ':' + x.tier); } } }); req.families = fam; req.tierOverride = ov2.join(','); }
    act('pkg/compare', req).then(function (r) {
      if (stale()) { return; }
      if (!r || r.ok === false) { fail((r && r.error) || 'The comparison did not start. Go back and try again.'); return; }
      return wzWaitJob('Compare', t0, function (run, pr, ms) { fillEl.style.width = Math.max(8, pr.value > 0 ? pr.value : 30) + '%'; sh.setStatus((pr.text || 'Reading the tenants...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); }, function () { return !stale(); }).then(function (job) {
        if (stale() || (job && job.gone)) { return; }
        fillEl.style.width = '100%';
        if (job && job.state === 'failed') { fail('The comparison failed: ' + (job.error || 'unknown error')); return; }
        return api('GET', 'pkg').then(function (p) { if (stale()) { return; } if (!p || p.ok === false) { fail('The comparison result could not be read: ' + ((p && p.error) || 'no answer from ALSecuro') + '.'); return; } sh.busy = false; W.rows = p.rows || []; W.cmpErrs = p.errors || []; sh.setStatus(''); go('review'); });
      });
    }).catch(function (e) { fail('The comparison stopped: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Nothing was changed.'); });
  }
  function selectable(r) { if (W.mode === 'fixes') { return r.kind === 'package'; } return r.state === 'Missing' || (r.state === 'Drifted' && r.type !== 'ConditionalAccessPolicy'); }
  function dReview() {
    var fixes = W.mode === 'fixes';
    sh.body.appendChild(el('h4', { text: fixes ? 'Choose the fixes' : 'Review and choose the policies' }));
    (W.cmpErrs || []).forEach(function (e) { sh.body.appendChild(note(e.tenant + ' could not be compared and is left out: ' + e.error, 'warn')); });
    var hasNext = !fixes && W.pending && W.pending.length;
    var skipBtn = function () { return btn('Skip the policies - next: ' + ADDON_LABEL[W.pending[0]], '', function () { startAddons(W.pending); }); };
    if (!W.rows.length) { sh.body.appendChild(note(fixes ? 'No fixes were proposed. Run an assessment first, or go back and choose another option.' : 'Nothing was found to deploy for this selection.' + (hasNext ? ' Continue with ' + W.pending.map(function (k) { return ADDON_LABEL[k]; }).join(', ') + '.' : ' Go back and choose other solutions or customers.'), 'warn')); var nb0 = sh.nav(prev('review'), hasNext ? function () { startAddons(W.pending); } : null, hasNext ? 'Continue: ' + ADDON_LABEL[W.pending[0]] : ''); return nb0; }
    var cnt = el('b', { text: '0' }), nb = null, getSel, selAll, selNone;
    if (fixes) {
      var tb = makeTable({ key: 'id', select: 'multi', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'finding', l: 'Finding' }, { k: 'kind', l: 'Fix', t: 'badge', f: function (v) { return v === 'package' ? 'Automatic' : 'Manual'; } }, { k: 'action', l: 'Recommendation' }, { k: 'policies', l: 'ALSO policies that would be deployed', pre: true }, { k: 'howto', l: 'Manual steps', pre: true }], empty: 'No fixes.', onChange: function () { upd(); } });
      tb.set(W.rows); if (W.selRows === W.rows && W.sel && tb.setSelected) { tb.setSelected(W.sel.map(function (r) { return r.id; })); } sh.body.appendChild(el('div', { class: 'wzscroll' }, [tb.el]));
      getSel = function () { var ids = tb.selected(); return W.rows.filter(function (r) { return ids.indexOf(r.id) >= 0 && r.kind === 'package'; }); };
      selAll = function () { tb.selectAll(); }; selNone = function () { tb.setSelected ? tb.setSelected([]) : null; };
      sh.body.insertBefore(el('p', { class: 'muted', text: 'Only automatic fixes can be deployed here; manual fixes are listed with their steps.' }), sh.body.lastChild);
    } else {
      var miss = W.rows.filter(function (r) { return r.state === 'Missing'; }).length, have = W.rows.filter(function (r) { return r.state === 'InDesiredState'; }).length, diff = W.rows.filter(function (r) { return r.state === 'Drifted'; }).length;
      sh.body.appendChild(el('p', {}, [el('span', { class: 'badge b-warn', text: miss + ' missing' }), document.createTextNode(' '), el('span', { class: 'badge b-ok', text: have + ' already there' }), document.createTextNode(' '), diff ? el('span', { class: 'badge', text: diff + ' differ from the JSON' }) : null]));
      (function (ur) { if (ur.length) { sh.body.appendChild(note(ur.length + ' item(s) could not be read: ' + (ur[0].detail || ur[0].state) + (ur.length > 1 ? ' (and ' + (ur.length - 1) + ' more)' : '') + '. They cannot be selected until this is fixed.', 'warn')); } })(W.rows.filter(function (r) { return r.state === 'Unreadable' || r.state === 'Error'; }));
      W.plan = makePlanView({ empty: 'Nothing to show.', onChange: function () { upd(); } }); W.plan.set(W.rows); if (W.selRows === W.rows && W.sel) { W.plan.setSelected(W.sel.map(function (r) { return r.id; })); } else { W.plan.selectWhere(function (r) { return r.state === 'Missing'; }); }   // back from Options: keep what was chosen
      sh.body.appendChild(el('div', { class: 'wzscroll' }, [W.plan.el]));
      getSel = function () { return W.plan.selectedRows().filter(selectable); };
      selAll = function () { W.plan.selectWhere(function (r) { return r.state === 'Missing'; }); }; selNone = function () { W.plan.setSelected([]); };
      sh.body.insertBefore(el('div', { class: 'toolbar' }, [btn('Select all missing', 'sm', function () { selAll(); upd(); }), btn('Missing + differing', 'sm', function () { W.plan.selectWhere(selectable); upd(); }), btn('Select none', 'sm', function () { selNone(); upd(); }), el('span', {}, [cnt, document.createTextNode(' selected')])]), sh.body.lastChild);
    }
    if (fixes) { sh.body.insertBefore(el('div', { class: 'toolbar' }, [btn('Select all', 'sm', function () { selAll(); upd(); }), el('span', {}, [cnt, document.createTextNode(' selected')])]), sh.body.lastChild); }
    nb = sh.nav(prev('review'), function () { W.sel = getSel(); W.selRows = W.rows; W.preview = null; go('options'); }, 'Next: options and preview', true);
    if (hasNext) { sh.foot.insertBefore(skipBtn(), nb); }   // all policies already there (or none wanted): go on with Purview / the other ticked items
    function upd() { if (!getSel) { return; } var n = getSel().length; cnt.textContent = String(n); if (nb) { nb.disabled = !n; } }
    upd();
  }
  function applyReq(dry) {
    if (W.mode === 'settings') { return { path: 'tsettings/apply', job: dry ? 'Tenant settings preview' : 'Apply tenant settings', body: { tenantIds: chosen(), dry: dry, settings: W.setIds.map(function (i) { return { id: i, option: W.tset.choice(i) }; }), pim: pimBody() } }; }
    if (W.mode === 'indicators') { return { path: 'mde/import', job: dry ? 'Defender indicators preview' : 'Import Defender indicators', body: { tenantIds: chosen(), dry: dry, id: W.mdeParse ? W.mdeParse.id : '' } }; }
    if (W.mode === 'breakglass') { return { path: 'breakglass/setup', job: dry ? 'Break-glass preview' : 'Break-glass setup', body: { tenantIds: chosen(), dry: dry, accounts: W.bgN || 2, createAccounts: W.bgAcc === undefined ? true : W.bgAcc, writeChecked: !!W.writeChecked } }; }
    if (W.mode === 'fixes') { return { path: 'fix/apply', job: dry ? 'Fix preview' : 'Apply fixes', body: { rowIds: W.sel.map(function (r) { return r.id; }), dry: dry, bg: W.bg } }; }
    return { path: 'pkg/apply', job: dry ? 'Dry run' : 'Apply configuration', body: { rowIds: W.sel.filter(function (r) { return dry || !W.onlyT || W.onlyT.indexOf(r.tenantId) >= 0; }).map(function (r) { return r.id; }), readyOnly: !dry && !!W.onlyT, dry: dry, bg: '', excludeGroupName: W.xName || '', bgMap: W.bgMap || [], skipGroups: !!W.skipGroups, writeChecked: !!W.writeChecked, caState: W.caState, includeDrifted: W.sel.some(function (r) { return r.state === 'Drifted'; }) } };
  }
  function runApply(dry, done, onTick) {
    sh.busy = true; var t0 = Date.now(); var rq = applyReq(dry); if (!dry) { rq.body.confirmed = true; }
    sh.setStatus(dry ? 'Preparing the preview...' : 'Deploying...', 'busy'); sh.foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel' && b.textContent.indexOf('Stop') < 0) { b.disabled = true; } });
    return act(rq.path, rq.body).then(function (r) {
      if (!r || r.ok === false) { sh.busy = false; sh.setStatus((r && r.error) || 'Cancelled before anything was changed.', r && r.error ? 'warn' : ''); go(cur === 'deploy' ? 'options' : cur); return; }
      W.jobId = r.jobId || null;   // Stop targets THIS run
      return wzWaitJob(rq.job, t0, function (run, pr, ms) { sh.setStatus((dry ? 'Preview: ' : 'Deploying: ') + (pr.text || 'working...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); if (onTick) { onTick(pr, ms); } }, W.mode === 'breakglass' ? null : function () { return !sh.closed; }).then(function (job) {
        sh.busy = false; if (job && job.gone) { return; }   // window closed: the job keeps running and is listed under Jobs
        return applyLog(job).then(function (a) { done(job, a.rows || []); });
      });
    }).catch(function (e) {
      // no answer from ALSecuro: unlock the window and say so - never report it as done
      sh.busy = false; if (!sh.alive()) { return; }
      sh.setStatus((dry ? 'Preview' : 'Deployment') + ': no answer from ALSecuro (' + ((e && e.message) || 'connection lost') + ').' + (dry ? '' : ' Check the activity log and Undo / Delete before you deploy again - it may have run.'), 'warn'); go(cur === 'deploy' ? 'options' : cur);
    });
  }
  function dOptions() {
    sh.body.appendChild(el('h4', { text: 'Options and preview' }));
    // an option changed after a preview: that preview no longer shows what Deploy will do
    function stalePreview() { if (W.preview) { W.preview = null; if (pv) { pv.textContent = ''; } sh.setStatus('An option changed - press Preview again to see what Deploy does now.', ''); } }
    var short = (W.mode === 'settings' || W.mode === 'breakglass' || W.mode === 'indicators'); var by = {}; var items = short ? [] : W.sel; items.forEach(function (r) { (by[r.tenantId || r.tenant] = by[r.tenantId || r.tenant] || { name: r.tenant, rows: [] }).rows.push(r); });
    var cust = {}; customerRows().forEach(function (c) { cust[c.tenantId] = c; });
    var pimNow = pimBody();   // null on steps that send no PIM change (Defender for Office 365, areas without the PIM card)
    var t = el('table', { class: 'kvt' });
    if (short) { chosen().forEach(function (id) { var c = cust[id] || {}; t.appendChild(el('tr', {}, [el('th', { text: c.name || id }), el('td', { text: W.mode === 'indicators' ? ((W.mdeParse || {}).valid || 0) + ' indicator(s) from ' + (W.mdeFile || 'the file') : W.mode === 'breakglass' ? 'Break-glass group' + ((W.bgAcc === undefined || W.bgAcc) ? ' + ' + (W.bgN || 2) + ' emergency account(s)' : '') : W.setIds.length + ' tenant-wide setting(s)' + (pimNow && pimNow.choices[id] ? ' + PIM activation requires authentication context ' + pimNow.choices[id] + ' (' + pimNow.roles.join(', ') + ')' : '') }), el('td', {}, [el('span', { class: 'badge ' + (c.write ? 'b-ok' : ''), text: c.write ? 'Sign-in ready' : 'You will be asked to approve the write permission' })])])); }); }
    else { Object.keys(by).forEach(function (id) { var g = by[id]; var ca = g.rows.filter(function (r) { return r.type === 'ConditionalAccessPolicy'; }).length; var oth = g.rows.length - ca; var c = cust[id] || {}; t.appendChild(el('tr', {}, [el('th', { text: g.name }), el('td', { text: g.rows.length + ' item(s): ' + typeSummary(g.rows) }), el('td', {}, [el('span', { class: 'badge ' + (c.write ? 'b-ok' : ''), text: c.write ? 'Sign-in ready' : 'You will be asked to approve the write permission' })])])); }); }
    sh.body.appendChild(t);
    sh.body.appendChild(note(W.mode === 'indicators' ? 'New indicators are created, changed ones updated, identical ones left alone. Customers without Defender for Endpoint are skipped. Can be undone.' : W.mode === 'breakglass' ? 'Existing accounts and groups are skipped. Passwords are shown once at the end. Can be undone.' : W.mode === 'settings' ? 'The old values are saved - every change can be undone.' : applyNote(W.sel)));
    var caSel = null, bgTen = [];
    var needCa = !short && W.mode !== 'fixes' && W.sel.some(function (r) { return r.type === 'ConditionalAccessPolicy'; });
    if (needCa) {
      W.bg = ''; W.xName = '';   // the customer's own group is chosen per customer in the break-glass card below
      { caSel = el('select', {}, [el('option', { value: 'off', text: 'Conditional Access policies: create OFF (recommended)' }), el('option', { value: 'report', text: 'Conditional Access policies: create in report-only' })]); caSel.value = W.caState; caSel.onchange = function () { W.caState = caSel.value; stalePreview(); }; sh.body.appendChild(caSel); }
    }
    var hasCa = !short && W.mode !== 'fixes' && W.sel.some(function (r) { return r.type === 'ConditionalAccessPolicy'; });
    if (hasCa) {
      var sg = check('Create the policies WITHOUT the per-policy exclusion groups (Entra groups ending in "- Exclude")', !!W.skipGroups); sg.input.onchange = function () { W.skipGroups = sg.input.checked; stalePreview(); }; sh.body.appendChild(sg.el);
      var bgBox = el('div', { class: 'card', style: 'margin-top:12px' }); bgBox.appendChild(el('b', { text: 'Break-glass accounts and Conditional Access' }));
      bgBox.appendChild(el('p', { class: 'muted', text: 'New Conditional Access policies exclude a break-glass group (your emergency accounts), so a policy mistake cannot lock everyone out. Use the ALSO group "ALSO-CA-BreakGlass-Exclude", or the group(s) the customer already has.' }));
      var bgInfo = el('div', { class: 'muted', text: 'Checking the customers...' }); bgBox.appendChild(bgInfo);
      var bgSel = el('select', { style: 'margin-top:8px' }, [el('option', { value: 'create', text: 'Create the group and 2 emergency accounts where missing, then exclude the group (recommended)' }), el('option', { value: 'group', text: 'Create only the group where missing, then exclude it (I add the accounts myself)' }), el('option', { value: 'own', text: 'Exclude the group(s) the customer already has - I choose them per customer' }), el('option', { value: 'none', text: 'Do not exclude anything (not recommended)' })]);
      if (W.bgChoice === 'exclude') { W.bgChoice = 'own'; }
      var ownBox = el('div'); bgTen = Object.keys(by).map(function (id) { return { id: id, name: by[id].name }; });
      var drawOwn = function () { ownBox.textContent = ''; if (W.bgChoice === 'own') { ownBox.appendChild(bgOwnPicker(sh, W, bgTen, stalePreview)); } };
      bgSel.value = W.bgChoice || 'create'; bgSel.onchange = function () { W.bgChoice = bgSel.value; drawOwn(); stalePreview(); }; W.bgChoice = bgSel.value; bgBox.appendChild(bgSel); bgBox.appendChild(ownBox); sh.body.appendChild(bgBox); drawOwn();
      var tids = Object.keys(by);
      bgState(tids).then(function (r) { if (!sh.alive()) { return; } W.bgInfo = r.rows || []; bgInfo.textContent = ''; var u = el('ul'); W.bgInfo.forEach(function (x) { u.appendChild(el('li', { text: x.tenant + ': ' + (x.unknown ? (x.error ? 'could not be checked - ' + x.error : 'not checked yet (sign in first)') : x.groupId ? 'group found' + (x.accounts.length ? ' (' + x.accounts.length + ' emergency account(s) exist)' : ' (no emergency accounts found)') : 'group does not exist yet') })); }); bgInfo.appendChild(u); W.bgOwn = W.bgOwn || {}; W.bgInfo.forEach(function (x) { if (x.groupId && W.bgOwn[x.tenantId] === undefined) { W.bgOwn[x.tenantId] = [{ id: x.groupId, name: x.groupName || 'ALSO-CA-BreakGlass-Exclude' }]; } });   // pre-filled once with the ALSO group where it exists - never guessed by name
        if (W.bgInfo.every(function (x) { return x.groupId; }) && !W.bgChoice0) { bgSel.value = 'own'; W.bgChoice = 'own'; } W.bgChoice0 = true; drawOwn(); }).catch(function (e) { if (sh.alive()) { bgInfo.textContent = 'The break-glass groups could not be checked (' + ((e && e.message) || 'no answer') + ') - the choice below still applies; ALSecuro checks again when it deploys.'; } });
    }
    var pv = el('div', { class: 'wzpreview' }); sh.body.appendChild(pv);
    if (W.preview) { pv.appendChild(el('p', { class: 'muted', text: 'Preview result: ' + wzCounts(W.preview) + '. Nothing was changed.' })); if (W.previewBg) { pv.appendChild(note('Not in the table below: ' + W.previewBg, 'warn')); } pv.appendChild(wzResultTable(W.preview).el); }
    function sync() { if (caSel) { W.caState = caSel.value; } if (hasCa) { W.bgMap = W.bgChoice === 'own' ? bgOwnMap(W, bgTen) : []; } }
    // own groups: every customer needs a group, or the operator says clearly that some get none
    function ownReady() { if (!hasCa || W.bgChoice !== 'own') { return true; } var miss = bgOwnMissing(W, bgTen); if (miss.length && !W.bgOwnSkip) { toast('Choose the break-glass group for: ' + miss.join(', ') + ' - or tick that these customers get no exclusion.', true); return false; } return true; }
    // which customers get the break-glass group / emergency accounts created before the policies (from the check above)
    function bgPlan() {
      if (!hasCa || !W.bgChoice || W.bgChoice === 'none' || W.bgChoice === 'exclude' || W.bgChoice === 'own') { return ''; }
      var inf = W.bgInfo || [], acc = W.bgChoice === 'create';
      var miss = inf.filter(function (x) { return !x.groupId || (acc && !(x.accounts || []).length); }).map(function (x) { return x.tenant; });
      if (inf.length && !miss.length) { return ''; }
      return 'BEFORE the policies: the break-glass group' + (acc ? ' and 2 emergency Global Administrator accounts (permanent, passwords shown once) are' : ' is') + ' created in ' + (inf.length ? miss.join(', ') : 'the customers where missing') + '.';
    }
    // the confirmation says what THIS deployment does - not a fixed sentence
    function confirmText() {
      var p = [];
      if (W.mode === 'settings') { p.push('The ticked tenant-wide settings are changed. The old values are saved.'); }
      else if (W.mode === 'breakglass') { p.push('The break-glass group' + ((W.bgAcc === undefined || W.bgAcc) ? ' and ' + (W.bgN || 2) + ' emergency Global Administrator account(s) are' : ' is') + ' created where missing. Existing ones are not changed.'); }
      else if (W.mode === 'indicators') { p.push('New Defender for Endpoint indicators are created and changed ones updated.'); }
      else {
        var hasC = W.sel.some(function (r) { return r.type === 'ConditionalAccessPolicy'; }), hasO = W.sel.some(function (r) { return r.type !== 'ConditionalAccessPolicy'; });
        if (hasC) { p.push('Conditional Access policies are created ' + (W.caState === 'report' ? 'in REPORT-ONLY mode' : 'OFF') + '.'); }
        if (hasO) { p.push('Intune policies are created unassigned.'); }
        var bp = bgPlan(); if (bp) { p.push(bp); }
        if (hasC && W.bgChoice === 'none') { p.push('WARNING: no break-glass group is excluded from the new Conditional Access policies.'); }
        if (hasC && W.bgChoice === 'own') { p.push('\n\nExcluded from the new Conditional Access policies:\n' + bgOwnText(W, bgTen) + '\n\n'); }
        p.push('Items that already exist are skipped.');
      }
      p.push('You can undo the deployment later.'); return p.join(' ');
    }
    // the question names what is counted - settings, accounts and indicators are per customer, so one bare number would be wrong
    var nC = chosen().length, inC = ' in ' + nC + ' customer' + (nC === 1 ? '' : 's'), nPim = pimNow ? Object.keys(pimNow.choices).length : 0;
    var ask = W.mode === 'indicators' ? 'Import ' + ((W.mdeParse || {}).valid || 0) + ' indicator(s)' + inC + '?'
      : W.mode === 'settings' ? 'Change ' + W.setIds.length + ' setting(s)' + inC + (nPim ? ' and the PIM activation rule of ' + pimNow.roles.length + ' role(s) in ' + nPim + ' of them' : '') + '?'
      : W.mode === 'breakglass' ? 'Create the break-glass group' + ((W.bgAcc === undefined || W.bgAcc) ? ' and ' + (W.bgN || 2) + ' emergency account(s)' : '') + inC + '?'
      : 'Deploy ' + W.sel.length + ' item(s)?';
    var nb = sh.nav(function () { go(short ? 'what' : 'review'); }, function () { sync(); if (!ownReady()) { return; } modal(ask, 'Customer: ' + custNames(chosen()) + '\n\n' + confirmText(), { ok: 'Deploy now' }).then(function (ok) { if (ok) { go('deploy'); } }); }, 'Deploy now');
    if (nb && chosen().length > 1 && applyReq(true).path === 'pkg/apply' && !W.preview) { nb.disabled = true; nb.title = 'With more than one customer the preview runs first - press Preview (no changes)'; }
    sh.foot.insertBefore(btn('Preview (no changes)', '', function () { sync(); if (!ownReady()) { return; } var bp0 = bgPlan(); runApply(true, function (job, rows) { W.preview = rows; W.previewBg = bp0; draw(); var bad = job && job.state === 'failed'; sh.setStatus(bad ? 'The preview failed: ' + job.error : 'Preview finished - nothing was changed.', bad ? 'warn' : 'ok'); }); }), nb);
  }
  function prepareBg(only) {   // only: with several customers the group and accounts are prepared per batch (pilot first), never for customers that do not run yet
    var choice = W.bgChoice || 'none'; var own = choice === 'own' ? (W.bgMap || []) : []; W.bgMap = [];
    if (choice === 'none') { return Promise.resolve(true); }
    if (choice === 'own') { W.bgMap = own; return Promise.resolve(true); }   // chosen per customer in the options step; the server reads every id back before it creates a policy
    var ids = Object.keys(W.sel.reduce(function (m, r) { if (!only || only.indexOf(r.tenantId) >= 0) { m[r.tenantId] = 1; } return m; }, {}));
    if (!ids.length) { return Promise.resolve(true); }
    sh.busy = true; sh.setStatus('Checking the break-glass group...', 'busy');
    return bgState(ids).then(function (r) {
      if (r.ok === false) { sh.busy = false; sh.setStatus('The break-glass group could not be checked: ' + (r.error || 'unknown error') + ' - nothing was deployed.', 'warn'); return false; }
      var rows = r.rows || [];
      var bad = rows.filter(function (x) { return x.unknown; });
      if (bad.length) { sh.busy = false; sh.setStatus('The break-glass group could not be checked for ' + bad.map(function (x) { return x.tenant + (x.error ? ' (' + x.error + ')' : ''); }).join(', ') + ' - nothing was deployed. Try again, or choose "Do not exclude anything".', 'warn'); return false; }
      // "create": also where the group exists but has no emergency accounts yet (the setup skips what already exists)
      var missing = rows.filter(function (x) { return !x.groupId || (choice === 'create' && !(x.accounts || []).length); }).map(function (x) { return x.tenantId; });
      var mapNow = function (rs) { W.bgMap = rs.filter(function (x) { return x.groupId; }).map(function (x) { return { tenantId: x.tenantId, groupId: x.groupId }; }); };
      if (!missing.length || choice === 'exclude') { mapNow(rows); sh.busy = false; return true; }
      var t0 = Date.now(); sh.setStatus('Creating the break-glass group' + (choice === 'create' ? ' and emergency accounts' : '') + '...', 'busy');
      return act('breakglass/setup', { tenantIds: missing, dry: false, accounts: 2, createAccounts: choice === 'create', confirmed: true, writeChecked: !!W.writeChecked }).then(function (r2) {
        if (sh.closed) { return false; }
        if (!r2 || r2.ok === false) { sh.setStatus((r2 && r2.error) || 'Cancelled.', r2 && r2.error ? 'warn' : ''); return false; }
        return wzWaitJob('Break-glass setup', t0, function (run, pr, ms) { sh.setStatus('Break-glass: ' + (pr.text || 'working...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); }).then(function (job) {
          return api('GET', 'breakglass/credentials').then(function (c) {
            if (job && job.state === 'failed') { sh.busy = false; sh.setStatus('The break-glass setup failed: ' + (job.error || 'unknown error') + ' - nothing else was deployed.', 'warn'); return (c.rows || []).length ? wzShowCreds(c.rows).then(function () { return false; }) : false; }
            if ((c.rows || []).length) { sh.setStatus('Waiting for you: store the emergency passwords, then the deployment continues.', 'warn'); } var show = (c.rows || []).length ? wzShowCreds(c.rows) : Promise.resolve(true);
            return show.then(function () { return bgState(ids); }).then(function (r3) { mapNow(r3.rows || []); sh.busy = false; return true; });
          });
        });
      });
    });
  }
  function dDeploy() {
    sh.body.appendChild(el('h4', { text: 'Deploying' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Keep this window open. If Microsoft asks for a sign-in, approve it in the browser tab that opens.' }));
    var bar = el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill' })]); sh.body.appendChild(bar); bar.firstChild.style.width = '6%'; sh.setStatus('Getting ready...', 'busy');
    var canStop = W.mode !== 'settings' && W.mode !== 'fixes' && W.mode !== 'breakglass' && W.mode !== 'indicators'; var stopped = false;   // break-glass: never stopped half-way (the passwords must always be shown)
    sh.nav(null, null); if (canStop) { var sb = btn('Stop after the current policy', 'danger', function () { stopped = true; sb.disabled = true; api('POST', 'pkg/stop', W.jobId ? { jobId: W.jobId } : {}); if (sh.signingIn) { api('POST', 'signin/cancel', {}); } sh.setStatus('Stopping after the current policy...', 'busy'); }); sh.foot.insertBefore(sb, sh.foot.firstChild); }
    var ensureAll = function () {
      var types = {}; W.sel.forEach(function (r) { types[r.type] = 1; });
      if (W.mode === 'breakglass' || ((W.bgChoice === 'create' || W.bgChoice === 'group') && W.sel.some(function (r) { return r.type === 'ConditionalAccessPolicy'; }))) { types.BreakGlassUser = 1; }
      if (W.mode === 'settings' || W.mode === 'fixes' || W.mode === 'indicators' || !Object.keys(types).length) { return Promise.resolve(true); }
      return api('GET', 'writeneed?tenants=' + encodeURIComponent(chosen().join(',')) + '&types=' + encodeURIComponent(Object.keys(types).join(','))).then(function (r) {
        if (r && r.needsWrite) { sh.setStatus('Sign in once to allow all changes of this deployment...', 'busy'); sh.signingIn = true; return ensureWrite(r.tenantIds, r.scopes).then(function (ok) { sh.signingIn = false; W.writeChecked = ok && !sh.closed; return ok && !sh.closed; }); }
        W.writeChecked = true; return true;
      });
    };
    // more than one customer (policy deployment): readiness first, then one customer (the pilot), then the rest
    W.onlyT = null; W.many = null; W.manyCancel = false;
    var manyIds = chosen(), manyTypes = {}; W.sel.forEach(function (r) { manyTypes[r.type] = 1; }); if ((W.bgChoice === 'create' || W.bgChoice === 'group') && W.sel.some(function (r) { return r.type === 'ConditionalAccessPolicy'; })) { manyTypes.BreakGlassUser = 1; }
    var many = applyReq(true).path === 'pkg/apply' && manyIds.length > 1;
    var prep = many ? manyGate(manyIds, Object.keys(manyTypes), 'Deployment', { noPilot: !!W.retryNoPilot }).then(function (g) { if (sh.closed) { return false; } if (!g) { W.manyCancel = true; return false; } W.many = g; W.writeChecked = true; return true; }) : ensureAll();
    var needBg = W.mode !== 'settings' && W.mode !== 'fixes' && W.mode !== 'breakglass' && W.sel.some(function (r) { return r.type === 'ConditionalAccessPolicy'; });
    if (needBg && !many) { prep = prep.then(function (ok) { return ok ? prepareBg() : false; }); }
    prep.then(function (ok) {
      if (sh.closed) { return; }
      if (stopped) { sh.busy = false; go('options'); sh.setStatus('Stopped before anything was deployed.', 'warn'); return; }
      if (!ok) { sh.busy = false; var wasCancel = W.manyCancel; W.manyCancel = false; go('options'); sh.setStatus(wasCancel ? 'Cancelled before anything was deployed.' : writeFailText(), wasCancel ? '' : 'warn'); return; }
      var tick = function (pr) { var v = pr.value > 0 ? pr.value : 10; bar.firstChild.style.width = Math.max(6, v) + '%'; };
      if (W.many) {
        var g = W.many; W.many = null;
        manyRun(g, function (t) {
          return (needBg ? prepareBg(t) : Promise.resolve(true)).then(function (bgOk) {
            if (!bgOk) { return { job: null, rows: t.map(function (id) { return { outcome: 'Skipped', tenant: custNames([id]), tenantId: id, type: 'Customer', name: 'Not started', detail: 'The break-glass group was not prepared (failed or cancelled) - nothing was deployed for this customer.' }; }) }; }
            return new Promise(function (res) { W.onlyT = t; sh.busy = true; runApply(false, function (job, rows) { res({ job: job, rows: rows }); }, tick); });
          });
        }, 'The deployment').then(function (x) { W.onlyT = null; W.manyRan = !x.pilotOnly; W.result = { job: x.job, rows: x.rows, stopped: stopped || !!x.pilotOnly }; go('result'); });
        return;
      }
      runApply(false, function (job, rows) { W.result = { job: job, rows: rows, stopped: stopped }; go('result'); }, tick);
    }).catch(function (e) { sh.busy = false; sh.signingIn = false; if (sh.closed) { return; } go('options'); sh.setStatus('Nothing was deployed: the sign-in check got no answer from ALSecuro (' + ((e && e.message) || 'connection lost') + '). Try again.', 'warn'); });
  }
  function dResult() {
    var r = W.result || { rows: [] }; var failed = r.rows.filter(function (x) { return x.outcome === 'Failed'; }), skipped = r.rows.filter(function (x) { return x.outcome === 'Skipped'; }).length, okc = r.rows.reduce(function (a, x) { return a + (x.n ? (x.n.done || 0) : /Created|Updated|Applied|Reverted/.test(x.outcome) ? 1 : 0); }, 0);   // a summary row (indicators) carries its own numbers
    failed = failed.filter(function (x) { return !x.n; });
    sh.body.appendChild(el('h4', { text: r.stopped ? 'Stopped' : wzDoneTitle(r.rows, r.job) }));
    var prb = wzProblem(r.rows, r.job);
    sh.body.appendChild(note((failed.length ? okc + ' deployed, ' + failed.length + ' failed' : okc + ' item(s) deployed') + (skipped ? ', ' + skipped + ' skipped' : '') + (prb.any ? ', ' + prb.text : '') + '.  (' + wzCounts(r.rows) + ')', failed.length || prb.any ? 'warn' : 'ok'));
    if (okc && W.mode !== 'settings' && W.mode !== 'breakglass' && W.mode !== 'indicators' && W.mode !== 'fixes') { sh.body.appendChild(el('p', { class: 'muted', text: 'What happens now: nothing is enforced yet. New Conditional Access policies are off (or report-only) and new Intune policies are not assigned - switch them on or assign them in the Microsoft portals when you are ready. To take this deployment back, open Undo / Delete and press Undo.' })); }
    if (r.job && r.job.state === 'failed') { sh.body.appendChild(note('The job reported an error: ' + r.job.error, 'warn')); }
    if (failed.length) { sh.body.appendChild(note('Failed items are listed below with the reason (often a missing role or licence). Fix it and deploy again - items that already exist are skipped.', 'warn')); }
    if (W.mode === 'breakglass' && !r.stopped) { api('GET', 'breakglass/credentials').then(function (c) { if (((c || {}).rows || []).length) { wzShowCreds(c.rows); } }).catch(function () { if (sh.alive()) { sh.body.insertBefore(note('The passwords of the new emergency accounts could not be shown (no answer from ALSecuro). They are shown only once - reset the passwords of the accounts in Entra and store them offline.', 'warn'), sh.body.firstChild); } }); }
    var polRun = applyReq(true).path === 'pkg/apply'; if (polRun) { runRemember('deploy', r.rows, { mode: W.mode }); }
    var rb = polRun ? runRetryBar(r.rows, 'Deploy', function (ids) { W.cust = {}; ids.forEach(function (i) { W.cust[i] = true; }); W.rows = []; W.preview = null; W.retryNoPilot = !!W.manyRan; go('check'); }) : null; if (rb) { sh.body.appendChild(rb); }
    sh.body.appendChild(wzResultTable(r.rows).el); sh.body.appendChild(el('p', { class: 'muted', text: 'Everything can be undone later under Undo / Delete.' }));
    var undoBtn = sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none';
    // stopped: the rest of what was ticked did not run - say so, and still offer to go on
    if (r.stopped && W.pending && W.pending.length) { sh.body.insertBefore(note('Stopped. Not run yet: ' + W.pending.map(function (k) { return ADDON_LABEL[k]; }).join(', ') + '.', 'warn'), sh.body.children[1] || null); }
    addContinue(undoBtn);
    if (failed.length || skipped || prb.any) { sh.foot.insertBefore(btn('Deploy again', '', function () { W.rows = []; go((W.mode === 'settings' || W.mode === 'breakglass' || W.mode === 'indicators') ? 'what' : 'check'); }), sh.foot.lastChild); }
    sh.setStatus('');
  }
  draw();
}

/* ----- undo wizard ----- */
function openUndoWizard(opts) {
  opts = opts || {}; var W = { sel: [], rows: [], preview: null, result: null, pvTen: [], pvRows: [], pvSel: [], pvFoundFor: '', azSel: [], azRows: [], pick: [] };
  var sh = wzShell('Undo'); var cur = 'pick';
  var STEPS = [['pick', 'Choose'], ['preview', 'Preview'], ['undo', 'Undo'], ['result', 'Result']];
  function go(n) { cur = n; draw(); }
  function draw() { sh.steps = STEPS; sh.idx = STEPS.map(function (x) { return x[0]; }).indexOf(cur); sh.drawHead(); sh.body.textContent = ''; ({ pick: dPick, preview: dPreview, undo: dUndo, result: dResult })[cur](); }
  function total() { return W.sel.length + W.pvTen.length + W.azSel.length; }
  function wzDelN() { return W.rows.filter(function (r) { return W.sel.indexOf(r.id) >= 0; }).reduce(function (n, r) { return n + (r.deletedN || 0); }, 0); }
  function dPick() {
    // ONE list: deployments / restores / tenant-wide changes, the Purview baseline and Azure remediation - each row is one thing that can be undone
    sh.body.appendChild(el('h4', { text: opts.last ? 'Undo the last deployment or restore' : 'What should be undone?' }));
    sh.body.appendChild(el('p', { class: 'muted', text: 'Everything ALSecuro changed in a customer tenant. Undo removes what ALSecuro created, puts changed settings back and restores deleted items where Microsoft allows it. Tick what to undo - a preview comes next.' }));
    var nb, all = [], loaded = 0;
    var tb = makeTable({ key: 'id', select: 'multi', max: 420, columns: [{ k: 'when', l: 'When' }, { k: 'tenant', l: 'Customer' }, { k: 'kind', l: 'Kind', t: 'badge' }, { k: 'what', l: 'What' }, { k: 'createdN', l: 'Created', num: true }, { k: 'changedN', l: 'Changed', num: true }, { k: 'deletedN', l: 'Deleted', num: true }, { k: 'status', l: 'Status', t: 'badge' }, { k: 'items', l: 'Policies / settings', pre: true }], empty: 'Loading...', onChange: function () { sync(); upd(); } });
    // filter by kind and hide what was already undone - what is ticked stays ticked when the filter changes
    var filt = { kind: '', undone: false }, picked = {}, muting = false, fbar = el('div', { class: 'ufilter' }), selbar = el('div', { class: 'rdsel' });
    function shown() { return all.filter(function (r) { return (!filt.kind || r.kind === filt.kind) && (filt.undone || r.status !== 'Undone'); }); }
    function pickedIds() { return all.filter(function (r) { return picked[r.id]; }).map(function (r) { return r.id; }); }
    function sync() { if (muting) { return; } var on = {}; tb.selected().forEach(function (id) { on[id] = 1; }); shown().forEach(function (r) { picked[r.id] = !!on[r.id]; }); }
    function show() { muting = true; var rows = shown(); tb.set(rows); tb.setSelected(rows.filter(function (r) { return picked[r.id]; }).map(function (r) { return r.id; })); muting = false; if (!rows.length) { var em = tb.el.querySelector('.empty'); if (em) { em.textContent = !all.length ? 'Nothing to undo yet.' : (filt.undone ? 'Nothing of this kind.' : 'Nothing open - what is left was already undone. Tick "Show already undone" to see it.'); } } drawFilter(); }
    function drawFilter() {
      fbar.textContent = ''; if (!all.length) { return; }
      var live = all.filter(function (r) { return filt.undone || r.status !== 'Undone'; });
      [['', 'All'], ['Deployment', 'Deployments, restores and deletes'], ['Purview', 'Purview baseline'], ['Azure', 'Azure remediation']].forEach(function (k) {
        var c = live.filter(function (r) { return !k[0] || r.kind === k[0]; }).length; if (k[0] && !c) { return; }
        fbar.appendChild(el('button', { class: 'ptab' + (filt.kind === k[0] ? ' on' : ''), type: 'button', onclick: function () { sync(); filt.kind = k[0]; show(); } }, [document.createTextNode(k[1]), el('span', { class: 'tcnt', text: String(c) })]));
      });
      var nUndone = all.filter(function (r) { return r.status === 'Undone'; }).length;
      // a run over several customers leaves one row per customer: offer the whole run as one pick (same kind of change, started within an hour of each other)
      var dep = all.filter(function (r) { return r.kind === 'Deployment' && r.status !== 'Undone' && r.whenUtc; }).sort(function (a, b) { return a.whenUtc < b.whenUtc ? -1 : 1; }), runs = [];
      dep.forEach(function (r) { r.fam = String(r.what || '').replace(/\s+(BP|E3|E5|E7|Full|ALL|MDBS|MDES)$/, ''); });   // the same package in another licence tier belongs to the same run
      dep.forEach(function (r) { var g = runs.filter(function (x) { return x.what === r.fam && (new Date(r.whenUtc) - new Date(x.last)) <= 3600000 && !x.ten[r.tenantId]; }).pop(); if (g) { g.rows.push(r); g.ten[r.tenantId] = 1; g.last = r.whenUtc; } else { var t = {}; t[r.tenantId] = 1; runs.push({ what: r.fam, first: r.when, last: r.whenUtc, rows: [r], ten: t }); } });
      runs = runs.filter(function (g) { return g.rows.length > 1; }).reverse().slice(0, 6);
      if (runs.length) {
        var rbar = el('div', { class: 'groupbar', style: 'flex-basis:100%' }, [el('span', { class: 'muted', text: 'Whole runs:' })]);
        runs.forEach(function (g) { var b = btn(g.what + ' ' + g.first + ' - ' + g.rows.length + ' customers', 'sm chip', function () { sync(); var allOn = g.rows.every(function (r) { return picked[r.id]; }); g.rows.forEach(function (r) { picked[r.id] = !allOn; }); filt.kind = ''; show(); upd(); }); b.title = 'Ticks the rows of all customers of this run (same kind of change, started within an hour of each other). Click again to untick them.'; if (g.rows.every(function (r) { return picked[r.id]; })) { b.classList.add('on'); } rbar.appendChild(b); });
        fbar.appendChild(rbar);
      }
      if (nUndone) { var ucb = el('input', { type: 'checkbox' }); ucb.checked = filt.undone; ucb.onchange = function () { sync(); filt.undone = ucb.checked; show(); }; fbar.appendChild(el('label', {}, [ucb, document.createTextNode('Show already undone (' + nUndone + ')')])); }
    }
    sh.body.appendChild(fbar); sh.body.appendChild(selbar);
    sh.body.appendChild(el('div', { class: 'wzscroll' }, [tb.el])); sh.body.appendChild(el('div', { class: 'toolbar' }, [btn('Select all shown', 'sm', function () { tb.selectAll(); sync(); upd(); }), btn('Select none', 'sm', function () { picked = {}; show(); upd(); })]));
    function split(ids) { var o = { dep: [], pv: [], az: [] }; ids.forEach(function (id) { var k = id.slice(0, 2), v = id.slice(2); if (k === 'd:') { o.dep.push(v); } else if (k === 'p:') { o.pv.push(v); } else if (k === 'a:') { o.az.push(v); } }); return o; }
    function upd() {
      var ids = pickedIds(), n = ids.length; if (nb) { nb.textContent = n ? 'Next: preview (' + n + ' selected)' : 'Next: preview'; nb.disabled = !n; nb.title = n ? '' : 'Tick at least one row first'; }
      selbar.textContent = ''; if (!all.length) { return; }
      if (!n) { selbar.appendChild(el('span', { class: 'muted', text: 'Nothing ticked yet - tick what should be undone, then press Next: preview. Nothing is changed before the preview and your confirmation.' })); return; }
      var by = {}; all.forEach(function (r) { if (picked[r.id]) { by[r.kind] = (by[r.kind] || 0) + 1; } });
      selbar.appendChild(el('b', { text: n + ' ticked: ' })); Object.keys(by).forEach(function (k) { selbar.appendChild(el('span', { class: 'chip', text: (k === 'Deployment' ? 'Deployments' : k) + ' ' + by[k] })); });
    }
    nb = sh.nav(null, function () {
      var o = split(pickedIds()); if (o.pv.length > 1) { toast('The Purview baseline is removed for one customer at a time (this cannot be undone). Tick the Purview row of one customer.', true); return; }
      W.pick = pickedIds(); W.sel = o.dep; W.azSel = o.az; if (W.pvTen.join(',') !== o.pv.join(',')) { W.pvSel = []; W.pvRows = []; W.pvFoundFor = ''; } W.pvTen = o.pv; W.preview = null; W.previewTried = false; go('preview');
    }, 'Next: preview', true);
    function done() {
      if (++loaded < 3) { return; }
      all.sort(function (a, b) { return (b.whenUtc || b.when || '') < (a.whenUtc || a.when || '') ? -1 : 1; });
      if (W.pick.length) { W.pick.forEach(function (id) { picked[id] = true; }); if (all.some(function (r) { return picked[r.id] && r.status === 'Undone'; })) { filt.undone = true; } }   // back from the preview: keep what was ticked
      else if (opts.last) { var seen = {}, pre = [], only = selIds(); all.forEach(function (x) { if (x.kind === 'Deployment' && x.status === 'Active' && !seen[x.tenantId] && (!only.length || only.indexOf(x.tenantId) >= 0)) { seen[x.tenantId] = 1; pre.push(x.id); } }); pre.forEach(function (id) { picked[id] = true; }); }
      show();
      upd();
    }
    api('GET', 'history').then(function (r) { if (!sh.alive()) { return; } W.rows = (r && r.rows) || []; W.rows.forEach(function (x) { all.push(Object.assign({}, x, { id: 'd:' + x.id, kind: 'Deployment' })); }); done(); }, done);
    api('GET', 'purview/deployments').then(function (r) { if (!sh.alive()) { return; } ((r && r.rows) || []).forEach(function (x) { W.pvObj = W.pvObj || {}; W.pvObj[x.tenantId] = x.objects || []; all.push(Object.assign({}, x, { id: 'p:' + x.tenantId, kind: 'Purview', status: x.status || 'Active' })); }); done(); }, done);
    api('GET', 'azure/snapshots').then(function (r) { if (!sh.alive()) { return; } W.azRows = (r && r.rows) || []; W.azRows.forEach(function (x) { all.push(Object.assign({}, x, { id: 'a:' + x.tenantId, kind: 'Azure', status: x.status || 'Active' })); }); done(); }, done);
  }
  function findPurview(tids) {
    // the Purview objects ALSecuro recorded as created for the ticked customer, read only now (the Purview row was ticked): only those are removed
    var t0 = Date.now(); sh.setStatus('Purview: looking for what ALSecuro created...', 'busy');
    return act('purview/list', { tenantIds: tids }).then(function (r) {
      if (!r || r.ok === false) { throw new Error((r && r.error) || 'Purview could not be read.'); }
      return new Promise(function (resolve, reject) {
        (function poll() {
          if (!sh.alive()) { reject(new Error('Closed.')); return; }
          Promise.all([api('GET', 'purview/rows?tenants=' + encodeURIComponent(tids.join(','))), api('GET', 'purview/log?kind=list&tenants=' + encodeURIComponent(tids.join(',')))]).then(function (x) {
            var p = x[0] || {}, bad = ((x[1] && x[1].logs) || []).filter(function (l) { return l.done && l.failed; })[0];
            if ((p.pending || []).length && bad) { reject(new Error('Purview could not be read for ' + bad.name + ': ' + String(bad.text || '').slice(-600))); return; }
            if ((p.pending || []).length && Date.now() - t0 < 1500000) { sh.setStatus('Purview: ' + ((p.progress && p.progress.length) ? p.progress.join(' | ') : 'reading in the background') + ' (' + Math.round((Date.now() - t0) / 1000) + ' s)', 'busy'); setTimeout(poll, 2500); return; }
            // only what ALSecuro itself created (recorded at deploy time) is removed - other objects with the ALSO tag are left alone
            var mine = {}; tids.forEach(function (t) { ((W.pvObj || {})[t] || []).forEach(function (n) { mine[String(n).toLowerCase()] = 1; }); });
            W.pvRows = (p.rows || []).filter(function (r2) { return !r2.readonly && (mine[String(r2.oname || '').toLowerCase()] || mine[String(r2.name || '').toLowerCase()]); });
            var oth = (p.rows || []).filter(function (r2) { return !r2.readonly && r2.source === 'ALSO template' && W.pvRows.indexOf(r2) < 0; }); W.pvOther = oth.length; W.pvOtherTenant = oth.length ? oth[0].tenant : '';
            W.pvSel = W.pvRows.map(function (r2) { return r2.id; }); W.pvFoundFor = tids.join(','); resolve();
          }).catch(function () { if (Date.now() - t0 < 1500000) { setTimeout(poll, 5000); } else { reject(new Error('ALSecuro lost contact with the Purview read.')); } });
        })();
      });
    });
  }
  function runPurview(dry) {
    if (!W.pvTen.length) { return Promise.resolve([]); } var t1 = Date.now();
    var ready = (W.pvFoundFor === W.pvTen.join(',')) ? Promise.resolve() : findPurview(W.pvTen);
    return ready.then(function () {
      var other = W.pvOther ? [{ outcome: 'Skipped', tenant: W.pvOtherTenant || '', type: 'Purview', name: W.pvOther + ' other ALSO object(s)', detail: 'Not created by ALSecuro - left alone. Use Delete to remove them.' }] : [];
      if (!W.pvSel.length) { if (!dry) { W.pvTen.forEach(function (id) { api('POST', 'purview/undone', { tenantId: id }).catch(function () { }); }); } return [{ outcome: 'Skipped', tenant: '', type: 'Purview', name: 'Purview baseline', detail: 'What ALSecuro created is no longer there - nothing to remove.' + (dry ? '' : ' The deployment is marked as undone.') }].concat(other); }
      var body = { rowIds: W.pvSel, whatIf: dry, undo: true }; if (!dry) { body.confirmed = true; body.typed = 'UNDO'; }
      return act('purview/remove', body).then(function (r) {
      if (!r || r.ok === false) { throw new Error((r && r.error) || 'Cancelled before anything was changed.'); }
      var tids = Object.keys(W.pvRows.filter(function (x) { return W.pvSel.indexOf(x.id) >= 0; }).reduce(function (m, x) { m[x.tenantId] = 1; return m; }, {}));
        return purviewPollResult(tids, t1, sh.alive, function (pend, prog) { sh.setStatus(pvRunText(pend, prog, t1), 'busy'); }).then(function (rows) { return rows.map(function (x) { return { outcome: x.outcome, tenant: x.tenant, type: 'Purview ' + (x.type || ''), name: x.name, detail: x.detail }; }).concat(other); });
      });
    });
  }
  function runAzure(dry) {
    // Azure rollback of the ticked customers (background run per customer), polled until every one has finished
    if (!W.azSel.length) { return Promise.resolve([]); }
    var body = { tenantIds: W.azSel, what: 'Rollback', whatIf: dry }; if (!dry) { body.confirmed = true; body.typed = 'UNDO'; }
    return act('azure', body).then(function (r) {
      if (!r || r.ok === false) { throw new Error((r && r.error) || 'The Azure rollback was not started.'); }
      var ids = (r.tenantIds && r.tenantIds.length) ? r.tenantIds : W.azSel, t0 = Date.now(), name = {}; W.azRows.forEach(function (x) { name[x.tenantId] = x.tenant; });
      var extra = (r.errors || []).map(function (e) { return { outcome: 'Failed', tenant: '', type: 'Azure', name: 'Azure rollback', detail: e }; });
      return new Promise(function (resolve) {
        (function poll() {
          if (!sh.alive()) { resolve(extra); return; }
          api('GET', 'azure/rollback?tenants=' + encodeURIComponent(ids.join(','))).then(function (x) {
            var ts = (x && x.tenants) || [], pend = ts.filter(function (t) { return !t.done; });
            if ((pend.length || ts.length < ids.length) && Date.now() - t0 < 1800000) { sh.setStatus('Azure: ' + (dry ? 'preview' : 'rolling back') + ' in the background (' + (pend.length ? pend.map(function (t) { return t.name; }).join(', ') : ids.map(function (i) { return name[i] || i; }).join(', ')) + ')...', 'busy'); setTimeout(poll, 2500); return; }
            var rows = extra.slice();
            ts.forEach(function (t) {
              if (!t.done) { rows.push({ outcome: 'Failed', tenant: t.name, type: 'Azure', name: 'Azure remediation rollback', detail: 'Still running after 30 minutes - not confirmed. See the activity log and Undo / Delete later.' }); return; }   // never reported as rolled back without a result
              if ((t.rows || []).length) { t.rows.forEach(function (q) { rows.push({ outcome: /fail|error/i.test(q.status || '') ? 'Failed' : /^skip|irreversible|notreversible/i.test(q.status || '') ? 'Skipped' : (dry || /whatif/i.test(q.status || '')) ? 'WhatIf' : 'Reverted', tenant: t.name, type: 'Azure', name: (q.resource || '') + (q.control ? ' (' + q.control + ')' : ''), detail: (q.status ? q.status + (q.details ? ': ' : '') : '') + (q.details || '') }); }); }
              else { rows.push({ outcome: t.failed ? 'Failed' : dry ? 'WhatIf' : 'Reverted', tenant: t.name, type: 'Azure', name: 'Azure remediation rollback', detail: t.message || (t.failed ? 'See the activity log' : dry ? 'Would roll back' : 'Rolled back') }); }
            });
            resolve(rows);
          }).catch(function () { if (Date.now() - t0 < 1800000) { setTimeout(poll, 5000); return; } resolve(extra.concat([{ outcome: 'Failed', tenant: '', type: 'Azure', name: 'Azure rollback', detail: 'ALSecuro did not answer for 30 minutes - the result is not known. See the activity log.' }])); });
        })();
      });
    });
  }
  function run(dry, done) {
    sh.busy = true; var t0 = Date.now(); sh.setStatus(dry ? 'Preparing the preview...' : 'Undoing...', 'busy'); sh.foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel') { b.disabled = true; } });
    function fail(msg) { sh.busy = false; sh.setStatus(msg || 'Cancelled before anything was changed.', msg ? 'warn' : ''); go(dry ? 'pick' : 'preview'); }
    function depStep() {
      if (!W.sel.length) { return Promise.resolve({ job: null, rows: [] }); }
      var body = { ids: W.sel.filter(function (id) { if (dry || !W.onlyT) { return true; } var r0 = W.rows.filter(function (r) { return r.id === id; })[0]; return !!r0 && W.onlyT.indexOf(r0.tenantId) >= 0; }), readyOnly: !dry && !!W.onlyT, dry: dry }; if (!dry) { body.confirmed = true; body.typed = 'UNDO'; }
      if (!body.ids.length) { return Promise.resolve({ job: null, rows: [] }); }
      return act('history/undo', body).then(function (r) {
        if (!r || r.ok === false) { throw new Error((r && r.error) || ''); }
        return wzWaitJob(dry ? 'Undo preview' : 'Undo deployments', t0, function (run2, pr, ms) { sh.setStatus((dry ? 'Preview: ' : 'Undoing: ') + (pr.text || 'working...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); }).then(function (job) { return applyLog(job).then(function (a) { return { job: job, rows: a.rows || [] }; }); });
      });
    }
    // each part runs on its own: a Purview or Azure problem never hides what was already undone in the deployments
    function soft(kind, p) { return p.catch(function (e) { return [{ outcome: 'Failed', tenant: '', type: kind, name: kind + (dry ? ' preview' : ' undo'), detail: (e && e.message) || 'Not started.' }]; }); }
    var side = !dry && W.skipSide;   // with a pilot the deployments part runs twice, Purview and Azure only once
    return depStep().then(function (d) { return soft('Purview', side ? Promise.resolve([]) : runPurview(dry)).then(function (pr) { return soft('Azure', side ? Promise.resolve([]) : runAzure(dry)).then(function (az) { sh.busy = false; done(d.job, d.rows.concat(pr, az)); }); }); }, function (e) { fail(e.message); });
  }
  function dPreview() {
    sh.body.appendChild(el('h4', { text: 'Preview - nothing is changed yet' })); var pv = el('div', { class: 'wzpreview' }); sh.body.appendChild(pv);
    if (W.preview) { pv.appendChild(el('p', { class: 'muted', text: 'This is what would happen: ' + wzCounts(W.preview) + '.' })); pv.appendChild(wzResultTable(W.preview).el); }
    else { pv.appendChild(el('p', { class: 'muted', text: 'The preview shows what would be removed or put back - nothing is changed.' })); }
    var nb = sh.nav(function () { go('pick'); }, function () { typedConfirm('UNDO', 'Undo the ' + total() + ' selected run(s)' + (W.preview && W.preview.length ? ' - ' + W.preview.length + ' item(s)' : '') + '?', 'What ALSecuro created is removed and changed settings go back to their old values.' + (wzDelN() ? ' ' + wzDelN() + ' deleted item(s) are restored where Microsoft allows it.' : '') + (W.pvSel.length ? ' Purview objects ALSecuro created are removed (a JSON copy is saved; deploy again to bring them back).' : '') + (W.azSel.length ? ' Azure resources of ' + W.azSel.length + ' customer(s) are put back to the values saved before the last Azure remediation.' : '')).then(function (v) { if (v) { go('undo'); } }); }, 'Undo now');
    var startPv = function () { W.previewTried = true; run(true, function (job, rows) { W.preview = rows; draw(); sh.setStatus(job && job.state === 'failed' ? 'The preview failed: ' + job.error : 'Preview finished - nothing was changed.', job && job.state === 'failed' ? 'warn' : 'ok'); }); };
    sh.foot.insertBefore(btn('Preview again', '', startPv), nb);
    if (!W.preview && nb) { nb.disabled = true; nb.title = 'Available when the preview has finished'; if (!W.previewTried) { startPv(); } }   // the preview starts by itself once per choice
  }
  function dUndo() {
    sh.body.appendChild(el('h4', { text: 'Undoing' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Keep this window open. If Microsoft asks for a sign-in, approve it in the browser tab that opens.' }));
    var bar = el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill' })]); sh.body.appendChild(bar); bar.firstChild.style.width = '10%'; sh.nav(null, null);
    W.onlyT = null; W.skipSide = false;
    var selRows = W.rows.filter(function (r) { return W.sel.indexOf(r.id) >= 0; }), manyIds = Object.keys(selRows.reduce(function (m, r) { if (r.tenantId) { m[r.tenantId] = 1; } return m; }, {}));
    sh.setStatus('Getting ready...', 'busy');
    if (manyIds.length > 1) {
      sh.setStatus('Waiting for you: choose the customer to start with.', 'busy');
      manyGate(manyIds, ['history:' + W.sel.join(',')], 'Undo', { noPilot: !!W.retryNoPilot }).then(function (g) {
        if (sh.closed) { return; }
        if (!g) { go('preview'); sh.setStatus('Cancelled before anything was changed.', ''); return; }
        manyRun(g, function (t) { return new Promise(function (res) { W.onlyT = t; run(false, function (job, rows) { W.skipSide = true; res({ job: job, rows: rows }); }); }); }, 'The undo').then(function (x) { W.onlyT = null; W.skipSide = false; W.retryNoPilot = !x.pilotOnly; W.result = { job: x.job, rows: x.rows }; go('result'); });
      });
      return;
    }
    run(false, function (job, rows) { W.result = { job: job, rows: rows }; go('result'); });
  }
  function dResult() {
    var r = W.result || { rows: [] }; var failed = r.rows.filter(function (x) { return x.outcome === 'Failed'; }).length;
    sh.body.appendChild(el('h4', { text: wzDoneTitle(r.rows, r.job) })); sh.body.appendChild(note(failed ? failed + ' item(s) could not be undone.  (' + wzCounts(r.rows) + ')' : wzProblem(r.rows, r.job).any ? 'Not everything was undone: ' + wzProblem(r.rows, r.job).text + '.  (' + wzCounts(r.rows) + ')' : 'Undone.  (' + wzCounts(r.rows) + ')', failed || wzProblem(r.rows, r.job).any ? 'warn' : 'ok'));
    if (r.job && r.job.state === 'failed') { sh.body.appendChild(note('The job reported an error: ' + r.job.error, 'warn')); }
    var rb = runRetryBar(r.rows, 'Undo', function (ids) { W.sel = W.sel.filter(function (id) { var r0 = W.rows.filter(function (x) { return x.id === id; })[0]; return !!r0 && ids.indexOf(r0.tenantId) >= 0; }); W.preview = null; go(W.sel.length ? 'preview' : 'pick'); }); if (rb) { sh.body.appendChild(rb); }
    sh.body.appendChild(wzResultTable(r.rows).el); sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none'; sh.setStatus('');
  }
  draw();
}


/* ----- undo / delete chooser and delete wizard ----- */
function openDeleteWizard(opts) {
  opts = opts || {};
  var W = { cust: {}, rows: {}, loaded: {}, selBy: {}, preview: null, result: null, cur: '', pick: {}, pvAreas: null };   // nothing is read until it is ticked and Next is pressed
  (opts.tenantIds && opts.tenantIds.length ? opts.tenantIds : selIds()).forEach(function (i) { W.cust[i] = true; });
  var sh = wzShell('Delete / change items in a customer tenant');
  var STEPS = [['customers', 'Customers'], ['choose', 'What to read'], ['items', 'Select items'], ['preview', 'Preview'], ['delete', 'Delete'], ['result', 'Result']]; var cur = 'customers';
  var SECTIONS = [['Settings', 'Tenant-wide settings'], ['Intune', 'Intune (all categories)'], ['Conditional Access', 'Conditional Access'], ['Groups', 'Entra groups'], ['Users', 'Users'], ['Applications', 'Applications'], ['Devices', 'Devices'], ['Exchange', 'Exchange Online'], ['MDO', 'Defender for Office 365'], ['Defender', 'Defender for Endpoint indicators'], ['Purview', 'Purview']];
  var HINT = { Exchange: 'Mail flow rules, remote domains, inbound and outbound connectors. Microsoft built-in objects are not listed.', MDO: 'Anti-spam, anti-phishing, anti-malware, Safe Links, Safe Attachments and quarantine policies. Microsoft default and preset policies are not listed.', Defender: 'Custom indicators (IP addresses, URLs / domains, file hashes, certificates). Each one is saved before it is deleted, so Undo can create it again. Needs Defender for Endpoint and the Security Administrator role.', Intune: 'Compliance, settings catalog, configuration, templates, security baselines, app protection, Autopilot, enrollment, scripts, remediations, updates, filters.', 'Conditional Access': 'Policies, named locations, custom authentication strengths and authentication contexts.', Groups: 'All groups. Microsoft 365 groups can be restored for 30 days; security groups are deleted for good (Undo recreates them empty).', Users: 'All users. Deleted users can be restored for 30 days.', Applications: 'App registrations and enterprise applications that are not Microsoft apps.', Devices: 'Entra device objects and Intune managed device records.', Purview: 'Everything in the customer\'s Purview, ALSO or not. Purview objects cannot be restored by Undo - a JSON copy is saved before deleting.' };
  function chosen() { return Object.keys(W.cust).filter(function (k) { return W.cust[k]; }); }
  function go(n) { cur = n; draw(); }
  function totalSel() { var n = 0; Object.keys(W.selBy).forEach(function (k) { n += W.selBy[k].length; }); return n; }
  function allSelRows() { var out = []; Object.keys(W.selBy).forEach(function (sec) { var ids = W.selBy[sec]; (W.rows[sec] || []).forEach(function (r) { if (ids.indexOf(r.id) >= 0) { out.push(r); } }); }); return out; }
  function draw() { sh.steps = STEPS; sh.idx = STEPS.map(function (x) { return x[0]; }).indexOf(cur); sh.drawHead(); sh.body.textContent = ''; ({ customers: dCust, choose: dChoose, preview: dPreview, delete: dDelete, result: dResult })[cur](); }
  function dCust() { wzCustomerStep(sh, W, function () { W.rows = {}; W.loaded = {}; W.selBy = {}; W.tok = {}; W.errs = {}; W.infos = {}; W.pvReading = false; W.pvReadAreas = ''; W.cur = ''; go('choose'); }); }   // a new customer choice: every earlier read (and any answer still on its way) is dropped
  function dChoose() {
    var dHead = el('h4', { text: 'Choose what to read' }); sh.body.appendChild(dHead);
    // what to read: nothing ticked by default; every section (Tenant-wide settings too) is a card; Purview has its own areas (only the ticked ones are read - Purview is the slowest part)
    var SDESC = { Settings: 'Security defaults, consent, guest and other tenant settings - changed to another value, never deleted. The old value is kept for Undo.', Intune: 'Compliance, configuration, security baselines, app protection, Autopilot, scripts, update profiles.', 'Conditional Access': 'Policies, named locations, authentication strengths and contexts.', Groups: 'All groups. Microsoft 365 groups stay restorable for 30 days.', Users: 'All users. Deleted users stay restorable for 30 days.', Applications: 'App registrations and enterprise apps that are not Microsoft apps.', Devices: 'Entra device objects and Intune managed device records.', Exchange: 'Mail flow rules, remote domains, inbound and outbound connectors.', MDO: 'Anti-spam, anti-phishing, anti-malware, Safe Links, Safe Attachments, quarantine.', Defender: 'Custom indicators: IP addresses, URLs / domains, file hashes, certificates.', Purview: 'Pick the areas - Purview is the slowest to read (a few minutes).' };
    var pvPick = el('div', { class: 'readpick sub rdpv' });
    // the same categories, icons and card layout as "What to deploy"
    var SGROUPS = [
      { t: 'Users and sign-in', icon: 'shield', d: 'Users, groups, apps and Conditional Access', secs: ['Users', 'Groups', 'Applications', 'Conditional Access'] },
      { t: 'Devices', icon: 'windows', d: 'Intune policies and device records', secs: ['Intune', 'Devices'] },
      { t: 'Tenant-wide settings', icon: 'settings', d: 'Settings for the whole tenant', secs: ['Settings'] },
      { t: 'Defender', icon: 'shield', d: 'Email protection and Defender for Endpoint', secs: ['Exchange', 'MDO', 'Defender'] },
      { t: 'Purview', icon: 'shield', d: 'Information protection', secs: ['Purview'] }];
    var SICON = { Users: 'user', Groups: 'group', Applications: 'app', 'Conditional Access': 'shield', Intune: 'device', Devices: 'device', Settings: 'settings', Exchange: 'mail', MDO: 'mail', Defender: 'shield', Purview: 'shield' };
    function secName(k) { return (SECTIONS.filter(function (x) { return x[0] === k; })[0] || [0, k])[1]; }
    function nTicked() { return SECTIONS.filter(function (x) { return W.pick[x[0]]; }).length; }
    var pickSum = el('span', { class: 'muted' });
    // the same look as "What to deploy": one box per category, a tick box for the whole category, cards inside
    var pickBox = el('div', { class: 'dtree rdpick' });
    var stat = {}, cards = {}, catUpd = [];
    SGROUPS.forEach(function (g) {
      var det = el('details', { class: 'dcat' }); det.open = true;
      var hcb = el('input', { type: 'checkbox', title: 'Tick or untick everything in ' + g.t }); hcb.onclick = function (e) { e.stopPropagation(); };
      var cnt = el('span', { class: 'dcount' });
      det.appendChild(el('summary', {}, [hcb, osIcon(g.icon), el('div', { class: 'dcat-t' }, [el('b', { text: g.t }), el('span', { class: 'muted', text: g.d })]), cnt]));
      var list = el('div', { class: 'ditems' });
      g.secs.forEach(function (k) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = !!W.pick[k];
        stat[k] = el('span', { class: 'rdstat' });
        var row = el('label', { class: 'ditem' + (cb.checked ? ' on' : '') }, [cb, osIcon(SICON[k] || 'shield'), el('div', { class: 'ditem-b' }, [el('b', { text: secName(k) }), el('span', { class: 'muted', text: SDESC[k] || '' })]), stat[k]]);
        cards[k] = row;
        cb.onchange = function () { setOne(k, cb.checked); drawPvPick(); refreshPick(); };
        list.appendChild(row);
        if (k === 'Purview') { list.appendChild(pvPick); }
      });
      function upd() { var n = g.secs.filter(function (k) { return W.pick[k]; }).length; hcb.checked = n === g.secs.length; hcb.indeterminate = n > 0 && n < g.secs.length; cnt.textContent = n + ' of ' + g.secs.length; cnt.classList.toggle('on', n > 0); }
      hcb.onchange = function () { g.secs.forEach(function (k) { setOne(k, hcb.checked); }); drawPvPick(); refreshPick(); };
      catUpd.push(upd); det.appendChild(list); pickBox.appendChild(det);
    });
    function setOne(k, v) { W.pick[k] = v; cards[k].querySelector('input').checked = v; cards[k].classList.toggle('on', v); if (k === 'Purview' && v && !W.pvAreas) { W.pvAreas = {}; PV_AREAS.forEach(function (a) { W.pvAreas[a[0]] = true; }); } }
    function drawPvPick() {
      pvPick.textContent = ''; pvPick.style.display = W.pick.Purview ? '' : 'none'; if (!W.pick.Purview) { return; }
      pvPick.appendChild(el('div', { class: 'muted', text: 'Purview areas to read:' }));
      PV_AREAS.forEach(function (a) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!(W.pvAreas || {})[a[0]]; cb.onchange = function () { W.pvAreas[a[0]] = cb.checked; refreshPick(); }; pvPick.appendChild(el('label', { class: 'readopt' }, [cb, document.createTextNode(' ' + a[1])])); });
    }
    var pickHead = el('div', { class: 'toolbar dtree-bar' }, [btn('Tick everything', 'sm', function () { setAll(true); }), btn('Untick everything', 'sm', function () { setAll(false); }), pickSum]);
    function setAll(v) { SECTIONS.forEach(function (x) { setOne(x[0], v); }); drawPvPick(); refreshPick(); }
    function refreshPick() {
      var n = nTicked(); pickSum.textContent = n + ' section(s) ticked'; catUpd.forEach(function (u) { u(); });
      if (nb) { updNext(); }
      Object.keys(stat).forEach(function (k) {
        var s = stat[k], st = W.loaded[k], sel = W.selBy[k] ? W.selBy[k].length : 0; s.textContent = '';
        if (st === 'loading' || (k === 'Purview' && W.pvReading)) { s.appendChild(el('span', { class: 'spin' })); s.appendChild(document.createTextNode(' reading')); s.className = 'rdstat badge'; }
        else if (st === 'error') { s.textContent = 'failed'; s.className = 'rdstat badge b-bad'; }
        else if (st === 'done' && k === 'Settings') { s.textContent = 'read'; s.className = 'rdstat badge b-ok'; }
        else if (st === 'done') { s.textContent = (W.rows[k] || []).length + ' found' + (sel ? ', ' + sel + ' ticked' : ''); s.className = 'rdstat badge ' + (sel ? 'b-warn' : 'b-ok'); }
        else { s.className = 'rdstat'; }
      });
    }
    var pickWrap = el('div', {}, [el('p', { class: 'muted', text: 'Tick what to read from the tenant, then press Next. In the next step you tick the items to delete or change. Nothing is changed before the preview and your confirmation.' }), pickHead, pickBox]);
    var pickMini = el('div', { class: 'toolbar rdmini' });
    var selbar = el('div', { class: 'rdsel' });
    var tabs = el('div', { class: 'ptabs' }), area = el('div'), listWrap = el('div', {}, [tabs, selbar, area]);
    var nb = null;
    // two stages on the same screen, like "What to deploy": the section cards (step "What to read"), then the lists (step "Select items"); Back / Next move between them
    function showPick(v) {
      pickWrap.style.display = v ? '' : 'none'; listWrap.style.display = v ? 'none' : ''; pickMini.style.display = v ? 'none' : ''; pickMini.textContent = '';
      if (!v) { pickMini.appendChild(el('span', { class: 'muted', text: 'Read: ' + SECTIONS.filter(function (x) { return W.loaded[x[0]]; }).map(function (x) { return x[1]; }).join(', ') + ' - press Back to read more sections.' })); }
      dHead.textContent = v ? 'Choose what to read' : 'Tick the items to delete or change'; sh.idx = v ? 1 : 2; sh.drawHead(); if (nb) { updNext(); }
    }
    sh.body.appendChild(pickWrap); sh.body.appendChild(pickMini); sh.body.appendChild(listWrap); drawPvPick();
    function readTicked() {
      var secs = toRead();
      if (!secs.length) { toast(nTicked() ? 'The ticked sections are already being read.' : 'Tick at least one section to read.', true); return; }
      if (W.pick.Purview && !PV_AREAS.some(function (a) { return W.pvAreas && W.pvAreas[a[0]]; })) { toast('Tick at least one Purview area.', true); return; }
      secs.sort(function (a, b) { return (b === 'Purview') - (a === 'Purview'); });   // Purview first: it takes longest
      W.cur = secs[0];   // the tab shown is always one of the sections just read
      secs.forEach(function (k) { if (k === 'Settings') { W.loaded.Settings = 'done'; } else { load(k); } });   // the tenant-wide settings list reads itself when it is shown
      showPick(false); drawTabs(); drawArea(); updNext();
    }
    function pvAreaKey() { return PV_AREAS.filter(function (a) { return W.pvAreas && W.pvAreas[a[0]]; }).map(function (a) { return a[0]; }).join(','); }
    function picking() { return pickWrap.style.display !== 'none'; }
    // sections ticked but not read yet (already read or being read sections are not read twice)
    function toRead() { return SECTIONS.map(function (x) { return x[0]; }).filter(function (k) { return W.pick[k] && (!W.loaded[k] || W.loaded[k] === 'error' || (k === 'Purview' && W.loaded[k] === 'done' && !W.pvReading && W.pvReadAreas !== pvAreaKey())); }); }   // a failed section is read again; Purview again when other areas are ticked
    // sections that were read but are no longer ticked are dropped - their lists and ticks never reach the preview
    function prune() {
      SECTIONS.forEach(function (x) { var k = x[0]; if (W.pick[k] || !W.loaded[k]) { return; } delete W.loaded[k]; delete W.rows[k]; delete W.selBy[k]; if (W.errs) { delete W.errs[k]; } if (W.infos) { delete W.infos[k]; } if (W.tok) { W.tok[k] = (W.tok[k] || 0) + 1; } if (k === 'Purview') { W.pvReading = false; } });
      if (W.cur && !W.loaded[W.cur]) { W.cur = ''; }
    }
    nb = sh.nav(function () { if (!picking()) { showPick(true); sh.body.scrollTop = 0; return; } go('customers'); }, function () {
      if (picking()) {
        if (!nTicked()) { toast('Tick at least one section to read.', true); return; }
        prune();
        if (toRead().length) { readTicked(); } else { if (!W.cur || !W.loaded[W.cur]) { W.cur = SECTIONS.map(function (x) { return x[0]; }).filter(function (k) { return W.loaded[k]; })[0]; } showPick(false); drawTabs(); drawArea(); updNext(); }
        sh.body.scrollTop = 0; return;
      }
      var pvT = {}; splitSel().purview.forEach(function (x) { pvT[x.tenantId] = 1; }); if (Object.keys(pvT).length > 1) { toast('Purview objects are deleted for one customer at a time (this cannot be undone). Tick the Purview items of one customer.', true); return; } W.preview = null; go('preview'); }, 'Next: preview', true);
    function counter() { return (W.rows[W.cur] || []).length; }
    function updNext() {
      if (picking()) {
        var t = nTicked(), nr = toRead().length; selbar.textContent = '';
        nb.textContent = !t ? 'Next: read' : (nr ? 'Next: read ' + nr + ' section' + (nr === 1 ? '' : 's') : 'Next: show the lists'); nb.disabled = !t; nb.title = t ? '' : 'Tick at least one section first';
        return;
      }
      var n = totalSel(); nb.textContent = n ? 'Next: preview (' + n + ' selected)' : 'Next: preview'; nb.disabled = !n; nb.title = n ? '' : 'Tick at least one item in a list first';
      selbar.textContent = ''; if (!Object.keys(W.loaded).length) { return; }
      if (!n) { if (W.cur === 'Settings') { return; } selbar.appendChild(el('span', { class: 'muted', text: 'Nothing ticked yet - tick the items to delete in the lists below, then press Next: preview. Nothing is changed before the preview and your confirmation.' })); return; }
      selbar.appendChild(el('b', { text: n + ' item(s) ticked: ' }));
      SECTIONS.forEach(function (x) { var c = W.selBy[x[0]] ? W.selBy[x[0]].length : 0; if (c) { selbar.appendChild(el('span', { class: 'chip', text: x[1] + ' ' + c })); } });
    }
    function drawTabs() {
      tabs.textContent = ''; var shown = SECTIONS.filter(function (x) { return W.loaded[x[0]]; });
      tabs.style.display = shown.length ? '' : 'none';
      shown.forEach(function (x) {
        var k = x[0], st = W.loaded[k], n = W.selBy[k] ? W.selBy[k].length : 0, kids = [document.createTextNode(x[1])];
        if (st === 'loading' || (k === 'Purview' && W.pvReading)) { kids.push(el('span', { class: 'spin' })); if (k === 'Purview' && st === 'done') { kids.push(el('span', { class: 'tcnt', text: String((W.rows[k] || []).length) })); } }
        else if (st === 'error') { kids.push(el('span', { class: 'tcnt bad', text: '!' })); }
        else if (k !== 'Settings') { kids.push(el('span', { class: 'tcnt', text: String((W.rows[k] || []).length) })); }
        if (n) { kids.push(el('span', { class: 'tcnt sel', text: '✓ ' + n })); }
        var b = el('button', { class: 'ptab' + (W.cur === k ? ' on' : ''), type: 'button', title: st === 'error' ? 'Reading failed' : '' }, kids);
        b.onclick = function () { W.cur = k; drawTabs(); drawArea(); updNext(); }; tabs.appendChild(b);
      });
      refreshPick();
    }
    function drawArea() {
      area.textContent = ''; var sec = W.cur;
      if (!sec || !W.loaded[sec]) { area.appendChild(el('div', { class: 'rdempty' }, [el('b', { text: 'Nothing read yet' }), el('span', { class: 'muted', text: 'Press Back, tick one or more sections and press Next. The lists of what is in the tenant appear here.' })])); return; }
      if (sec === 'Settings') { return drawSettings(); }
      area.appendChild(el('p', { class: 'muted', text: HINT[sec] || '' }));
      if (sec === 'Purview' && W.loaded[sec] === 'done') {
        // only real status rows (DSPM for AI, Preservation Lock) are notes; the quick Microsoft Graph preview of labels is counted, never shown as a "state"
        var pvAll = W.pvStatus || [], pvPrev = pvAll.filter(function (r) { return r.preview; });
        if (W.pvReading) {
          var byK = {}; pvPrev.forEach(function (r) { byK[r.typeTitle || 'item'] = (byK[r.typeTitle || 'item'] || 0) + 1; });
          area.appendChild(el('div', { class: 'note' }, [el('span', { class: 'spin' }), document.createTextNode(' Reading Purview - each area appears as soon as it is read (a few minutes).' + (Object.keys(byK).length ? ' Already seen through Microsoft Graph (selectable once the full list arrives): ' + Object.keys(byK).map(function (k) { return byK[k] + ' x ' + k; }).join(', ') + '.' : ''))]));
        }
        pvAll.filter(function (r) { return !r.preview; }).forEach(function (r) { area.appendChild(note((r.tenant || '') + ' - ' + r.name + ': ' + (r.state || '') + (r.info ? ' - ' + r.info : ''), /DISABLED|None/.test(r.state || '') ? 'warn' : '')); });
      }
      if (W.loaded[sec] === 'done') { return drawTable(sec); }
      if (W.loaded[sec] === 'loading') { area.appendChild(el('p', { class: 'muted' }, [el('span', { class: 'spin' }), document.createTextNode(' Reading ' + ((SECTIONS.filter(function (x) { return x[0] === sec; })[0] || [0, sec])[1]) + '...')])); return; }
      if (W.loaded[sec] === 'error') {
        area.appendChild(note((W.failMsg || {})[sec] || 'Reading failed.', 'warn'));
        // Defender for Endpoint has its own Microsoft API: an admin of each customer approves ALSecuro's read app once (Microsoft consent) - offer that, then read again
        if (sec === 'Defender' && W.mdeNoConsent) { var ab = btn('Approve Defender for Endpoint access', 'primary', function () { ab.disabled = true; api('POST', 'mde/consent', { tenantIds: chosen(), mode: 'read' }).then(function (x) { if (!x || x.ok === false) { ab.disabled = false; toast((x && x.error) || 'Could not start the approval.', true); return; } toast(x.message || 'A Microsoft consent tab opens - an administrator of the customer approves it there.'); return waitJobs('Defender for Endpoint approval', 8000).then(function () { load(sec); }); }); }); area.appendChild(ab); }
        area.appendChild(btn('Try again', '', function () { load(sec); })); return;
      }
      area.appendChild(note('Not read yet - press Back, tick it and press Next.'));   // a tab is never read just by opening it
    }
    function failSec(sec, m) { W.loaded[sec] = 'error'; W.failMsg = W.failMsg || {}; W.failMsg[sec] = m; if (sec === 'Purview') { W.pvReading = false; } drawTabs(); if (W.cur === sec) { drawArea(); } }
    function load(sec) {
      // a token per section: an answer that arrives after the section was unticked, read again or the customers changed is dropped
      W.tok = W.tok || {}; var tk = W.tok[sec] = (W.tok[sec] || 0) + 1;
      function stale() { return !sh.alive() || !W.tok || W.tok[sec] !== tk || !W.pick[sec]; }
      function fail(m) { if (!stale()) { failSec(sec, m); } }
      W.loaded[sec] = 'loading'; if (sec === 'Purview') { W.pvReading = true; W.pvPartialN = 0; W.pvReadAreas = pvAreaKey(); } if (W.cur === sec) { drawArea(); } var t0 = Date.now();
      if (sec === 'Purview') {
        act('purview/list', { tenantIds: chosen(), all: true, areas: PV_AREAS.filter(function (a) { return W.pvAreas && W.pvAreas[a[0]]; }).map(function (a) { return a[0]; }) }).then(function (r) {
          if (stale()) { return; }
          if (!r || r.ok === false) { fail((r && r.error) || 'Could not start.'); return; }
          if (r.message) { sh.setStatus(r.message, 'busy'); }
          (function poll() { if (stale()) { return; } Promise.all([api('GET', 'purview/rows?tenants=' + encodeURIComponent(chosen().join(','))), api('GET', 'purview/log?kind=list&tenants=' + encodeURIComponent(chosen().join(',')))]).then(function (x) { var p = x[0] || {}, lg = ((x[1] && x[1].logs) || []); if (stale()) { return; } if (p.ok === false) { W.pvReading = false; fail('Purview could not be read: ' + (p.error || 'unknown error')); sh.setStatus(''); return; } var failedLog = lg.filter(function (l) { return l.done && l.failed; })[0]; if ((p.pending || []).length && failedLog) { W.pvReading = false; failSec(sec, 'Purview could not be read for ' + failedLog.name + ':\n' + failedLog.text.slice(-1200)); sh.setStatus(''); return; } if ((p.pending || []).length && Date.now() - t0 < 1500000) { var part = (p.rows || []); if (part.length !== (W.pvPartialN || 0) || W.loaded[sec] !== 'done') { W.pvPartialN = part.length; W.pvStatus = part.filter(function (r) { return r.readonly; }); W.rows[sec] = part.filter(function (r) { return !r.readonly; }); var wasLoaded = W.loaded[sec]; W.loaded[sec] = 'done'; drawTabs(); if (W.cur === sec) { drawArea(); } } sh.setStatus((p.progress && p.progress.length ? p.progress.join(' | ') : 'Reading Purview in the background') + ' - if a Microsoft sign-in tab opens, sign in there.', 'busy'); setTimeout(poll, 2500); } else { sh.setStatus(''); W.pvReading = false; var allRows = p.rows || []; W.pvStatus = allRows.filter(function (r) { return r.readonly; }); W.rows[sec] = allRows.filter(function (r) { return !r.readonly; }); W.errs = W.errs || {}; W.errs[sec] = p.errors || []; W.infos = W.infos || {}; W.infos[sec] = p.info || []; W.kinds = W.kinds || {}; W.kinds[sec] = p.kinds || []; W.loaded[sec] = 'done'; drawTabs(); if (W.cur === sec) { drawArea(); } } }).catch(function () { if (stale()) { return; } if (Date.now() - t0 < 1500000) { setTimeout(poll, 5000); } else { sh.setStatus(''); fail('ALSecuro lost contact with the Purview read - press Try again.'); } }); })();
        }).catch(function (e) { fail('Purview could not be read: ' + ((e && e.message) || 'no answer from ALSecuro') + ' - press Try again.'); });
        return;
      }
      if (sec === 'Defender') { W.mdeNoConsent = false; }
      act('tenant/inventory', { tenantIds: chosen(), section: sec }).then(function (r) {
        if (stale()) { return; }
        if (!r && sec === 'Defender') { W.mdeNoConsent = true; failSec(sec, 'Defender for Endpoint is not approved for reading in this customer yet. Re-authenticate on the Customers page approves it on the same Microsoft screen as the sign-in - or press the button below. Nothing was read.'); return; }
        if (!r || r.ok === false) { fail((r && r.error) || 'Could not read the tenants.'); return; }
        return wzWaitJob('Read tenant: ' + sec, t0, function (run, pr, ms) { if (W.cur === sec) { sh.setStatus((pr.text || 'Reading...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); } }).then(function (job) {
          if (stale()) { return; }
          sh.setStatus(''); if (job && job.state === 'failed') { fail('Reading failed: ' + (job.error || 'unknown error')); return; }
          return api('GET', 'tenant/policies?section=' + encodeURIComponent(sec)).then(function (p) { if (stale()) { return; } if (!p || p.ok === false) { fail('Reading failed: ' + ((p && p.error) || 'no answer from ALSecuro')); return; } W.rows[sec] = p.rows || []; W.errs = W.errs || {}; W.errs[sec] = p.errors || []; W.infos = W.infos || {}; W.infos[sec] = p.info || []; W.kinds = W.kinds || {}; W.kinds[sec] = p.kinds || []; W.loaded[sec] = 'done'; drawTabs(); if (W.cur === sec) { drawArea(); } });
        });
      }).catch(function (e) { sh.setStatus(''); fail('Reading failed: ' + ((e && e.message) || 'no answer from ALSecuro') + ' - press Try again.'); });
    }
    function drawTable(sec) {
      var rows = W.rows[sec] || [], errs = (W.errs || {})[sec] || [];
      if (errs.length) { var det = el('details', {}, [el('summary', { text: errs.length + ' kind(s) of objects could not be read (often a missing licence or role). Show details' })]); errs.forEach(function (e) { det.appendChild(el('div', { class: 'muted', text: e })); }); area.appendChild(el('div', { class: 'note warn' }, [det])); }
      if (errs.length) { var mcb = mdeConsentBox(errs, function () { load(sec); }); if (mcb) { area.appendChild(mcb); } area.appendChild(btn('Read again', 'sm', function () { load(sec); })); }
      if (!rows.length && sec === 'Purview' && W.pvReading) { return; }
      var infos = (W.infos || {})[sec] || [];
      if (!rows.length) { area.appendChild(note(errs.length ? 'Nothing else was found in this section.' : 'Nothing found in this section for the selected customers.')); if (infos.length) { area.appendChild(el('div', { class: 'muted' }, [el('div', { text: 'What was read:' })].concat(infos.map(function (x) { return el('div', { text: '- ' + x }); })))); } return; }
      var cnt = el('b', { text: String((W.selBy[sec] || []).length) });
      var kinds = ((W.kinds || {})[sec] || []).slice(); rows.forEach(function (r) { if (r.typeTitle && kinds.indexOf(r.typeTitle) < 0) { kinds.push(r.typeTitle); } });
      var tb = makeTable({ key: 'id', select: 'multi', max: 400, groupBy: kinds.length > 1 ? 'typeTitle' : '', groups: kinds.length <= 6 ? kinds : kinds.filter(function (k) { return rows.some(function (r) { return r.typeTitle === k; }); }), columns: [{ k: 'tenant', l: 'Customer' }].concat(kinds.length > 1 ? [] : [{ k: 'typeTitle', l: 'Type' }]).concat([{ k: 'name', l: 'Name' }, { k: 'info', l: 'Details' }, { k: 'source', l: 'Source', t: 'badge' }]).concat(sec === 'Purview' ? [{ k: 'state', l: 'Mode / state' }] : []).concat([{ k: 'modified', l: 'Last modified' }]).concat(chosen().length === 1 ? [{ k: 'portal', l: 'Portal', t: 'link' }] : []), empty: 'Nothing found.', onChange: function () { W.selBy[sec] = tb.selected(); cnt.textContent = String(W.selBy[sec].length); drawTabsKeep(); updNext(); } });
      tb.set(rows); if (W.selBy[sec]) { tb.setSelected(W.selBy[sec]); }
      area.appendChild(el('div', { class: 'toolbar' }, [btn('Select all ALSO templates', 'sm', function () { tb.setSelected(rows.filter(function (r) { return r.source === 'ALSO template'; }).map(function (r) { return r.id; })); W.selBy[sec] = tb.selected(); cnt.textContent = String(W.selBy[sec].length); drawTabsKeep(); updNext(); }), btn('Select none', 'sm', function () { tb.setSelected([]); W.selBy[sec] = []; cnt.textContent = '0'; drawTabsKeep(); updNext(); }), el('span', {}, [cnt, document.createTextNode(' selected in this tab')])]));
      area.appendChild(el('div', { class: 'wzscroll' }, [tb.el]));
      if (infos.length) { var rd = el('details', { class: 'muted' }, [el('summary', { text: 'What was read (compare with the admin center)' })]); infos.forEach(function (x) { rd.appendChild(el('div', { text: '- ' + x })); }); area.appendChild(rd); }
    }
    function drawTabsKeep() { var y = tabs.scrollLeft; drawTabs(); tabs.scrollLeft = y; }
    function drawSettings() {
      area.appendChild(el('p', { class: 'muted', text: 'Tenant-wide settings are changed, never deleted. Tick the settings, pick the value, then preview or apply. The old values are saved for Undo.' }));
      W.tset = W.tset || makeTSView(); area.appendChild(el('div', { class: 'wzscroll' }, [W.tset.el]));
      var out = el('div', { class: 'wzpreview' });
      function runS(dry) {
        if (sh.busy) { toast('A run is still going - wait for it to finish.', true); return; }   // a double click never sends two changes
        var ids = W.tset.selected(); if (!ids.length) { toast('Tick at least one setting.', true); return; }
        var body = { tenantIds: chosen(), dry: dry, settings: ids.map(function (i) { return { id: i, option: W.tset.choice(i) }; }) };
        // a real change is confirmed in the server's own question (customer and setting count); nothing is pre-confirmed here
        Promise.resolve(true).then(function () {
        var t0 = Date.now(); sh.busy = true;
        sh.setStatus(dry ? 'Preparing the preview...' : 'Applying...', 'busy');
        act('tsettings/apply', body).then(function (r) {
          if (!r || r.ok === false) { sh.busy = false; sh.setStatus((r && r.error) || 'Cancelled.', r && r.error ? 'warn' : ''); return; }
          return wzWaitJob(dry ? 'Tenant settings preview' : 'Apply tenant settings', t0, function (run, pr, ms) { sh.setStatus((pr.text || 'working...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); }).then(function (job) { sh.busy = false; var jbad = job && job.state === 'failed'; sh.setStatus(jbad ? (dry ? 'The preview' : 'The change') + ' reported an error: ' + (job.error || 'unknown') + ' - see the rows below.' : dry ? 'Preview finished - nothing was changed.' : 'Settings applied - see the result per setting below.', jbad ? 'warn' : 'ok'); return applyLog(job).then(function (a) { out.textContent = ''; out.appendChild(el('p', { class: 'muted', text: wzCounts(a.rows || []) })); out.appendChild(wzResultTable(a.rows || []).el); }); });
        }).catch(function (e) { sh.busy = false; if (sh.alive()) { sh.setStatus('No answer from ALSecuro (' + ((e && e.message) || 'connection lost') + ').' + (dry ? '' : ' Check the activity log before you apply again - it may have run.'), 'warn'); } });
        });
      }
      area.appendChild(el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Select all', 'sm', function () { W.tset.selectAll(); }), btn('Preview (no changes)', '', function () { runS(true); }), btn('Apply to the selected customers', 'primary', function () { runS(false); })]));
      area.appendChild(out);
      var tsv2 = W.tset; api('GET', 'tsettings?tenants=' + encodeURIComponent(chosen().join(','))).then(function (r) { if (!sh.alive() || W.tset !== tsv2) { return; } if (r && r.error) { tsv2.fail(r.error); } else { tsv2.set(r.rows || [], r.manual || []); } }).catch(function (e) { if (W.tset === tsv2) { tsv2.fail(String(e && e.message || e)); } });
    }
    showPick(!Object.keys(W.loaded || {}).length); drawTabs(); drawArea(); updNext();
  }
  function splitSel() { var all = allSelRows(); return { tenant: all.filter(function (r) { return r.section !== 'Purview'; }), purview: all.filter(function (r) { return r.section === 'Purview'; }) }; }
  function pollPurview(tids, t0, onTick) { return purviewPollResult(tids, t0, sh.alive, onTick); }

  function run(dry, done) {
    var sp = splitSel(); var rows = []; sh.busy = true; var t0 = Date.now();
    function stepTenant() {
      if (!sp.tenant.length) { return Promise.resolve(); }
      sh.setStatus(dry ? 'Preparing the preview...' : 'Deleting...', 'busy'); var body = { rowIds: sp.tenant.filter(function (r) { return dry || !W.onlyT || W.onlyT.indexOf(r.tenantId) >= 0; }).map(function (r) { return r.id; }), readyOnly: !dry && !!W.onlyT, dry: dry, writeChecked: !!W.writeChecked }; if (!dry) { body.confirmed = true; body.typed = 'DELETE'; }
      if (!body.rowIds.length) { return Promise.resolve(); }
      return act('tenant/delete', body).then(function (r) {
        if (!r || r.ok === false) { throw new Error((r && r.error) || 'Cancelled before anything was changed.'); }
        return wzWaitJob(dry ? 'Delete preview' : 'Delete policies', t0, function (run2, pr, ms) { sh.setStatus((dry ? 'Preview: ' : 'Deleting: ') + (pr.text || 'working...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); }).then(function (job) { return applyLog(job).then(function (a) { rows = rows.concat(a.rows || []); if (job && job.state === 'failed') { rows.push({ outcome: 'Failed', tenant: '', type: 'Delete', name: dry ? 'The preview ended with an error' : 'The delete run ended with an error', detail: (job.error || 'Unknown error') + (dry ? '' : ' - items listed above as Deleted were deleted; the rest was not touched.') }); } }); });
      });
    }
    function stepPurview() {
      if (!sp.purview.length || (!dry && W.skipPv)) { return Promise.resolve(); } var t1 = Date.now();   // with a pilot the tenant part runs twice, Purview (one customer) only once
      var body = { rowIds: sp.purview.map(function (r) { return r.id; }), whatIf: dry }; if (!dry) { body.confirmed = true; body.typed = 'DELETE'; }
      return act('purview/remove', body).then(function (r) {
        if (!r || r.ok === false) { throw new Error((r && r.error) || 'Cancelled before anything was changed.'); }
        if (r.message) { sh.setStatus(r.message, 'busy'); }
        var tids = Object.keys(sp.purview.reduce(function (m, x) { m[x.tenantId] = 1; return m; }, {}));
        return pollPurview(tids, t1, function (pend, prog) { sh.setStatus(pvRunText(pend, prog, t1), 'busy'); }).then(function (rs) { rows = rows.concat(rs); });
      });
    }
    return stepTenant().then(stepPurview).then(function () { sh.busy = false; done(rows); }).catch(function (e) { sh.busy = false; sh.setStatus(e.message || 'Stopped.', 'warn'); go(dry ? 'choose' : 'preview'); });
  }
  function dPreview() {
    var sp = splitSel(); var n = sp.tenant.length + sp.purview.length;
    sh.body.appendChild(el('h4', { text: 'Preview - nothing is deleted yet' })); sh.body.appendChild(note(n + ' item(s) selected' + (sp.purview.length ? ' (' + sp.purview.length + ' of them in Purview, which takes longer and runs in the background)' : '') + '. A copy is saved before each deletion so Undo can restore it where Microsoft allows it (deleted users and groups come back from the Entra recycle bin within 30 days; Purview objects cannot be restored).'));
    var bgx = sp.tenant.filter(function (r) { return r.source === 'Break-glass'; });   // the server marks them with the configured account prefix and group name
    var aux = sp.tenant.filter(function (r) { return r.type === 'AdministrativeUnit'; });
    if (aux.length) { sh.body.appendChild(note('Administrative units: ' + aux.map(function (r) { return r.name; }).join(', ') + ' are deleted first, before the accounts and groups in them. Deleting a restricted management unit removes its protection from every member, and role assignments scoped to the unit are lost (Undo recreates the unit and its members, not those role assignments).', 'warn')); }
    else if (sp.tenant.some(function (r) { return r.type === 'User' || r.type === 'Group'; })) { sh.body.appendChild(el('p', { class: 'muted', text: 'An account or group in a restricted management administrative unit is taken out of that unit first, then deleted. Undo puts it back.' })); }
    if (bgx.length) { sh.body.appendChild(note('Break-glass: ' + bgx.map(function (r) { return r.name; }).join(', ') + ' - your emergency accounts or their group. Without them a Conditional Access mistake can lock every administrator out. Untick them unless you replace them first.', 'warn')); }
    var msd = sp.tenant.concat(sp.purview).filter(function (r) { return r.source === 'Microsoft default'; });
    if (msd.length) { sh.body.appendChild(note(msd.length + ' selected item(s) are Microsoft default policies (' + msd.slice(0, 4).map(function (r) { return r.name; }).join(', ') + (msd.length > 4 ? ', ...' : '') + '). Deleting them can switch off built-in protection, and Undo cannot recreate them. Untick them unless you are sure.', 'warn')); }
    var pv = el('div', { class: 'wzpreview' }); sh.body.appendChild(pv);
    var sig = sp.tenant.concat(sp.purview).map(function (r) { return r.id; }).sort().join(','); if (W.previewSig !== sig) { W.preview = null; }
    if (W.preview) { pv.appendChild(el('p', { class: 'muted', text: 'This would happen: ' + wzCounts(W.preview).replace(/would change/g, 'would be deleted or changed') + '.' })); pv.appendChild(wzResultTable(W.preview).el); }
    var nb = sh.nav(function () { go('choose'); }, function () { typedConfirm('DELETE', 'Delete ' + n + ' item(s)?', 'This deletes ' + n + ' item(s) from the customer tenant(s). A copy is saved so Undo can restore them where Microsoft allows it.' + (sp.purview.length ? ' The ' + sp.purview.length + ' Purview item(s) cannot be restored.' : '') + (bgx.length ? ' This includes the break-glass accounts or group.' : '') + (aux.length ? ' This includes ' + aux.length + ' administrative unit(s).' : '') + (sp.tenant.some(function (r) { return r.type === 'User' || r.type === 'Group'; }) ? ' This includes users and/or groups.' : '')).then(function (v) { if (v) { go('delete'); } }); }, 'Delete now');
    nb.className = 'btn danger';
    var startPv = function () { sh.foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel') { b.disabled = true; } }); W.previewSig = sig; run(true, function (rows) { W.preview = rows; draw(); sh.setStatus('Preview finished - nothing was deleted.', 'ok'); }); };
    sh.foot.insertBefore(btn('Preview again', '', startPv), nb);
    if (!W.preview) { nb.disabled = true; nb.title = 'Available when the preview has finished'; if (n) { startPv(); } }   // the preview starts by itself; deleting stays locked until it has finished
  }
  function dDelete() {
    sh.body.appendChild(el('h4', { text: 'Deleting' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Keep this window open. If Microsoft asks for a sign-in, approve it in the browser tab that opens.' }));
    var bar = el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill' })]); sh.body.appendChild(bar); bar.firstChild.style.width = '10%'; sh.nav(null, null);
    var sp = splitSel(); var types = {}; sp.tenant.forEach(function (r) { types[r.type] = 1; if (r.type === 'Group' && /role-assignable/.test(r.info || '')) { types.RoleAssignableGroup = 1; } });
    W.onlyT = null; W.skipPv = false; W.many = null; W.manyCancel = false;
    var manyIds = Object.keys(sp.tenant.reduce(function (m, x) { if (x.tenantId) { m[x.tenantId] = 1; } return m; }, {}));
    var pre = manyIds.length > 1 ? manyGate(manyIds, Object.keys(types), 'Delete', { noPilot: !!W.retryNoPilot }).then(function (g) { if (sh.closed) { return false; } if (!g) { W.manyCancel = true; return false; } W.many = g; W.writeChecked = true; return true; }) : Object.keys(types).length ? api('GET', 'writeneed?tenants=' + encodeURIComponent(Object.keys(sp.tenant.reduce(function (m, x) { if (x.tenantId) { m[x.tenantId] = 1; } return m; }, {})).join(',')) + '&types=' + encodeURIComponent(Object.keys(types).join(','))).then(function (r) {
      if (r && r.needsWrite) { sh.setStatus('Sign in once to allow the deletion...', 'busy'); sh.signingIn = true; return ensureWrite(r.tenantIds, r.scopes).then(function (ok) { sh.signingIn = false; W.writeChecked = ok && !sh.closed; return ok && !sh.closed; }); }
      W.writeChecked = true; return true; }) : Promise.resolve(true);
    pre.then(function (ok) {
      if (sh.closed) { return; }
      if (!ok) { var wasCancel = W.manyCancel; W.manyCancel = false; go('preview'); sh.setStatus(wasCancel ? 'Cancelled before anything was deleted.' : writeFailText().replace('nothing was changed', 'nothing was deleted'), wasCancel ? '' : 'warn'); return; }
      if (W.many) {
        var g = W.many; W.many = null;
        manyRun(g, function (t) { return new Promise(function (res) { W.onlyT = t; run(false, function (rows) { W.skipPv = true; res({ job: null, rows: rows }); }); }); }, 'The deletion').then(function (x) { W.onlyT = null; W.skipPv = false; W.manyRan = !x.pilotOnly; W.result = { rows: x.rows }; go('result'); });
        return;
      }
      run(false, function (rows) { W.result = { rows: rows }; go('result'); });
    }).catch(function (e) { sh.busy = false; sh.signingIn = false; if (sh.closed) { return; } go('preview'); sh.setStatus('Nothing was deleted: the sign-in check got no answer from ALSecuro (' + ((e && e.message) || 'connection lost') + '). Try again.', 'warn'); });
  }
  function dResult() {
    var r = W.result || { rows: [] }; var failed = r.rows.filter(function (x) { return x.outcome === 'Failed'; }).length, del = r.rows.filter(function (x) { return x.outcome === 'Deleted'; }).length;
    sh.body.appendChild(el('h4', { text: wzDoneTitle(r.rows, r.job) })); sh.body.appendChild(note(del + ' deleted' + (failed ? ', ' + failed + ' failed' : '') + (wzProblem(r.rows, r.job).any ? ', ' + wzProblem(r.rows, r.job).text : '') + '.' + (wzCounts(r.rows) === del + ' deleted' ? '' : '  (' + wzCounts(r.rows) + ')'), failed || wzProblem(r.rows, r.job).any ? 'warn' : 'ok'));
    if (r.job && r.job.state === 'failed') { sh.body.appendChild(note('The job reported an error: ' + r.job.error, 'warn')); }
    runRemember('delete', r.rows);
    var rb = runRetryBar(r.rows, 'Delete', function (ids) { W.cust = {}; ids.forEach(function (i) { W.cust[i] = true; }); W.rows = {}; W.loaded = {}; W.selBy = {}; W.tok = {}; W.errs = {}; W.infos = {}; W.preview = null; W.cur = ''; W.retryNoPilot = !!W.manyRan; go('choose'); }); if (rb) { sh.body.appendChild(rb); }
    sh.body.appendChild(wzResultTable(r.rows).el); sh.body.appendChild(el('p', { class: 'muted', text: 'Changed your mind? Undo / Delete > Undo restores users and Microsoft 365 groups and recreates policies from the saved copy (without assignments; Conditional Access policies come back switched OFF). Devices, apps and Purview objects cannot be restored.' }));
    sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none'; sh.setStatus('');
  }
  draw();
}


/* ---------- Clone and backup: golden tenant, compare and apply, backup, restore - Next / Back windows ---------- */
function wzRun(sh, prefix, label, path, body, done, back) {
  sh.busy = true; var t0 = Date.now(); sh.setStatus(label + '...', 'busy');
  sh.foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel') { b.disabled = true; } });
  return act(path, body).then(function (r) {
    if (!r || r.ok === false) { sh.busy = false; sh.setStatus((r && r.error) || 'Cancelled before anything was changed.', r && r.error ? 'warn' : ''); back(); return; }
    return wzWaitJob(prefix, t0, function (run, pr, ms) { sh.setStatus(label + ': ' + (pr.text || 'working...') + '  (' + Math.round(ms / 1000) + ' s)', 'busy'); }, function () { return sh.alive(); }).then(function (job) { sh.busy = false; if (job && job.gone) { return; } done(job); });   // window closed: stop polling - the job itself goes on and is in the activity log
  }).catch(function (e) {
    // no answer from ALSecuro (stopped, restarted, connection lost): never leave the window locked - the activity log shows what the job did
    sh.busy = false; if (!sh.alive()) { return; }
    sh.setStatus(label + ': no answer from ALSecuro (' + ((e && e.message) || 'connection lost') + '). Check the activity log before you try again - the job may still have run.', 'warn'); back();
  });
}
function wzSinglePicker(sh, W, title, text, next) {
  sh.body.appendChild(el('h4', { text: title })); sh.body.appendChild(el('p', { class: 'muted', text: text }));
  var q = el('input', { type: 'text', placeholder: 'Search customers...', style: 'width:100%;margin:6px 0' }); sh.body.appendChild(q);
  var list = el('div', { class: 'pickerlist' }), rows = customerRows(), items = [];
  if (!W.tenant) { var pre = selIds(); if (pre.length === 1) { W.tenant = pre[0]; } }
  rows.forEach(function (c) {
    var rb = el('input', { type: 'radio', name: 'wzone' }); rb.checked = W.tenant === c.tenantId; rb.onchange = function () { W.tenant = c.tenantId; nb.disabled = false; };
    var row = el('label', { class: 'pickrow' }, [rb, el('span', { text: c.name }), el('span', { class: 'muted', text: '  ' + (c.domain || '') }), el('span', { class: 'badge', text: c.session || '' })]); list.appendChild(row); items.push({ c: c, row: row });
  });
  if (!rows.length) { list.appendChild(el('p', { class: 'muted', text: 'No customers yet - add them on the Customers page first.' })); }
  q.oninput = function () { var t = q.value.toLowerCase(); items.forEach(function (x) { x.row.style.display = (x.c.name + ' ' + (x.c.domain || '')).toLowerCase().indexOf(t) >= 0 ? '' : 'none'; }); };
  sh.body.appendChild(list); var nb = sh.nav(null, next, 'Next', !W.tenant);
}
function wzCustName(id) { return (customerRows().filter(function (c) { return c.tenantId === id; })[0] || {}).name || ''; }
function wzFolderBrowser(start) {
  return new Promise(function (resolve) {
    var ov = el('div', { class: 'modal' }), box = el('div', { class: 'modalbox wide' }); ov.appendChild(box); box.appendChild(el('h3', { text: 'Choose a folder' }));
    var cur = el('code', { text: '' }), list = el('div', { class: 'pickerlist' }), path = '';
    box.appendChild(el('p', {}, [document.createTextNode('Current folder: '), cur])); box.appendChild(list);
    var useb = btn('Use this folder', 'primary', function () { ov.remove(); resolve(path); });
    box.appendChild(el('div', { class: 'mactions' }, [btn('Cancel', 'ghost', function () { ov.remove(); resolve(null); }), useb]));
    function load(p) {
      api('GET', 'fs/dirs?path=' + encodeURIComponent(p || '')).then(function (r) {
        if (!r || r.ok === false) { toast((r && r.error) || 'Cannot open that folder.', true); return; }
        path = r.path || ''; cur.textContent = path || '(drives)'; list.textContent = ''; useb.disabled = !path;
        if (path) { list.appendChild(el('div', { class: 'pickrow', style: 'cursor:pointer', onclick: function () { load(r.parent || ''); } }, [el('span', { text: '⬆  Up' })])); }
        (r.dirs || []).forEach(function (d) { list.appendChild(el('div', { class: 'pickrow', style: 'cursor:pointer', onclick: function () { load(d.path); } }, [el('span', { text: '📁  ' + d.name })])); });
        if (!(r.dirs || []).length) { list.appendChild(el('p', { class: 'muted', text: 'No sub-folders here.' })); }
      });
    }
    document.body.appendChild(ov); load(start || '');
  });
}
function wzLocationStep(sh, W, next) {
  sh.body.appendChild(el('h4', { text: 'Where should the backups be stored?' }));
  sh.body.appendChild(note('A backup is an exact copy of a customer’s configuration (policies and settings) and can contain sensitive information. Store it only in a TRUSTED, access-controlled location - ideally an encrypted drive or share that only your team can reach.', 'warn'));
  var inp = el('input', { type: 'text', placeholder: 'Default: ALSecuro data folder on this PC', style: 'width:100%' }), trust = check('I confirm this is a trusted, access-controlled (preferably encrypted) location.', false);
  var info = el('p', { class: 'muted', text: 'Loading...' });
  sh.body.appendChild(info); sh.body.appendChild(inp);
  sh.body.appendChild(el('div', { class: 'toolbar' }, [btn('Browse...', '', function () { wzFolderBrowser(inp.value.trim()).then(function (p) { if (p) { inp.value = p; upd(); } }); }), btn('Use the default location', '', function () { inp.value = ''; upd(); })]));
  sh.body.appendChild(trust.el);
  var nb = sh.nav(null, function () {
    var d = inp.value.trim();
    if (d === (W.dir || '')) { next(); return; }
    sh.setStatus('Checking the folder...', 'busy'); nb.disabled = true;
    api('POST', 'backup/location', { dir: d, trusted: trust.input.checked }).then(function (r) { nb.disabled = false; if (!r || r.ok === false) { sh.setStatus((r && r.error) || 'Could not use that folder.', 'warn'); return; } W.dir = r.dir || ''; sh.setStatus('Backup location saved.', 'ok'); next(); }).catch(function (e) { nb.disabled = false; if (sh.alive()) { sh.setStatus('The backup location could not be saved: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Try again.', 'warn'); } });
  }, 'Next', false);
  function upd() { var d = inp.value.trim(); trust.el.style.display = d && d !== (W.dir || '') ? '' : 'none'; nb.disabled = !!(d && d !== (W.dir || '') && !trust.input.checked); }
  trust.input.onchange = upd; inp.oninput = upd;
  api('GET', 'backup/location').then(function (r) {
    if (!sh.alive()) { return; } r = r || {}; W.dir = r.dir || ''; inp.value = W.dir;
    info.textContent = W.dir ? 'Current location: ' + W.dir + '  (one sub-folder per customer). Keep it, or choose another one.' : 'Current location: the ALSecuro data folder on this PC (' + r.effective + '\\<customer>\\backups). Choose a trusted location below, or keep this one.';
    upd();
  }).catch(function (e) { if (sh.alive()) { info.textContent = 'The current backup location could not be read (' + ((e && e.message) || 'no answer from ALSecuro') + '). Choose a folder below.'; upd(); } });
}

/* ----- golden tenant snapshot ----- */
function openGoldenWizard() {
  var W = { tenant: '', name: '', types: {}, typeList: [], result: null }, cur = 'customer';
  var sh = wzShell('Create a golden tenant snapshot'); var STEPS = [['customer', 'Customer'], ['what', 'What to copy'], ['create', 'Create'], ['result', 'Result']];
  function go(n) { cur = n; draw(); }
  function draw() { sh.steps = STEPS; sh.idx = STEPS.map(function (x) { return x[0]; }).indexOf(cur); sh.drawHead(); sh.body.textContent = ''; ({ customer: dCust, what: dWhat, create: dCreate, result: dResult })[cur](); }
  function dCust() { wzSinglePicker(sh, W, 'Which customer is the golden (well configured) tenant?', 'The snapshot is read-only: nothing is changed in that tenant. The portable copy can later be compared with and applied to other customers.', function () { W.name = 'Golden - ' + wzCustName(W.tenant); go('what'); }); }
  function dWhat() {
    sh.body.appendChild(el('h4', { text: 'Name and areas' }));
    var nm = el('input', { type: 'text', value: W.name, style: 'width:100%' }); nm.oninput = function () { W.name = nm.value; upd(); }; sh.body.appendChild(nm);
    var box = el('div', { class: 'checks' }); sh.body.appendChild(box);
    function build() {
      // grouped like the portals (tenant-wide settings, Conditional Access, Intune), with select all / none per group
      var groups = {}, order = []; W.typeList.forEach(function (t) { var g = t.group || 'Other'; if (!groups[g]) { groups[g] = []; order.push(g); } groups[g].push(t); });
      var rank = ['Tenant-wide settings', 'Conditional Access', 'Intune policies', 'Exchange Online', 'Defender for Office 365', 'Purview (compliance)', 'Defender for Endpoint']; order.sort(function (a, b) { return (rank.indexOf(a) + 99) % 99 - (rank.indexOf(b) + 99) % 99; });
      order.forEach(function (g) {
        var boxes = [], head = el('div', { class: 'toolbar', style: 'flex-basis:100%;width:100%;margin-top:10px' }, [el('b', { text: g + ' ' }), btn('All', 'sm', function () { boxes.forEach(function (c) { c.input.checked = true; c.input.onchange(); }); }), btn('None', 'sm', function () { boxes.forEach(function (c) { c.input.checked = false; c.input.onchange(); }); })]);
        box.appendChild(head);
        groups[g].forEach(function (t) { if (!(t.id in W.types)) { W.types[t.id] = true; } var c = check(t.title, W.types[t.id]); c.input.onchange = function () { W.types[t.id] = c.input.checked; upd(); }; boxes.push(c); box.appendChild(c.el); });
      });
      upd();
    }
    var nb = sh.nav(function () { go('customer'); }, function () { go('create'); }, 'Next: create', true);
    function upd() { nb.disabled = !W.name.trim() || !Object.keys(W.types).some(function (k) { return W.types[k]; }); }
    if (W.typeList.length) { build(); } else { api('GET', 'golden').then(function (r) { W.typeList = (r || {}).types || []; if (sh.alive()) { build(); } }).catch(function (e) { if (sh.alive()) { sh.setStatus('The list of areas could not be loaded: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Go Back and Next to try again.', 'warn'); } }); }
  }
  function dCreate() {
    sh.body.appendChild(el('h4', { text: 'Creating the snapshot' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Reading ' + wzCustName(W.tenant) + ' (read-only). If Microsoft asks for a sign-in or permission, approve it in the browser window that opens.' })); sh.nav(null, null);
    wzRun(sh, 'Snapshot golden tenant', 'Snapshot', 'golden/create', { tenantIds: [W.tenant], name: W.name.trim(), types: Object.keys(W.types).filter(function (k) { return W.types[k]; }) }, function (job) { W.result = job; applyLog(job).then(function (a) { W.resultRows = a.rows || []; go('result'); }); }, function () { go('what'); });
  }
  function dResult() {
    var j = W.result, bad = j && j.state === 'failed';
    sh.body.appendChild(el('h4', { text: bad ? 'The snapshot failed' : 'Golden snapshot saved' }));
    var part = (W.resultRows || []).filter(function (x) { return x.outcome === 'Partial'; })[0];
    sh.body.appendChild(note(bad ? (j.error || 'Unknown error') : '"' + W.name + '" is now available. Next: compare other customers with it and apply what is missing.', bad ? 'warn' : 'ok'));
    if (part) { sh.body.appendChild(note('Some areas could not be read and are not in the snapshot: ' + part.detail, 'warn')); }
    var nb = sh.nav(null, function () { sh.close(); setTimeout(function () { openCompareWizard('golden'); }, 50); }, 'Compare customers with it...'); sh.foot.firstChild.textContent = 'Close'; sh.setStatus('');
    if (bad) { nb.style.display = 'none'; }
  }
  draw();
}

/* ----- compare with golden (apply) / compare with backup (restore) ----- */
function openCompareWizard(mode) {
  var restore = mode === 'backup', W = { cust: {}, tenant: '', golden: '', goldenName: '', backup: '', rows: [], sel: [], skipGroups: false, preview: null, result: null }, cur = restore ? 'customer' : 'golden';
  var sh = wzShell(restore ? 'Restore a customer from a backup' : 'Compare customers with the golden tenant and apply');
  var STEPS = restore ? [['customer', 'Customer'], ['backup', 'Backup'], ['compare', 'Compare'], ['review', 'Review'], ['apply', restore ? 'Restore' : 'Apply'], ['result', 'Result']] : [['golden', 'Golden'], ['customers', 'Customers'], ['compare', 'Compare'], ['review', 'Review'], ['apply', 'Apply'], ['result', 'Result']];
  var verb = restore ? 'Restore' : 'Apply';
  if (!restore) { selIds().forEach(function (i) { W.cust[i] = true; }); }
  function chosen() { return restore ? [W.tenant] : Object.keys(W.cust).filter(function (k) { return W.cust[k]; }); }
  function go(n) { cur = n; draw(); }
  function draw() { sh.steps = STEPS; sh.idx = STEPS.map(function (x) { return x[0]; }).indexOf(cur); sh.drawHead(); sh.body.textContent = ''; ({ golden: dGolden, customers: dCusts, customer: dCust, backup: dBackup, compare: dCompare, review: dReview, apply: dApply, result: dResult })[cur](); }
  function dGolden() {
    sh.body.appendChild(el('h4', { text: 'Which golden configuration?' }));
    var nb; W.items = W.items || [];
    var tb = makeTable({ key: 'id', select: 'single', max: 320, columns: [{ k: 'name', l: 'Golden configuration' }, { k: 'source', l: 'Source tenant' }, { k: 'created', l: 'Created' }, { k: 'resources', l: 'Resources', num: true }], empty: 'No golden configuration yet. Close this window and create one first.', onChange: function (ids) { if (nb) { nb.disabled = !ids.length; } } });
    sh.body.appendChild(el('div', { class: 'wzscroll' }, [tb.el])); nb = sh.nav(null, function () { var g = tb.selected()[0]; W.golden = g; W.goldenName = (W.items.filter(function (x) { return x.id === g; })[0] || {}).name || g; go('customers'); }, 'Next', true);
    api('GET', 'golden').then(function (r) { if (!sh.alive()) { return; } W.items = (r || {}).items || []; tb.set(W.items); if (W.golden) { tb.setSelected([W.golden]); nb.disabled = false; } }).catch(function (e) { if (sh.alive()) { sh.setStatus('The golden snapshots could not be loaded: ' + ((e && e.message) || 'no answer from ALSecuro') + '.', 'warn'); } });
  }
  function dCusts() { wzCustomerStep(sh, W, function () { go('compare'); }); var back = btn('Back', '', function () { go('golden'); }); sh.foot.insertBefore(back, sh.foot.lastChild); }
  function dCust() { wzSinglePicker(sh, W, 'Which customer should be restored?', 'Only this customer is touched. You choose the backup next, and see every difference before anything is changed.', function () { go('backup'); }); }
  function dBackup() {
    sh.body.appendChild(el('h4', { text: 'Which backup of ' + wzCustName(W.tenant) + '?' }));
    var BKCHK = { ok: ['Verified', 'badge b-ok', 'The file is exactly as ALSecuro saved it (checksum matches).'], unverified: ['Not verified', 'badge', 'Saved by an older ALSecuro version without a checksum - it can be used, but it cannot be proven unchanged.'], changed: ['Changed', 'badge b-bad', 'The file was changed after it was saved - ALSecuro will not restore from it.'], damaged: ['Damaged', 'badge b-bad', 'The file cannot be read - ALSecuro will not restore from it.'] };
    var usable = function (b) { return b && b.integrity !== 'changed' && b.integrity !== 'damaged'; }, byId = {};
    var nb; var tb = makeTable({ key: 'id', select: 'single', max: 320, onChange: function (ids) { var b = byId[ids[0]]; if (nb) { nb.disabled = !usable(b); } if (b && !usable(b)) { sh.setStatus(BKCHK[b.integrity][2] + ' Choose another backup.', 'warn'); } else { sh.setStatus('', ''); } }, columns: [{ k: 'created', l: 'Backup taken' }, { k: 'integrity', l: 'Check', render: function (td, r) { var c = BKCHK[r.integrity]; if (c) { td.appendChild(el('span', { class: c[1], text: c[0], title: c[2] })); } else { td.appendChild(el('span', { class: 'muted', text: 'not available' })); } } }, { k: 'resources', l: 'Resources', num: true }, { k: 'sizeKB', l: 'Size KB', num: true }, { k: 'where', l: 'Stored in' }, { k: 'types', l: 'Areas' }], empty: 'No backup exists for this customer yet. Close this window and make one first (Back up customers).' });
    sh.body.appendChild(el('p', { class: 'muted', text: 'A backup holds the configuration (policies and settings) only - not mailbox, SharePoint, OneDrive or Teams content.' }));
    sh.body.appendChild(el('div', { class: 'wzscroll' }, [tb.el])); nb = sh.nav(function () { go('customer'); }, function () { var b = byId[tb.selected()[0]]; if (!usable(b)) { return; } W.backup = b.id; go('compare'); }, 'Next: compare', true);
    api('GET', 'backups?tenant=' + encodeURIComponent(W.tenant)).then(function (r) { if (!sh.alive()) { return; } var b = r.backups || []; b.forEach(function (x) { byId[x.id] = x; }); tb.set(b); var first = (byId[W.backup] && usable(byId[W.backup])) ? W.backup : (b.filter(usable)[0] || {}).id; if (first) { tb.setSelected([first]); nb.disabled = false; } }).catch(function (e) { if (sh.alive()) { sh.setStatus('The backups could not be loaded: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Go Back and Next to try again.', 'warn'); } });
  }
  function dCompare() {
    W.sel = []; W.preview = null; W.bgMapAll = null; W.bgMiss = null; W.bgTok = (W.bgTok || 0) + 1; W.bgWait = false;   // a new comparison: nothing from an earlier one (other customers) may stay ticked
    sh.body.appendChild(el('h4', { text: 'Comparing' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Reading ' + chosen().length + ' customer(s) (read-only) and comparing with ' + (restore ? 'the backup' : '"' + W.goldenName + '"') + '. Microsoft may ask for a read permission the first time.' })); sh.nav(null, null);
    var body = restore ? { tenantIds: [W.tenant], file: W.backup } : { tenantIds: chosen(), golden: W.golden };
    wzRun(sh, restore ? 'Compare backup with live' : 'Compare with golden', 'Comparing', restore ? 'backup/compare' : 'clone/compare', body, function (job) {
      api('GET', 'clone').then(function (r) { r = r || {}; W.rows = r.rows || []; W.cmpErrs = r.errors || []; W.run = r.run || ''; W.job = job; go('review'); }).catch(function (e) { sh.busy = false; if (sh.alive()) { go(restore ? 'backup' : 'customers'); sh.setStatus('The comparison result could not be read: ' + ((e && e.message) || 'no answer from ALSecuro') + '. Compare again.', 'warn'); } });
    }, function () { go(restore ? 'backup' : 'customers'); });
  }
  function dReview() {
    var diff = W.rows.filter(function (r) { return r.state === 'Missing' || r.state === 'Drifted'; }); if (!W.preview) { sh.setStatus(''); }
    sh.body.appendChild(el('h4', { text: 'Differences found' }));
    if (W.job && W.job.state === 'failed') { sh.body.appendChild(note('The comparison reported an error: ' + W.job.error, 'warn')); }
    (W.cmpErrs || []).forEach(function (e) { sh.body.appendChild(note(e.tenant + ': ' + e.error, 'warn')); });
    if (restore) { sh.body.appendChild(note('A restore puts every ticked item back exactly as it was in the backup: changed settings get their saved values, deleted policies are created again (Conditional Access policies in the state they had - on, off or report-only; Intune policies without assignments). Nothing is deleted and a restore point is saved for Undo.', 'info')); }
    var cnt = {}; W.rows.forEach(function (r) { cnt[r.state] = (cnt[r.state] || 0) + 1; });
    sh.body.appendChild(el('p', { class: 'muted', text: Object.keys(cnt).map(function (k) { return cnt[k] + ' ' + k.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase(); }).join(', ') + '.  Tick what should be ' + (restore ? 'restored' : 'applied') + ' (Missing = not in the customer; Drifted = different). Nothing is deleted.' + (restore ? '' : ' New Conditional Access policies are created in report-only mode and Intune policies unassigned.') }));
    var nb, pvBox = el('div'); var tb = makeTable({ key: 'id', select: 'multi', max: 380, onChange: function (ids) { if (nb) { nb.disabled = !ids.length || !!W.bgWait; } if (W.preview) { W.preview = null; pvBox.textContent = ''; sh.setStatus('The selection changed - press Preview again to see what it does.', ''); } }, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'state', l: 'State', t: 'badge' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Resource' }, { k: 'risk', l: 'Risk' }, { k: 'detail', l: 'Detail' }], empty: 'No differences - the customer already matches.' });
    tb.set(W.rows);
    // ticked at first: what can be applied and is not high risk (security defaults, cross-tenant defaults ...) - those are ticked by hand
    var canApply = {}; diff.forEach(function (r) { canApply[r.id] = 1; });
    var hiN = diff.filter(function (r) { return r.risk === 'High'; }).length;
    tb.setSelected(W.sel.length ? W.sel.filter(function (i) { return canApply[i]; }) : diff.filter(function (r) { return r.risk !== 'High'; }).map(function (r) { return r.id; }));
    if (hiN && !W.sel.length) { sh.body.appendChild(note(hiN + ' high-risk change(s) are listed but not ticked (Risk = High). Tick them yourself if they should be ' + (restore ? 'restored' : 'applied') + '.', 'warn')); }
    sh.body.appendChild(el('div', { class: 'wzscroll' }, [tb.el]));
    var caT = {}; W.rows.forEach(function (r) { if (r.type === 'ConditionalAccessPolicy' && r.tenantId) { caT[r.tenantId] = r.tenant || r.tenantId; } }); var caTen = Object.keys(caT).map(function (id) { return { id: id, name: caT[id] }; });
    if (!restore && Object.keys(caT).length) {
      // golden copy: the customer's own break-glass group (ALSO-CA-BreakGlass-Exclude) is excluded from every new Conditional Access policy, as in a deployment
      if (W.bgUse === undefined) { W.bgUse = true; } var bgc = check('Exclude the break-glass group "ALSO-CA-BreakGlass-Exclude" of each customer from new Conditional Access policies (recommended)', W.bgUse); var bgNote = el('div', { class: 'muted' });
      bgc.input.onchange = function () { W.bgUse = bgc.input.checked; }; sh.body.appendChild(bgc.el); sh.body.appendChild(bgNote);
      // or the group(s) the customer already has, chosen per customer
      var owc = check('Use the break-glass group(s) the customer already has instead - I choose them per customer', !!W.bgOwnUse), owBox = el('div');
      var drawOw = function () { owBox.textContent = ''; bgc.input.disabled = !!W.bgOwnUse; if (W.bgOwnUse) { owBox.appendChild(bgOwnPicker(sh, W, caTen, function () { W.preview = null; pvBox.textContent = ''; })); } };
      owc.input.onchange = function () { W.bgOwnUse = owc.input.checked; W.preview = null; pvBox.textContent = ''; drawOw(); }; sh.body.appendChild(owc.el); sh.body.appendChild(owBox); drawOw();
      if (!W.bgMapAll && !W.bgWait) {
        bgNote.textContent = 'Checking the customers...'; var bgTk = W.bgTok = (W.bgTok || 0) + 1; W.bgWait = true;   // Next / Preview wait for this check, so no policy goes out without its exclusion
        bgState(Object.keys(caT)).then(function (r) { if (W.bgTok !== bgTk) { return; } W.bgWait = false; W.bgMapAll = (r.rows || []).filter(function (x) { return x.groupId; }).map(function (x) { return { tenantId: x.tenantId, groupId: x.groupId }; }); W.bgMiss = (r.rows || []).filter(function (x) { return !x.groupId; }).map(function (x) { return x.tenant; }); if (sh.alive() && cur === 'review') { bgNote.textContent = W.bgMiss.length ? 'No break-glass group in: ' + W.bgMiss.join(', ') + ' - create it first under Deployment > Break-glass accounts, or the new policies there exclude nobody.' : ''; if (nb) { nb.disabled = !tb.selected().length; } } })
          .catch(function (e) { if (W.bgTok !== bgTk) { return; } W.bgWait = false; W.bgMapAll = null; if (sh.alive() && cur === 'review') { bgNote.textContent = 'The break-glass groups could not be checked (' + ((e && e.message) || 'no answer') + ') - go Back and Next to check again, or untick the exclusion.'; if (nb) { nb.disabled = !tb.selected().length; } } });
      }
      else if (W.bgWait) { bgNote.textContent = 'Checking the customers...'; }
      else { bgNote.textContent = (W.bgMiss || []).length ? 'No break-glass group in: ' + W.bgMiss.join(', ') + ' - create it first under Deployment > Break-glass accounts, or the new policies there exclude nobody.' : ''; }
    }
    if (restore && W.rows.some(function (r) { return ['IntuneCompliancePolicy', 'IntuneSettingsCatalog', 'IntuneDeviceConfiguration', 'IntuneGroupPolicy'].indexOf(r.type) >= 0; })) {
      // the backup also holds who each Intune policy was assigned to - put back only when asked
      var asc = check('Also restore assignments (who the Intune policies are assigned to, as saved in the backup)', !!W.assign); asc.input.onchange = function () { W.assign = asc.input.checked; W.preview = null; pvBox.textContent = ''; };
      sh.body.appendChild(asc.el); sh.body.appendChild(el('div', { class: 'muted', text: 'Applies to compliance policies, settings catalog, device configuration profiles and administrative templates. Groups and filters that no longer exist are left out and named in the result. Undo puts the earlier assignments back.' }));
    }
    function bgBusy() {
      if (!restore && W.bgOwnUse) { var miss = bgOwnMissing(W, caTen); if (miss.length && !W.bgOwnSkip) { toast('Choose the break-glass group for: ' + miss.join(', ') + ' - or tick that these customers get no exclusion.', true); return true; } return false; }
      if (!restore && W.bgUse && W.bgWait) { toast('Still checking the break-glass groups of the customers - a moment.', true); return true; } return false;
    }
    W.bgSend = function () { return restore ? [] : W.bgOwnUse ? bgOwnMap(W, caTen) : W.bgUse ? (W.bgMapAll || []) : []; };
    nb = sh.nav(function () { go(restore ? 'backup' : 'customers'); }, function () { if (bgBusy()) { return; } W.sel = tb.selected().filter(function (i) { return canApply[i]; }); if (!W.sel.length) { toast('None of the ticked rows can be applied (only Missing and Drifted rows can).', true); return; } go('apply'); }, 'Next: ' + verb.toLowerCase(), !diff.length || (!restore && !!W.bgWait));
    sh.foot.insertBefore(btn('Preview (no changes)', '', function () {
      if (bgBusy()) { return; }
      W.sel = tb.selected().filter(function (i) { return canApply[i]; }); if (!W.sel.length) { toast('Tick at least one Missing or Drifted row.', true); return; }
      wzRun(sh, 'Dry run', 'Preview', 'clone/apply', { rowIds: W.sel, run: W.run, dry: true, bg: '', bgMap: W.bgSend ? W.bgSend() : [], skipGroups: false, assign: restore && !!W.assign }, function (job) { applyLog(job).then(function (a) { W.preview = a.rows || []; go('review'); sh.setStatus('Preview finished - nothing was changed: ' + wzCounts(W.preview) + '.', 'ok'); }); }, function () { go('review'); });
    }), nb);
    sh.body.appendChild(pvBox); if (W.preview) { pvBox.appendChild(el('h4', { text: 'Preview result' })); pvBox.appendChild(wzResultTable(W.preview).el); }
  }
  function dApply() {
    sh.body.appendChild(el('h4', { text: (restore ? 'Restoring' : 'Applying') + ' ' + W.sel.length + ' item(s)' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Keep this window open. If Microsoft asks for a sign-in, approve it in the browser tab that opens. A restore point is saved so this can be undone.' }));
    sh.body.appendChild(el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill', style: 'width:10%' })])); sh.nav(null, null);
    var selRows = W.rows.filter(function (r) { return W.sel.indexOf(r.id) >= 0; }), manyIds = Object.keys(selRows.reduce(function (m, r) { if (r.tenantId) { m[r.tenantId] = 1; } return m; }, {}));
    var bodyFor = function (t) { return { rowIds: t ? selRows.filter(function (r) { return t.indexOf(r.tenantId) >= 0; }).map(function (r) { return r.id; }) : W.sel, readyOnly: !!t, run: W.run, dry: false, bg: '', bgMap: W.bgSend ? W.bgSend() : [], skipGroups: false, assign: restore && !!W.assign }; };
    if (!restore && manyIds.length > 1) {
      var mt = {}; selRows.forEach(function (r) { mt[r.type] = 1; });
      manyGate(manyIds, Object.keys(mt), 'Apply').then(function (g) {
        if (!sh.alive()) { return; }
        if (!g) { go('review'); sh.setStatus('Cancelled before anything was changed.', ''); return; }
        manyRun(g, function (t) { return new Promise(function (res) { wzRun(sh, 'Apply configuration', 'Applying', 'clone/apply', bodyFor(t), function (job) { applyLog(job).then(function (a) { res({ job: job, rows: a.rows || [] }); }); }, function () { go('review'); }); }); }, 'Applying').then(function (x) { W.result = { job: x.job, rows: x.rows }; go('result'); });
      });
      return;
    }
    wzRun(sh, 'Apply configuration', (restore ? 'Restoring' : 'Applying'), 'clone/apply', bodyFor(null), function (job) { applyLog(job).then(function (a) { W.result = { job: job, rows: a.rows || [] }; go('result'); }); }, function () { go('review'); });
  }
  function dResult() {
    var r = W.result || { rows: [] }, failed = r.rows.filter(function (x) { return x.outcome === 'Failed'; }).length;
    sh.body.appendChild(el('h4', { text: wzDoneTitle(r.rows, r.job) })); sh.body.appendChild(note((failed ? failed + ' item(s) failed.  ' : '') + (wzProblem(r.rows, r.job).any ? wzProblem(r.rows, r.job).text + '.  ' : '') + '(' + wzCounts(r.rows) + ')' + '  Changed your mind? Use Undo on the Undo / Delete page.', failed || wzProblem(r.rows, r.job).any ? 'warn' : 'ok'));
    if (r.job && r.job.state === 'failed') { sh.body.appendChild(note('The job reported an error: ' + r.job.error, 'warn')); }
    sh.body.appendChild(wzResultTable(r.rows).el); sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none'; sh.setStatus('');
  }
  draw();
}

/* ----- backup ----- */
function openBackupWizard(opts) {
  var W = { cust: {}, dir: '', result: null }, cur = 'location';
  (opts && opts.tenantIds && opts.tenantIds.length ? opts.tenantIds : selIds()).forEach(function (i) { W.cust[i] = true; });
  var sh = wzShell('Back up customer configuration'); var STEPS = [['location', 'Location'], ['customers', 'Customers'], ['backup', 'Back up'], ['result', 'Result']];
  function go(n) { cur = n; draw(); }
  function draw() { sh.steps = STEPS; sh.idx = STEPS.map(function (x) { return x[0]; }).indexOf(cur); sh.drawHead(); sh.body.textContent = ''; ({ location: function () { wzLocationStep(sh, W, function () { go('customers'); }); }, customers: dCusts, backup: dBackup, result: dResult })[cur](); }
  function dCusts() { wzCustomerStep(sh, W, function () { go('backup'); }, 'Tick the customers to back up. A backup only reads the tenant; nothing changes.'); sh.foot.insertBefore(btn('Back', '', function () { go('location'); }), sh.foot.lastChild); }
  function dBackup() {
    var ids = Object.keys(W.cust).filter(function (k) { return W.cust[k]; });
    sh.body.appendChild(el('h4', { text: 'Backing up ' + ids.length + ' customer(s)' })); sh.body.appendChild(el('p', { class: 'muted', text: 'Read-only. Customers that are not signed in are skipped - sign in on the Customers page first.' })); sh.nav(null, null);
    wzRun(sh, 'Configuration backup', 'Backing up', 'backup', { tenantIds: ids }, function (job) { applyLog(job).then(function (a) { W.result = { job: job, rows: a.rows || [] }; go('result'); }); }, function () { go('customers'); });
  }
  function dResult() {
    var r = W.result || { rows: [] }, failed = r.rows.filter(function (x) { return x.outcome === 'Failed'; }).length; var bkOdd = r.rows.filter(function (x) { return x.outcome === 'Partial' || (x.outcome === 'Skipped' && /^Not backed up/.test(x.detail || '')); }).length + (r.job && r.job.state === 'failed' ? 1 : 0);
    var bkSaved = r.rows.filter(function (x) { return x.outcome === 'Created' || x.outcome === 'Partial'; }).length, bkLeft = r.rows.filter(function (x) { return x.outcome === 'Skipped'; }).length;
    sh.body.appendChild(el('h4', { text: wzDoneTitle(r.rows, r.job) })); sh.body.appendChild(note(failed ? failed + ' backup(s) failed.  (' + wzCounts(r.rows) + ')' : bkOdd ? 'Backups saved, but not complete: ' + bkOdd + ' customer(s) were skipped or only partly read - see the rows below.  (' + wzCounts(r.rows) + ')' : bkSaved + ' backup(s) saved.' + (bkLeft ? '  ' + bkLeft + ' part(s) are not in the backups because the customer does not have them (licence or preview feature) - see the rows below.' : ''), failed || bkOdd ? 'warn' : 'ok'));
    if (r.job && r.job.state === 'failed') { sh.body.appendChild(note('The job reported an error: ' + r.job.error, 'warn')); }
    sh.body.appendChild(wzResultTable(r.rows).el); sh.nav(null, function () { sh.close(); }, 'Close', false, 'Close'); sh.foot.firstChild.style.display = 'none'; sh.setStatus('');
  }
  draw();
}

/* ----- manage golden configurations (import / export / delete) ----- */
function openGoldenManager() {
  var ov = el('div', { class: 'modal' }), box = el('div', { class: 'modalbox wide' }); ov.appendChild(box); box.appendChild(el('h3', { text: 'Golden configurations' }));
  var tb = makeTable({ key: 'id', select: 'single', max: 320, columns: [{ k: 'name', l: 'Golden configuration' }, { k: 'source', l: 'Source tenant' }, { k: 'created', l: 'Created' }, { k: 'resources', l: 'Resources', num: true }], empty: 'No golden configurations yet.' });
  function load() { api('GET', 'golden').then(function (r) { tb.set(r.items || []); }); }
  var file = el('input', { type: 'file', accept: '.json', style: 'display:none' });
  file.onchange = function () { var f = file.files[0]; if (!f) { return; } var r = new FileReader(); r.onload = function () { act('golden/import', { content: String(r.result) }).then(load); }; r.readAsText(f); file.value = ''; };
  box.appendChild(tb.el);
  box.appendChild(el('div', { class: 'mactions' }, [btn('Close', 'ghost', function () { ov.remove(); refreshPage(); }), btn('Import file', '', function () { file.click(); }), btn('Export file', '', function () { var g = tb.selected()[0]; if (!g) { toast('Select a golden configuration.', true); return; } window.location = '/api/golden/export?id=' + encodeURIComponent(g); }), btn('Delete', 'danger', function () { var g = tb.selected()[0]; if (g) { act('golden/delete', { id: g }).then(load); } }), file]));
  document.body.appendChild(ov); load();
}


/* ---------- Message center: history of messages, errors and job results ---------- */
var MSG = { items: [], seen: {}, readAt: 0, loaded: false };
function msgLoad() { MSG.readAt = Date.now(); try { var o = JSON.parse(localStorage.getItem('aso-msgs') || 'null'); if (o && o.items) { MSG.items = o.items; MSG.readAt = o.readAt || 0; MSG.seen = o.seen || {}; } } catch (e) { } MSG.loaded = true; }
function msgSave() { try { if (MSG.items.length > 300) { MSG.items.length = 300; } localStorage.setItem('aso-msgs', JSON.stringify({ items: MSG.items, readAt: MSG.readAt, seen: MSG.seen })); } catch (e) { } }
function logMessage(level, src, title, text, when, key) {
  if (!MSG.loaded) { msgLoad(); }
  var k = key || (src + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6));
  if (key) { if (MSG.seen[key]) { return; } MSG.seen[key] = 1; }
  MSG.items.unshift({ k: k, t: when || new Date().toISOString(), lvl: level, src: src, title: title || '', text: String(text || '') });
  MSG.items.sort(function (a, b) { return a.t < b.t ? 1 : -1; }); msgSave(); msgBadge();
}
function msgUnread() { return MSG.items.filter(function (m) { return Date.parse(m.t) > MSG.readAt; }); }
function msgBadge() {
  if (!MSG.loaded) { msgLoad(); } var b = $('#msgbadge'); if (!b) { return; } var u = msgUnread(), er = u.filter(function (m) { return m.lvl === 'error'; }).length;
  b.textContent = u.length > 99 ? '99+' : String(u.length); b.classList.toggle('hidden', !u.length); b.classList.toggle('err', er > 0);
  if (!$('#msgpanel').classList.contains('hidden')) { msgRefresh(); }
}
function msgRefresh() { if (MSG.drawList) { MSG.drawList(false); } else { msgDraw(); } }
/* a finished job: failed, partly failed (some customers / items) or fine - never plain "finished" when something failed */
function jobBad(j) { return j.state === 'failed' || j.outcome === 'failed' || j.outcome === 'partial'; }
// the name of a run as a user would say it (the internal job names stay as they are)
var JOB_LABELS = { 'Health check': 'Break-glass and GDAP health check', 'Dry run': 'Preview', 'Apply configuration': 'Deployment', 'Compare packages': 'Check of the customers', 'Compare imported policies': 'Check of the customers', 'Undo apply': 'Undo', 'Undo deployments': 'Undo', 'Undo preview': 'Undo preview', 'Delete policies': 'Delete', 'Apply tenant settings': 'Tenant-wide settings', 'Tenant settings preview': 'Preview of tenant-wide settings', 'Configuration backup': 'Backup', 'Compare backup with live': 'Comparison with the backup', 'Snapshot golden tenant': 'Golden copy', 'Compare with golden': 'Comparison with the golden copy', 'Apply fixes': 'Fixes', 'Import Defender indicators': 'Defender indicators', 'Document configuration': 'Documentation' };
function jobLabel(n) { var m = /^Read tenant: (.*)$/.exec(n || ''); return m ? 'Reading ' + m[1] : (JOB_LABELS[n] || n); }
function jobText(j) {
  if (j.state === 'failed') { return 'failed - ' + (j.error || 'unknown error'); }
  if (j.outcome === 'failed') { return 'failed - ' + (j.summary || 'nothing completed'); }
  if (j.outcome === 'partial') { return 'partly failed - ' + (j.summary || 'see the result'); }
  return j.summary || 'finished';
}
function msgFromJobs(jobs) {
  (jobs || []).forEach(function (j) {
    if ((j.state === 'running' || j.state === 'queued') || !j.finished) { return; }
    var key = 'job-' + j.name + '-' + j.started;
    logMessage(jobBad(j) ? 'error' : 'ok', 'job', jobLabel(j.name), jobText(j), j.finished, key);
  });
}
var msgFilter = 'all', msgQuery = '';
function msgDraw() {
  var p = $('#msgpanel'); p.textContent = ''; MSG.open = MSG.open || {}; var lastSig = null;
  p.appendChild(el('header', {}, [el('h3', { text: 'Message center' }), btn('Close', 'sm', function () { msgToggle(false); })]));
  var q = el('input', { type: 'text', placeholder: 'Search...', value: msgQuery }); q.oninput = function () { msgQuery = q.value; drawList(true); };
  var tools = el('div', { class: 'msgtools' }, [['all', 'All'], ['error', 'Errors'], ['job', 'Jobs'], ['message', 'Messages']].map(function (f) { var b = btn(f[1], 'sm' + (msgFilter === f[0] ? ' primary' : ''), function () { msgFilter = f[0]; msgDraw(); }); return b; }).concat([q]));
  p.appendChild(tools);
  var list = el('div', { class: 'msglist' }); p.appendChild(list);
  var foot = el('div', { class: 'msgtools' }, [btn('Mark all as read', 'sm', function () { MSG.readAt = Date.now(); msgSave(); msgBadge(); }), btn('Clear history', 'sm', function () { modal('Clear the message history?', 'Only the list on this PC is cleared.', { ok: 'Clear' }).then(function (ok) { if (ok) { MSG.items = []; msgSave(); /* "seen" stays: the jobs already shown never come back */ msgBadge(); } }); }), btn('Open full activity log', 'sm', function () { msgToggle(false); location.hash = '#activity'; })]);
  p.appendChild(foot);
  function drawList(force) {
    // Redraws only the list (never the search box), only when its content changed, and keeps the scroll position - a new job message must not throw the reader back to the top.
    var t = msgQuery.toLowerCase(), shown = MSG.items.filter(function (m) { if (msgFilter === 'error' && m.lvl !== 'error') { return false; } if ((msgFilter === 'job' || msgFilter === 'message') && m.src !== msgFilter) { return false; } return !t || (m.title + ' ' + m.text).toLowerCase().indexOf(t) >= 0; });
    var sig = msgFilter + '|' + t + '|' + (MSG.shownReadAt || 0) + '|' + shown.slice(0, 200).map(function (m) { return m.k; }).join(',');
    if (!force && sig === lastSig) { return; }
    var keep = force ? 0 : list.scrollTop, firstKey = (!force && list.scrollTop > 0) ? (function () { var top = list.getBoundingClientRect().top, kids = list.children; for (var i = 0; i < kids.length; i++) { if (kids[i].getBoundingClientRect().bottom > top) { return { k: kids[i].getAttribute('data-k'), off: kids[i].getBoundingClientRect().top - top }; } } return null; })() : null;
    lastSig = sig; list.textContent = '';
    if (!shown.length) { list.appendChild(el('p', { class: 'muted', text: MSG.items.length ? 'No messages match.' : 'No messages yet. Actions, errors and job results will appear here.' })); return; }
    shown.slice(0, 200).forEach(function (m) {
      var it = el('div', { class: 'msgitem' + (m.lvl === 'error' ? ' err' : '') + (Date.parse(m.t) > (MSG.shownReadAt || 0) ? ' unread' : '') + (MSG.open[m.k] ? ' open' : '') }); it.setAttribute('data-k', m.k);
      var tx = el('div', { class: 'msgtext', text: m.text });
      it.appendChild(el('div', { class: 'msgmeta' }, [el('b', { text: m.title || (m.lvl === 'error' ? 'Error' : 'Message') }), el('span', { text: new Date(m.t).toLocaleString() }), el('span', { class: 'sp' }), btn('Copy', 'sm', function () { try { navigator.clipboard.writeText((m.title ? m.title + ': ' : '') + m.text); toast('Copied.'); } catch (e) { } })]));
      it.appendChild(tx);
      if (m.text.length > 160 || m.text.indexOf('\n') >= 0) { var mb = btn(MSG.open[m.k] ? 'Show less' : 'Show more', 'sm', function () { it.classList.toggle('open'); var o = it.classList.contains('open'); if (o) { MSG.open[m.k] = 1; } else { delete MSG.open[m.k]; } mb.textContent = o ? 'Show less' : 'Show more'; }); it.appendChild(mb); }
      list.appendChild(it);
    });
    // Keep the same message at the same place on screen (new messages arrive at the top); fall back to the old pixel offset.
    if (firstKey && firstKey.k) { var anchor = list.querySelector('[data-k="' + String(firstKey.k).replace(/["\\]/g, '') + '"]'); if (anchor) { list.scrollTop += (anchor.getBoundingClientRect().top - list.getBoundingClientRect().top) - firstKey.off; return; } }
    list.scrollTop = keep;
  }
  MSG.drawList = drawList;
  drawList(true);
}
function msgToggle(open) {
  var p = $('#msgpanel'); var want = open === undefined ? p.classList.contains('hidden') : open;
  if (want) { MSG.shownReadAt = MSG.readAt; api('GET', 'messages').then(function (r) { msgFromJobs((r && r.jobs) || []); msgRefresh(); }); p.classList.remove('hidden'); msgDraw(); MSG.readAt = Date.now(); msgSave(); var b = $('#msgbadge'); if (b) { b.classList.add('hidden'); } }
  else { p.classList.add('hidden'); }
}
msgLoad();
$('#msgbtn').onclick = function () { msgToggle(); };


/* ----- Undo Purview deployment (hidden background runs, everything shown in the window) ----- */
function pvRunText(pend, prog, t0) {
  // the item the run works on now ("Removing DLP policy: X (2 of 5)"); one Microsoft call can take a few minutes, so the elapsed time is shown too
  var s = Math.round((Date.now() - t0) / 1000);
  if (prog && prog.length) { return 'Purview: ' + prog.join(' | ') + ' - one item can take a few minutes; the result appears here.'; }
  return 'Purview: starting in the background (' + pend.join(', ') + ', ' + s + ' s) - if a Microsoft sign-in tab opens, sign in there.';
}
function purviewPollResult(tids, t0, alive, onTick) {
  // keeps polling through short server hiccups; a run that is still going after 30 minutes is reported as Unknown (never as an empty success)
  var errs = 0;
  return new Promise(function (resolve) { (function poll() { api('GET', 'purview/result?tenants=' + encodeURIComponent(tids.join(','))).then(function (p) {
    if (!alive()) { resolve([]); return; } if (!p || p.ok === false) { throw new Error((p && p.error) || 'no answer'); } errs = 0;
    var pend = p.pending || [];
    if (pend.length && Date.now() - t0 < 1800000) { onTick(pend, p.progress || []); setTimeout(poll, 3000); return; }
    resolve((p.rows || []).concat(pend.map(function (n) { return { tenant: n, type: 'Purview', name: 'Purview run', outcome: 'Unknown', detail: 'Still running after 30 minutes - check the result in the Purview portal before you run it again.' }; })));
  }).catch(function (e) { if (!alive()) { resolve([]); return; } if (++errs <= 10) { setTimeout(poll, 5000); return; } resolve(tids.map(function (t) { return { tenant: t, type: 'Purview', name: 'Purview run', outcome: 'Unknown', detail: 'ALSecuro could not read the result (' + e.message + '). It may still be running - check Purview before you run it again.' }; })); }); })(); });
}


/* ---------- ring gauges for the tiles (value inside a ring, status colour + glow) ---------- */
function ringify(root) {
  Array.prototype.forEach.call((root || document).querySelectorAll('.tile'), function (t) {
    if (t.getAttribute('data-ring')) { return; } var v = t.querySelector(':scope > .v'); if (!v) { return; } t.setAttribute('data-ring', '1');
    var txt = (v.textContent || '').trim(), m = /^(-?[0-9.]+)\s*%$/.exec(txt), ring = el('div', { class: 'ring' }), body = el('div', { class: 'tbody' });
    if (/[A-Za-z]/.test(txt) && txt.length > 4 && !/^n\/a$/i.test(txt)) {   // a word value (e.g. a licence plan) never fits in a ring: shown as a heading with a coloured side bar
      t.classList.add('ttext'); v.classList.add('tv'); Array.prototype.slice.call(t.childNodes).forEach(function (k) { body.appendChild(k); }); t.appendChild(body); return;
    }
    ring.style.setProperty('--p', m ? Math.max(0, Math.min(100, parseFloat(m[1]))) : 100); if (/^(n\/a|-)$/i.test(txt)) { t.classList.add('na'); }
    Array.prototype.slice.call(t.childNodes).forEach(function (k) { if (k === v) { ring.appendChild(v); } else { body.appendChild(k); } });
    t.appendChild(ring); t.appendChild(body);
  });
}
try { new MutationObserver(function () { ringify(document); }).observe(document.body, { childList: true, subtree: true }); } catch (e) { }
ringify(document);


var CA_TYPES = ['ConditionalAccessPolicy', 'NamedLocation', 'AuthStrength', 'AuthenticationContext'];
var SET_TYPES = ['AuthorizationPolicy', 'AuthMethodConfig', 'AdminConsentRequestPolicy', 'DeviceRegistration', 'SecurityDefaults', 'SharePointSettings', 'AgentLifecycle', 'TenantSetting', 'AuthorizationPolicyBeta', 'AuthMethodsPolicyRoot', 'AuthFlowsPolicy', 'AppManagementPolicy', 'DirectorySetting', 'CrossTenantDefault'];
function typeGroups(rows) { var g = { ca: 0, set: 0, other: 0 }; (rows || []).forEach(function (r) { if (CA_TYPES.indexOf(r.type) >= 0) { g.ca++; } else if (SET_TYPES.indexOf(r.type) >= 0) { g.set++; } else { g.other++; } }); return g; }
function typeSummary(rows) { var g = typeGroups(rows), p = []; if (g.set) { p.push(g.set + ' tenant-wide setting(s)'); } if (g.ca) { p.push(g.ca + ' Conditional Access'); } if (g.other) { p.push(g.other + ' Intune / groups / other'); } return p.join(', '); }
function applyNote(rows) { var g = typeGroups(rows), p = []; if (g.set) { p.push('Tenant-wide settings are changed to the chosen values; the previous values are saved.'); } if (g.ca) { p.push('Conditional Access policies are created OFF (or report-only); groups and named locations they need are created automatically.'); } if (g.other) { p.push('Intune policies are created unassigned.'); } p.push('Nothing is deleted. A restore point is saved so everything can be undone.'); return p.join(' '); }
})();
