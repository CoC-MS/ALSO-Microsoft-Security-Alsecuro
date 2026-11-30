(function () {
'use strict';
var S = { state: null, selected: {}, page: 'home', seen: {}, first: true, cache: {}, timer: null, autoAlerts: null, logPos: 0 };
var PAGES = [['home', 'Home'], ['customers', 'Customers'], ['dashboard', 'Dashboard'], ['assessment', 'Security Assessment'], ['alerts', 'Alerts'], ['packages', 'Packages & Fixes'], ['stage1', 'Stage 1'], ['clone', 'Clone & Backup'], ['azure', 'Azure'], ['settings', 'Settings']];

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
  if (/^(critical|high|bad|failed|expired|gap|non-compliant|drifted|missing|error|unreadable|sign-in needed|no)/.test(v)) { return 'badge b-bad'; }
  if (/^(medium|warn|partial|limited|expiring|stale|inactive|report-only|unsupported|needsmapping|new|inprogress)/.test(v)) { return 'badge b-warn'; }
  if (/^(low|ok|covered|on|compliant|full|indesiredstate|signed in|yes|done|resolved)/.test(v)) { return 'badge b-ok'; }
  return 'badge';
}
function toast(msg, err) { var t = el('div', { class: 'toast' + (err ? ' err' : ''), text: msg }); $('#toasts').appendChild(t); setTimeout(function () { t.remove(); }, err ? 9000 : 5500); }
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
    $('#mok').textContent = opts.ok || 'Continue'; $('#mcancel').style.display = opts.noCancel ? 'none' : '';
    m.classList.remove('hidden'); if (inp) { inp.focus(); }
    function done(v) { m.classList.add('hidden'); $('#mok').onclick = null; $('#mcancel').onclick = null; resolve(v); }
    $('#mok').onclick = function () { done(inp ? inp.value : true); }; $('#mcancel').onclick = function () { done(inp ? null : false); };
  });
}
function act(path, body) {
  body = body || {};
  return api('POST', path, body).then(function (r) {
    if (r && r.needsConfirm) { return modal('Please confirm', r.message).then(function (ok) { if (!ok) { return null; } body.confirmed = true; return api('POST', path, body).then(handle); }); }
    return handle(r);
  });
}
function handle(r) { if (r && r.ok === false) { toast(r.error || 'The action failed.', true); } else if (r && r.message) { toast(r.message); } poll(); return r; }
function selIds() { return Object.keys(S.selected).filter(function (k) { return S.selected[k]; }); }
function needSel() { var s = selIds(); if (!s.length) { toast('Select one or more customers on the Customers page first.', true); } return s; }
function btn(label, cls, fn, extra) { return el('button', { class: 'btn ' + (cls || ''), text: label, onclick: fn, type: 'button', disabled: !!(extra && extra.disabled) }); }
function check(label, checked, id) { var i = el('input', { type: 'checkbox', id: id || null }); i.checked = !!checked; return { input: i, el: el('label', {}, [i, document.createTextNode(label)]) }; }
function card(kids, cls) { return el('div', { class: 'card ' + (cls || '') }, kids); }
function heading(eyebrow, title, sub) { return el('div', {}, [el('div', { class: 'eyebrow', text: eyebrow }), el('h1', { text: title }), sub ? el('p', { class: 'sub', text: sub }) : null]); }
function note(text, cls) { return el('div', { class: 'note ' + (cls || ''), text: text }); }

/* ---------- table component (all cell text via textContent) ---------- */
function makeTable(o) {
  var st = { sort: null, dir: 1, q: '', sel: {}, rows: [] };
  var wrap = el('div', { class: 'card flush' });
  var bar = el('div', { class: 'tablebar' }); var search = el('input', { type: 'text', placeholder: 'Search...' }); var count = el('span', { class: 'muted' });
  if (o.search !== false) { bar.appendChild(search); bar.appendChild(count); wrap.appendChild(bar); }
  var tw = el('div', { class: 'tw' }); if (o.max) { tw.style.maxHeight = o.max + 'px'; } wrap.appendChild(tw);
  function visible() {
    var r = st.rows.filter(function (x) { if (!st.q) { return true; } return o.columns.some(function (c) { var v = x[c.k]; return v !== null && v !== undefined && String(v).toLowerCase().indexOf(st.q) >= 0; }); });
    if (st.sort) { var k = st.sort; r = r.slice().sort(function (a, b) { var x = a[k], y = b[k]; if (x === y) { return 0; } if (x === null || x === undefined || x === '') { return 1; } if (y === null || y === undefined || y === '') { return -1; } if (typeof x === 'number' && typeof y === 'number') { return (x - y) * st.dir; } return String(x).localeCompare(String(y)) * st.dir; }); }
    return r;
  }
  function draw() {
    var rows = visible(); tw.textContent = '';
    count.textContent = rows.length + ' row(s)' + (o.select ? ' - ' + Object.keys(st.sel).length + ' selected' : '');
    if (!rows.length) { tw.appendChild(el('div', { class: 'empty', text: o.empty || 'Nothing to show yet.' })); return; }
    var t = el('table'); var hr = el('tr');
    if (o.select) { var hc = el('th', { class: 'cb' }); if (o.select === 'multi') { var all = el('input', { type: 'checkbox' }); all.onclick = function (e) { e.stopPropagation(); rows.forEach(function (r) { if (all.checked) { st.sel[r[o.key]] = true; } else { delete st.sel[r[o.key]]; } }); changed(); draw(); }; hc.appendChild(all); } hr.appendChild(hc); }
    o.columns.forEach(function (c) { var th = el('th', { class: c.num ? 'num' : '', text: c.l + (st.sort === c.k ? (st.dir > 0 ? ' ▲' : ' ▼') : '') }); th.onclick = function () { if (st.sort === c.k) { st.dir = -st.dir; } else { st.sort = c.k; st.dir = 1; } draw(); }; hr.appendChild(th); });
    t.appendChild(el('thead', {}, [hr])); var tb = el('tbody');
    rows.slice(0, 1500).forEach(function (r) {
      var tr = el('tr', { class: st.sel[r[o.key]] ? 'sel' : '' });
      if (o.select) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!st.sel[r[o.key]]; cb.onclick = function (e) { e.stopPropagation(); }; cb.onchange = function () { if (o.select === 'single') { st.sel = {}; } if (cb.checked) { st.sel[r[o.key]] = true; } else { delete st.sel[r[o.key]]; } changed(); draw(); }; tr.appendChild(el('td', { class: 'cb' }, [cb])); }
      o.columns.forEach(function (c) {
        var td = el('td', { class: c.num ? 'num' : '' }); var v = r[c.k];
        if (c.f) { v = c.f(v, r); }
        if (c.t === 'badge') { if (v !== null && v !== undefined && v !== '') { td.appendChild(el('span', { class: badgeClass(v), text: String(v) })); } }
        else if (c.t === 'score') { if (v === null || v === undefined || v === '') { td.appendChild(el('span', { class: 'muted', text: 'not assessed' })); } else { td.appendChild(el('span', { class: 'score ' + (v >= 80 ? 'ok' : v >= 60 ? 'warn' : 'bad'), text: String(v) })); } }
        else if (c.t === 'link') { if (v && /^https:\/\//.test(v)) { td.appendChild(el('a', { href: v, target: '_blank', rel: 'noopener noreferrer', text: 'Open' })); } }
        else if (v === true) { td.textContent = 'Yes'; } else if (v === false) { td.textContent = 'No'; } else if (v !== null && v !== undefined) { td.textContent = String(v); }
        tr.appendChild(td);
      });
      tr.onclick = function () { if (!o.select) { return; } if (o.select === 'single') { st.sel = {}; st.sel[r[o.key]] = true; } else if (st.sel[r[o.key]]) { delete st.sel[r[o.key]]; } else { st.sel[r[o.key]] = true; } changed(); draw(); };
      tb.appendChild(tr);
    });
    t.appendChild(tb); tw.appendChild(t);
  }
  function changed() { if (o.onChange) { o.onChange(Object.keys(st.sel)); } }
  search.oninput = function () { st.q = search.value.toLowerCase(); draw(); };
  var api2 = { el: wrap, set: function (rows) { st.rows = rows || []; var keep = {}; st.rows.forEach(function (r) { if (st.sel[r[o.key]]) { keep[r[o.key]] = true; } }); st.sel = keep; draw(); }, selected: function () { return Object.keys(st.sel); }, setSelected: function (ids) { st.sel = {}; ids.forEach(function (i) { st.sel[i] = true; }); draw(); }, selectAll: function () { visible().forEach(function (r) { st.sel[r[o.key]] = true; }); changed(); draw(); } };
  if (o.rows) { api2.set(o.rows); } else { draw(); }
  return api2;
}

/* ---------- chrome ---------- */
function buildNav() {
  var nav = $('#nav'); nav.textContent = '';
  PAGES.forEach(function (p) { nav.appendChild(el('a', { href: '#' + p[0], 'data-p': p[0], text: p[1] })); });
}
function updateChrome() {
  var s = S.state; if (!s) { return; }
  var n = selIds().length; $('#selchip').textContent = n + ' customer' + (n === 1 ? '' : 's') + ' selected';
  $('#syncstatus').textContent = s.sync;
  var pr = s.progress || {}; var running = (s.jobs || []).filter(function (j) { return j.state === 'running'; });
  $('#progressfill').style.width = running.length ? (pr.value > 0 ? pr.value : 35) + '%' : '0';
  var tray = $('#jobtray'); tray.textContent = '';
  running.forEach(function (j) { tray.appendChild(el('div', { class: 'job' }, [el('b', {}, [el('span', { class: 'spin' }), document.createTextNode(j.name)]), el('span', { class: 'muted', text: pr.text || 'working...' })])); });
  if (s.queue && /^(Running|Queued)/.test(s.queue)) { tray.appendChild(el('div', { class: 'job' }, [el('b', { text: 'Console queue' }), el('span', { class: 'muted', text: s.queue })])); }
  var al = S.cache.alertsHigh; $$nav('alerts', al ? 'Alerts (' + al + ')' : 'Alerts');
}
function $$nav(p, label) { var a = $('#nav a[data-p="' + p + '"]'); if (a) { a.textContent = label; } }
function setTheme(t) { document.documentElement.setAttribute('data-theme', t); try { localStorage.setItem('aso-theme', t); } catch (e) { } $('#themebtn').textContent = t === 'dark' ? 'Light mode' : 'Dark mode'; var f = $('#dashframe'); if (f) { f.src = '/reports/dashboard.html#embed=1&theme=' + t + '&_=' + Date.now(); } }

function poll() {
  clearTimeout(S.timer);
  api('GET', 'state').then(function (r) {
    if (!r || r.ok === false) { S.timer = setTimeout(poll, 4000); return; }
    S.state = r; var finished = false;
    (r.jobs || []).forEach(function (j) {
      if (j.state === 'running') { return; }
      if (S.seen[j.id]) { return; } S.seen[j.id] = true;
      if (S.first) { return; }
      finished = true;
      toast(j.name + ': ' + (j.state === 'failed' ? 'failed - ' + j.error : (j.summary || 'finished')), j.state === 'failed');
    });
    S.first = false; updateChrome();
    if (finished || S.page === 'customers' || S.page === 'home') { refreshPage(); }
    S.timer = setTimeout(poll, r.busy ? 1000 : 4000);
  }).catch(function () { S.timer = setTimeout(poll, 5000); });
}

/* ---------- pages ---------- */
var view = {};
function show(p) {
  if (!PAGES.some(function (x) { return x[0] === p; })) { p = 'home'; }
  S.page = p; 
  Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) { a.classList.toggle('on', a.getAttribute('data-p') === p); });
  var main = $('#main'); main.textContent = ''; view = {}; S.cache.custSig = null; (pageBuilders[p] || pageBuilders.home)(main); refreshPage();
  if (S.autoAlerts) { clearInterval(S.autoAlerts); S.autoAlerts = null; }
}
function refreshPage() { var f = pageRefresh[S.page]; if (f) { try { f(); } catch (e) { console.error(e); } } }

function customerRows() { return (S.state && S.state.customers) || []; }
var CUSTCOLS = [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }, { k: 'session', l: 'Session', t: 'badge' }, { k: 'plan', l: 'Licence plan' }, { k: 'lastAssessed', l: 'Last assessed' }, { k: 'score', l: 'Score', t: 'score' }, { k: 'critical', l: 'Critical', num: true }, { k: 'high', l: 'High', num: true }];

var pageBuilders = {
  home: function (m) {
    var hero = el('div', { class: 'hero' }, [
      el('div', { class: 'eyebrow', text: 'MSP security console' }), el('h1', { text: 'Secure every customer tenant. Prove it.' }),
      el('p', { class: 'sub', text: 'Sign in once per customer (or as a GDAP partner), run read-only assessments across all tenants, see one dashboard, and roll out the ALSO baseline policies guided and with your approval. Everything runs locally on this computer.' }),
      el('div', { class: 'toolbar' }, [btn('Sign in to a customer', 'primary', function () { act('signin'); }), btn('Sign in as partner (GDAP)', '', function () { act('partner'); }), btn('Try with demo data', '', function () { act('demo').then(function () { location.hash = '#customers'; }); })]),
      el('div', { class: 'tiles', id: 'hometiles' })]);
    m.appendChild(hero);
    var pillars = el('div', { class: 'grid3' });
    [['Detect', 'See the real state of every customer tenant: security assessment, tenant-wide settings, apps and permissions, admin roles, MFA methods, inactive users, devices, licences, Defender alerts and Conditional Access gaps.', 'Run assessment', '#customers'],
     ['Defend', 'Put the ALSO baseline in place: Secure by Default for new tenants and the right policy package for each licence (Conditional Access, Windows, macOS, iOS, Android, AI security, servers).', 'Deploy baselines', '#packages'],
     ['Remediate', 'Turn findings into fixes: guided Stage 1 steps, package deployments, a golden tenant to clone, backups and restore. Always dry-run first, always with undo.', 'Fix findings', '#packages']].forEach(function (x) {
      pillars.appendChild(el('div', { class: 'card pillar' }, [el('h2', { text: x[0] }), el('p', { class: 'muted', text: x[1] }), el('a', { class: 'btn primary', href: x[3], text: x[2] })]));
    });
    m.appendChild(pillars);
  },
  customers: function (m) {
    m.appendChild(heading('CUSTOMERS', 'Customers', 'Select the customers the other pages should work on, then run assessments. Sign-in tokens stay in memory only.'));
    m.appendChild(el('div', { class: 'toolbar' }, [btn('+ Sign in to a customer', 'primary', function () { act('signin'); }), btn('Partner sign-in (GDAP import)', '', function () { act('partner'); }), btn('Azure sign-in (selected)', '', function () { var s = needSel(); if (s.length) { act('azuresignin', { tenantIds: s }); } }), btn('Load demo customers', '', function () { act('demo'); }), btn('Remove selected', 'danger', function () { var s = needSel(); if (s.length) { act('remove', { tenantIds: s }); } }), btn('Sign out everywhere', '', function () { act('signout'); })]));
    view.tbl = makeTable({ key: 'tenantId', select: 'multi', columns: CUSTCOLS, empty: 'No customers yet. Sign in to a customer, import your GDAP customers, or load the demo customers.', onChange: function (ids) { S.selected = {}; ids.forEach(function (i) { S.selected[i] = true; }); updateChrome(); } });
    m.appendChild(view.tbl.el);
    var checks = el('div', { class: 'checks' }); view.ac = {};
    ((S.state && S.state.assessments) || []).forEach(function (a) { var c = check(a.title, true); view.ac[a.id] = c.input; checks.appendChild(c.el); });
    var zt = check('Security assessment engine (bundled, runs in a console per customer)', true), sbd = check('ALSO Secure by Default checks (a console per customer; results are merged into the security assessment)', true); view.sbd = sbd.input; view.zt = zt.input;
    function run(all) { var ids = Object.keys(view.ac).filter(function (k) { return view.ac[k].checked; }); act('assess', { tenantIds: all ? [] : needSel(), all: all, ids: ids, sbd: view.sbd.checked, zt: view.zt.checked }); }
    m.appendChild(el('div', { style: 'height:16px' })); m.appendChild(card([el('h2', { text: 'Run assessments (read-only)' }), checks, el('div', { class: 'checks' }, [zt.el, sbd.el]), el('p', { class: 'muted', text: 'The two console checks need a Microsoft sign-in per customer; results import automatically and are combined with the read-only assessments above.' }), el('div', { class: 'toolbar' }, [btn('Assess selected customers', 'primary', function () { run(false); }), btn('Assess all customers', '', function () { run(true); }), btn('Open dashboard', '', function () { location.hash = '#dashboard'; })])]));
  },
  dashboard: function (m) {
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh dashboard', 'primary', function () { api('POST', 'dashboard', {}).then(function () { var f = $('#dashframe'); if (f) { f.src = '/reports/dashboard.html#embed=1&theme=' + document.documentElement.getAttribute('data-theme') + '&_=' + Date.now(); } }); }), btn('Open in new tab', '', function () { window.open('/reports/dashboard.html#theme=' + document.documentElement.getAttribute('data-theme'), '_blank', 'noopener'); }), btn('Open reports folder', '', function () { api('POST', 'openfolder', { what: 'reports' }); })]));
    var c = el('div', { class: 'card flush' }); c.appendChild(el('iframe', { class: 'iframe', id: 'dashframe', title: 'Dashboard' })); m.appendChild(c);
    api('POST', 'dashboard', {}).then(function () { var f = $('#dashframe'); if (f) { f.src = '/reports/dashboard.html#embed=1&theme=' + document.documentElement.getAttribute('data-theme'); } });
  },
  packages: function (m) {
    m.appendChild(heading('DEPLOYMENT PACKAGES', 'Licences, policy packages and fixes', 'Licences are detected and matched against the licensing guides in your policy repositories, so each customer gets the right package tier. Conditional Access policies are created OFF, Intune policies unassigned, nothing is deleted, and every apply can be undone.'));
    var lo = el('input', { type: 'text', placeholder: 'e.g. BP+DefenderSuite' }), to = el('input', { type: 'text', placeholder: 'e.g. ConditionalAccess:E5,Windows:BP' }); view.lo = lo; view.to = to;
    view.recs = makeTable({ key: 'k', columns: [{ k: 'tenant', l: 'Customer' }, { k: 'family', l: 'Package family' }, { k: 'tier', l: 'Tier', t: 'badge' }, { k: 'support', l: 'Support', t: 'badge' }, { k: 'applicable', l: 'Applicable' }, { k: 'devices', l: 'Devices' }, { k: 'evidence', l: 'Matched licence (from guide)' }], empty: 'Select customers and click Detect licences.' });
    m.appendChild(card([el('h2', { text: '1  Detect licences and recommend packages' }), el('div', { class: 'toolbar' }, [btn('Detect licences', 'primary', function () { var s = needSel(); if (s.length) { act('lic/detect', { tenantIds: s, override: lo.value.trim() }); } }), el('label', {}, [document.createTextNode('Licence override '), lo]), el('label', { style: 'margin-left:12px' }, [document.createTextNode('Tier override '), to])]), view.recs.el]));
    var dry = check('Dry run', true), all = check('Include families without devices', false), bg = el('input', { type: 'text', placeholder: 'break-glass group id (GUID)' }), ca = el('select', {}, [el('option', { value: 'off', text: 'CA policies created OFF' }), el('option', { value: 'report', text: 'CA policies created report-only' })]);
    view.pdry = dry.input; view.pbg = bg; view.pca = ca; view.pall = all.input;
    view.pkg = makeTable({ key: 'id', select: 'multi', max: 380, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'state', l: 'State', t: 'badge' }, { k: 'family', l: 'Package' }, { k: 'tier', l: 'Tier' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Resource' }, { k: 'detail', l: 'Detail' }], empty: 'Click Compare to see what each package would deploy.' });
    view.psum = el('p', { class: 'muted' });
    m.appendChild(card([el('h2', { text: '2  Compare and deploy recommended packages' }), el('div', { class: 'toolbar' }, [btn('Compare recommended packages', 'primary', function () { var s = needSel(); if (s.length) { act('pkg/compare', { tenantIds: s, tierOverride: to.value.trim(), all: all.input.checked }); } }), btn('Enable changes (write sign-in)', '', function () { var s = needSel(); if (s.length) { act('writesignin', { tenantIds: s }); } }), btn('Deploy selected rows', '', function () { var r = view.pkg.selected(); if (!r.length) { toast('Select Missing rows first.', true); return; } act('pkg/apply', { rowIds: r, dry: dry.input.checked, bg: bg.value.trim(), caState: ca.value }); }), btn('Undo last deployment', 'danger', function () { var s = needSel(); if (s.length) { act('undo', { tenantIds: s, dry: dry.input.checked }); } }), dry.el, all.el, ca, el('span', { style: 'width:10px' }), bg]), view.psum, view.pkg.el]));
    view.fix = makeTable({ key: 'id', select: 'multi', max: 380, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'finding', l: 'Finding' }, { k: 'kind', l: 'Fix type', t: 'badge', f: function (v) { return v === 'package' ? 'Package' : v === 'sbd' ? 'Stage 1' : 'Manual'; } }, { k: 'action', l: 'Proposed action' }], empty: 'Run assessments, then click Build fix plan.' });
    function fix(d) { var r = view.fix.selected(); if (!r.length) { toast('Select fixes first (use the search box and Select all).', true); return; } act('fix/apply', { rowIds: r, dry: d, bg: bg.value.trim() }); }
    m.appendChild(card([el('h2', { text: '3  Fixes proposed from the assessment findings' }), el('div', { class: 'toolbar' }, [btn('Build fix plan', 'primary', function () { var s = needSel(); if (s.length) { api('POST', 'fix/build', { tenantIds: s }).then(function (r) { if (r.ok === false) { toast(r.error, true); return; } view.fix.set(r.rows); toast(r.rows.length + ' proposed fix(es).'); }); } }), btn('Select all', '', function () { view.fix.selectAll(); }), btn('Preview selected (dry run)', '', function () { fix(true); }), btn('Apply selected', '', function () { fix(false); })]), el('p', { class: 'muted', text: 'Package fixes use the licence-appropriate tier and the settings above (dry run, CA state, break-glass). Stage 1 fixes open the guided console. Manual items show guidance.' }), view.fix.el]));
  },
  alerts: function (m) {
    m.appendChild(heading('MONITORING', 'Defender alerts across customers', 'Alerts and incidents from every customer’s Microsoft Defender XDR (read-only). Needs Defender XDR licensing in the tenant.'));
    var f = el('select', {}, [el('option', { value: 'open', text: 'Open alerts' }), el('option', { value: 'high', text: 'High severity open' }), el('option', { value: 'all', text: 'All (30 days)' })]); view.af = f;
    var auto = check('Auto-refresh every 15 min', false); view.auto = auto.input; view.asum = el('p', { class: 'muted' });
    f.onchange = function () { pageRefresh.alerts(); };
    auto.input.onchange = function () { if (S.autoAlerts) { clearInterval(S.autoAlerts); S.autoAlerts = null; } if (auto.input.checked) { S.autoAlerts = setInterval(function () { act('alerts/refresh', { all: true }); }, 900000); } };
    view.alerts = makeTable({ key: 'k', columns: [{ k: 'tenant', l: 'Customer' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'status', l: 'Status', t: 'badge' }, { k: 'title', l: 'Alert' }, { k: 'source', l: 'Source' }, { k: 'created', l: 'Created' }, { k: 'ageHours', l: 'Age (h)', num: true }, { k: 'assignedTo', l: 'Assigned to' }, { k: 'link', l: 'Defender', t: 'link' }], empty: 'No alert data yet. Click Refresh.' });
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh alerts (selected or all)', 'primary', function () { act('alerts/refresh', { tenantIds: selIds(), all: !selIds().length }); }), f, el('span', { style: 'width:12px' }), auto.el])); m.appendChild(view.asum); m.appendChild(view.alerts.el);
  },
  stage1: function (m) {
    m.appendChild(heading('STAGE 1', 'ALSO Secure by Default', 'Secures new tenants from day one and re-applies the baseline to drifted ones. The latest script and policy packages are fetched automatically from your GitHub repositories. Applies to the customers selected on the Customers page; each customer opens its own guided console, one after the other.'));
    view.src = makeTable({ key: 'Id', search: false, columns: [{ k: 'Name', l: 'Policy source (GitHub)' }, { k: 'Repo', l: 'Repository' }, { k: 'Type', l: 'Type' }, { k: 'Commit', l: 'Commit' }, { k: 'Cached', l: 'Cached' }] }); m.appendChild(view.src.el);
    view.sinfo = el('span', { class: 'muted' });
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Check for updates now', 'primary', function () { act('sync', { force: true }); }), view.sinfo]));
    m.appendChild(card([el('h2', { text: 'Run for selected customers' }), el('div', { class: 'toolbar' }, [btn('1  Discover (read-only)', 'primary', function () { var s = needSel(); if (s.length) { act('sbd', { tenantIds: s, mode: 'Discover' }); } }), btn('2  Enforce (guided)', '', function () { var s = needSel(); if (s.length) { act('sbd', { tenantIds: s, mode: 'Enforce' }); } }), btn('Re-apply to drifted settings', '', function () { var s = needSel(); if (s.length) { act('sbd/drift', { tenantIds: s }); } }), btn('Import latest reports to dashboard', '', function () { var s = needSel(); if (s.length) { act('import', { tenantIds: s, kind: 'sbd' }); } }), btn('Wipe (remove deployed)', 'danger', function () { var s = needSel(); if (s.length) { act('sbd', { tenantIds: s, mode: 'Wipe' }); } })]), view.queue = el('p', { class: 'muted' })]));
  },
  clone: function (m) {
    m.appendChild(heading('CONFIGURATION AS CODE', 'Clone and backup tenant configuration', 'Snapshot one properly configured tenant (golden), compare any customer against it and apply the difference. Nothing is deleted. New Conditional Access policies are created report-only, Intune policies unassigned, and every apply writes a restore point you can undo. Backups keep an exact copy of a tenant’s own configuration for comparison and restore.'));
    var types = el('div', { class: 'checks' }); view.types = {}; view.typeBox = types;
    view.golden = makeTable({ key: 'id', select: 'single', max: 200, columns: [{ k: 'name', l: 'Golden configuration' }, { k: 'source', l: 'Source tenant' }, { k: 'created', l: 'Created' }, { k: 'resources', l: 'Resources', num: true }], empty: 'No golden configurations yet. Select ONE well configured customer and create one.' });
    var file = el('input', { type: 'file', accept: '.json', style: 'display:none' });
    file.onchange = function () { var f = file.files[0]; if (!f) { return; } var r = new FileReader(); r.onload = function () { act('golden/import', { content: String(r.result) }).then(refreshPage); }; r.readAsText(f); file.value = ''; };
    m.appendChild(card([el('h2', { text: '1  Golden configurations' }), types, el('div', { class: 'toolbar' }, [btn('Snapshot selected customer as golden', 'primary', function () { var s = needSel(); if (s.length !== 1) { toast('Select exactly ONE customer.', true); return; } var ty = Object.keys(view.types).filter(function (k) { return view.types[k].checked; }); modal('Name this golden configuration', 'Give the snapshot a name:', { input: true, value: 'Golden - ' + ((customerRows().filter(function (c) { return c.tenantId === s[0]; })[0] || {}).name || ''), ok: 'Create snapshot' }).then(function (n) { if (n) { act('golden/create', { tenantIds: s, name: n, types: ty }); } }); }), btn('Import file', '', function () { file.click(); }), btn('Export file', '', function () { var g = view.golden.selected()[0]; if (!g) { toast('Select a golden configuration.', true); return; } window.location = '/api/golden/export?id=' + encodeURIComponent(g); }), btn('Delete', 'danger', function () { var g = view.golden.selected()[0]; if (g) { act('golden/delete', { id: g }).then(refreshPage); } }), btn('Open folder', '', function () { api('POST', 'openfolder', { what: 'golden' }); }), file]), view.golden.el]));
    var dry = check('Dry run (no changes)', true), bg = el('input', { type: 'text', placeholder: 'break-glass group id (GUID)' }); view.cdry = dry.input;
    view.res = makeTable({ key: 'id', select: 'multi', max: 360, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'state', l: 'State', t: 'badge' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Resource' }, { k: 'risk', l: 'Risk' }, { k: 'detail', l: 'Detail' }], empty: 'Compare to see differences.' });
    m.appendChild(card([el('h2', { text: '2  Compare and apply to selected customers' }), el('div', { class: 'toolbar' }, [btn('Enable changes (write sign-in)', '', function () { var s = needSel(); if (s.length) { act('writesignin', { tenantIds: s }); } }), btn('Compare with golden', 'primary', function () { var s = needSel(); var g = view.golden.selected()[0]; if (!s.length) { return; } if (!g) { toast('Select a golden configuration first.', true); return; } act('clone/compare', { tenantIds: s, golden: g }); }), btn('Apply selected results', '', function () { var r = view.res.selected(); if (!r.length) { toast('Select Missing / Drifted rows.', true); return; } act('clone/apply', { rowIds: r, dry: dry.input.checked, bg: bg.value.trim() }); }), btn('Undo last apply', 'danger', function () { var s = needSel(); if (s.length) { act('undo', { tenantIds: s, dry: dry.input.checked }); } }), dry.el, bg]), view.res.el]));
    view.bk = makeTable({ key: 'created', max: 200, columns: [{ k: 'created', l: 'Backup (first selected customer)' }, { k: 'resources', l: 'Resources', num: true }, { k: 'sizeKB', l: 'Size KB', num: true }, { k: 'types', l: 'Areas' }], empty: 'No backups for the first selected customer.' });
    m.appendChild(card([el('h2', { text: '3  Backups (exact copy of a customer’s own configuration)' }), el('div', { class: 'toolbar' }, [btn('Back up selected now', 'primary', function () { var s = needSel(); if (s.length) { act('backup', { tenantIds: s }); } }), btn('Back up all customers', '', function () { act('backup', { all: true }); }), btn('Compare latest backup with live', '', function () { var s = needSel(); if (s.length) { act('backup/compare', { tenantIds: s }); } })]), el('p', { class: 'muted', text: 'To restore: Compare latest backup with live, select the rows to bring back in the results table above, and Apply. Restored Conditional Access policies come back report-only. Backups contain tenant configuration - keep this PC encrypted.' }), view.bk.el]));
  },
  azure: function (m) {
    m.appendChild(heading('AZURE', 'Azure security baseline', 'ALSO’s 47 custom controls across identity, compute, networking, logging, resilience, AKS, databases and Defender for Cloud. Read-only audit first; remediation is interactive per finding and writes a rollback snapshot.'));
    var subs = el('input', { type: 'text', placeholder: 'Subscription IDs, comma separated (empty = all enabled)', style: 'width:100%;max-width:560px' }), dry = check('Dry run (-WhatIf) for remediation / rollback', true);
    view.az = el('p', { class: 'muted' });
    function az(w) { var s = needSel(); if (s.length) { act('azure', { tenantIds: s, what: w, subs: subs.value, whatIf: dry.input.checked }); } }
    m.appendChild(card([subs, el('div', { style: 'height:10px' }), el('div', { class: 'toolbar' }, [btn('1  Audit', 'primary', function () { az('Audit'); }), btn('Import latest audit to dashboard', '', function () { var s = needSel(); if (s.length) { act('import', { tenantIds: s, kind: 'azure' }); } }), btn('2  Remediate (interactive)', '', function () { az('Remediate'); }), btn('Rollback', 'danger', function () { az('Rollback'); }), dry.el]), view.az]));
  },
  assessment: function (m) {
    m.appendChild(heading('DETECT', 'Security assessment', 'Runs automatically with every tenant assessment and combines three sources into one result: an open-source assessment engine bundled inside this tool (identity, devices, network, data, infrastructure, SecOps - nothing is installed or downloaded at run time, vendor telemetry off), the ALSO Secure by Default checks where the engine has no equivalent, and the tenant-wide settings report.'));
    view.zst = card([el('p', { class: 'muted', text: 'Checking engine bundle...' })]); m.appendChild(view.zst);
    view.sa = makeTable({ key: 'tenantId', max: 360, columns: [{ k: 'name', l: 'Customer' }, { k: 'overallPct', l: 'Security score %', num: true }, { k: 'engine', l: 'Engine tests failed (high risk)', num: true }, { k: 'also', l: 'ALSO additions with drift', num: true }, { k: 'settings', l: 'Tenant settings with drift', num: true }, { k: 'when', l: 'Last run' }], empty: 'No combined security assessment yet. Run an assessment on the Customers page.' });
    m.appendChild(view.sa.el);
    m.appendChild(card([el('div', { class: 'toolbar' }, [btn('Run engine + Stage 1 checks for selected', 'primary', function () { var s = needSel(); if (s.length) { act('zt/run', { tenantIds: s }); } }), btn('Import results', '', function () { var s = needSel(); if (s.length) { act('import', { tenantIds: s, kind: 'zt' }); } }), btn('Open full engine report', '', function () { var s = needSel(); if (s.length) { window.open('/ztreport/' + encodeURIComponent(s[0]), '_blank', 'noopener'); } })])]));
  },
  settings: function (m) {
    m.appendChild(heading('SETTINGS', 'Settings and activity'));
    view.set = card([el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(view.set);
    var log = el('pre', { class: 'log', id: 'logbox' }); S.logPos = 0; m.appendChild(el('h2', { text: 'Activity log' })); m.appendChild(log);
  }
};

var pageRefresh = {
  home: function () {
    var rows = customerRows(); var assessed = rows.filter(function (r) { return r.score !== null && r.score !== undefined; });
    var avg = assessed.length ? Math.round(assessed.reduce(function (a, r) { return a + r.score; }, 0) / assessed.length) : 'n/a';
    var crit = rows.reduce(function (a, r) { return a + (r.critical || 0); }, 0); var t = $('#hometiles'); if (!t) { return; } t.textContent = '';
    [['Customers', rows.length, true], ['Assessed', assessed.length], ['Average health score', avg], ['Critical findings', crit]].forEach(function (x) { t.appendChild(el('div', { class: 'tile' + (x[2] ? ' first' : '') }, [el('div', { class: 'v', text: String(x[1]) }), el('div', { class: 'l', text: x[0] })])); });
  },
  customers: function () { var rows = customerRows(), sig = JSON.stringify(rows); if (view.tbl && S.cache.custSig !== sig) { S.cache.custSig = sig; S.cache.custInit = true; view.tbl.set(rows); view.tbl.setSelected(selIds().filter(function (i) { return rows.some(function (c) { return c.tenantId === i; }); })); } },
  packages: function () {
    var s = selIds(); api('GET', 'recs?tenants=' + encodeURIComponent(s.join(','))).then(function (r) { view.recs.set((r.rows || []).map(function (x, i) { x.k = i; return x; })); });
    api('GET', 'pkg').then(function (r) { view.pkg.set(r.rows || []); var g = function (st) { return (r.rows || []).filter(function (x) { return x.state === st; }).length; }; view.psum.textContent = 'To deploy (missing): ' + g('Missing') + '  |  Already present: ' + g('InDesiredState') + '  |  Manual (not auto-deployable): ' + g('Unsupported') + '  |  Unreadable: ' + g('Unreadable') + '  -  select rows and Deploy.'; });
  },
  alerts: function () {
    api('GET', 'alerts?filter=' + encodeURIComponent(view.af ? view.af.value : 'open')).then(function (r) { if (!view.alerts) { return; } S.cache.alertsHigh = r.high; updateChrome(); view.alerts.set((r.rows || []).map(function (x, i) { x.k = i; return x; })); view.asum.textContent = r.rows && (r.open + ' open alert(s), ' + r.high + ' high severity, across ' + r.customers + ' customer(s).'); });
  },
  stage1: function () { api('GET', 'sources').then(function (r) { if (view.src) { view.src.set(r.sources || []); view.sinfo.textContent = '  ' + r.text; } }); if (view.queue) { view.queue.textContent = (S.state && S.state.queue) || ''; } },
  clone: function () {
    api('GET', 'golden').then(function (r) {
      if (!view.golden) { return; }
      if (!Object.keys(view.types).length) { (r.types || []).forEach(function (t) { var c = check(t.title, true); view.types[t.id] = c.input; view.typeBox.appendChild(c.el); }); }
      view.golden.set(r.items || []);
    });
    api('GET', 'clone').then(function (r) { if (view.res) { view.res.set(r.rows || []); } });
    var s = selIds(); if (s.length) { api('GET', 'backups?tenant=' + encodeURIComponent(s[0])).then(function (r) { if (view.bk) { view.bk.set(r.backups || []); } }); } else if (view.bk) { view.bk.set([]); }
  },
  azure: function () { api('GET', 'azure/ready').then(function (r) { if (view.az) { view.az.textContent = r.ready ? 'Remediation and rollback scripts are ready.' : 'Audit is ready. Remediation/rollback also need these files in vendor\\azure (part of your original script package): ' + (r.missing || []).join(', '); } }); },
  assessment: function () {
    api('GET', 'secassess').then(function (r) { if (view.sa) { view.sa.set(r.rows || []); } });
    api('GET', 'zt/status').then(function (r) {
      if (!view.zst) { return; } var s = r.status; view.zst.textContent = '';
      view.zst.appendChild(el('h2', { text: s.Ready ? 'Assessment engine ready' : 'Assessment engine bundle needed' })); view.zst.appendChild(note(s.Message, s.Ready ? '' : 'warn'));
      if (!s.Ready) { view.zst.appendChild(el('div', { class: 'toolbar' }, [btn('Build the engine bundle (one time, needs internet)', 'primary', function () { act('zt/build'); }), el('span', { class: 'muted', text: 'Or run the "Build assessment engine bundle" GitHub Action and pull the result.' })])); }
      else { view.zst.appendChild(el('div', { class: 'kv' }, [el('b', { text: 'Engine version' }), el('span', { text: s.Version }), el('b', { text: 'Built' }), el('span', { text: s.BuiltUtc }), el('b', { text: 'Needs PowerShell' }), el('span', { text: s.RequiredPwsh })])); view.zst.appendChild(el('div', { class: 'toolbar', style: 'margin-top:10px' }, [btn('Rebuild / update bundle', '', function () { act('zt/build'); })])); }
    });
  },
  settings: function () {
    api('GET', 'settings').then(function (r) {
      if (!view.set) { return; } view.set.textContent = '';
      view.set.appendChild(el('div', { class: 'kv' }, [el('b', { text: 'Data folder' }), el('span', { text: r.dataDir }), el('b', { text: 'PowerShell' }), el('span', { text: r.pwsh })]));
      view.set.appendChild(el('p', { class: 'muted', text: 'Security: sign-in tokens live in memory only. Customer data is stored under your Windows profile. This page is served only to this computer (127.0.0.1) with a per-session secret.' }));
      view.set.appendChild(el('div', { class: 'toolbar' }, [btn('Open data folder', '', function () { api('POST', 'openfolder', { what: 'data' }); }), btn('Edit thresholds (config\\app.json)', '', function () { api('POST', 'openconfig', {}); }), btn('Quit ALSecuro', 'danger', function () { modal('Quit ALSecuro', 'Stop the local server and close the tool? Running jobs will be cancelled.', { ok: 'Quit' }).then(function (ok) { if (ok) { api('POST', 'quit', {}).then(function () { document.body.textContent = 'ALSecuro has stopped. You can close this tab.'; }); } }); })]));
    });
    api('GET', 'log?pos=0').then(function (r) { var b = $('#logbox'); if (b) { b.textContent = r.text; b.scrollTop = b.scrollHeight; S.logPos = r.pos; } });
  }
};

/* ---------- boot ---------- */
buildNav();
$('#themebtn').textContent = document.documentElement.getAttribute('data-theme') === 'dark' ? 'Light mode' : 'Dark mode';
$('#themebtn').onclick = function () { setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); };
$('#selchip').onclick = function () { location.hash = '#customers'; };
window.addEventListener('hashchange', function () { show(location.hash.replace('#', '')); });
api('GET', 'state').then(function (r) { S.state = r; (r.jobs || []).forEach(function (j) { S.seen[j.id] = true; }); show(location.hash.replace('#', '') || 'home'); updateChrome(); poll(); });
})();
