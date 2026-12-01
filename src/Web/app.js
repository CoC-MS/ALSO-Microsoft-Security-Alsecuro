(function () {
'use strict';
var S = { state: null, selected: {}, page: 'home', seen: {}, first: true, cache: {}, timer: null, autoAlerts: null, logPos: 0, ui: {}, uiPatch: {}, uiTimer: null, alertSeq: null };
var PAGES = [['home', 'Home'], ['dashboard', 'Dashboard'], ['customers', 'Customers'], ['assessment', 'Assessment'], ['reports', 'Reports'], ['docs', 'Documentation'], ['alerts', 'Alerts'], ['vulns', 'Vulnerabilities'], ['packages', 'ALSO policy templates'], ['clone', 'Clone & Backup'], ['deepscan', 'Deep scan'], ['security', 'Security'], ['settings', 'Settings']];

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
  if (/^(critical|high|bad|failed|expired|gap|non-compliant|drifted|missing|error|unreadable|sign-in needed|re-auth|partner|no)/.test(v)) { return 'badge b-bad'; }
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
function waitJobs(prefix, minMs) {
  return new Promise(function (resolve) {
    var t0 = Date.now(), seen = false;
    (function wait() {
      api('GET', 'state').then(function (s) {
        S.state = s; var run = (s.jobs || []).filter(function (j) { return j.name.indexOf(prefix) === 0 && j.state === 'running'; }).length;
        if (run) { seen = true; }
        if ((!run && (seen || Date.now() - t0 > (minMs || 4000))) || Date.now() - t0 > 300000) { resolve(!run); } else { setTimeout(wait, 1500); }
      });
    })();
  });
}
function ensureWrite(ids, scopes) {
  toast('A Microsoft sign-in window opens - sign in with an admin of the customer to allow this change.');
  return api('POST', 'writesignin', { tenantIds: ids, scopes: scopes || [], confirmed: true }).then(function () {
    return waitJobs('Enable changes').then(function () {
      return api('GET', 'state').then(function (s) { S.state = s; return (s.customers || []).filter(function (c) { return ids.indexOf(c.tenantId) >= 0; }).every(function (c) { return c.write; }); });
    });
  });
}
function ensureScopes(r) {
  var msg = 'To read ' + (r.sections || []).join(', ') + ' for ' + (r.names || []).join(', ') + ', ALSecuro needs these additional read-only permissions. They are requested only now, because this section needs them:\n\n' + (r.scopes || []).join('\n') + '\n\nA Microsoft sign-in window opens - an admin of the customer approves them once.';
  return modal('More permissions needed', msg, { ok: 'Approve permissions', cancel: 'Not now' }).then(function (ok) {
    if (!ok) { return false; }
    return api('POST', 'extend', { tenantIds: r.tenantIds, scopes: r.scopes }).then(function () { return waitJobs('More permissions'); }).then(function () { return true; });
  });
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
                else if (st && st.Registered && !st.NeedsUpdate && (!job || job.state !== 'running')) { resolve({ ok: true }); }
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
        return new Promise(function (resolve) { var t0 = Date.now(); (function wait() { api('GET', 'state').then(function (s) { var rows = (s.customers || []).filter(function (c) { return r.tenantIds.indexOf(c.tenantId) >= 0; }); if (rows.length && rows.every(function (c) { return c.azureWrite; })) { resolve(true); } else if (Date.now() - t0 > 300000) { resolve(false); } else { setTimeout(wait, 1500); } }); })(); });
      }).then(function (ok) { return ok ? act(path, body) : null; });
    }
    if (r && r.needsVcRedist) {
      return modal('One more component is needed', 'The deep scan needs the Microsoft Visual C++ Redistributable (a standard Microsoft runtime). ALSecuro can download it from Microsoft, check its signature and install it. Windows will ask for administrator approval once. After that, start the deep scan again.', { ok: 'Install now', cancel: 'Not now' }).then(function (ok) {
        if (!ok) { return null; } toast('Installing - approve the Windows administrator prompt.');
        return api('POST', 'zt/vcredist', { confirmed: true }).then(function () { return waitJobs('Install Visual C++').then(function () { return api('GET', 'state').then(function (s) { var j = (s.jobs || []).filter(function (x) { return x.name.indexOf('Install Visual C++') === 0; })[0]; if (j && j.state === 'failed') { toast('Install failed: ' + j.error, true); return null; } toast('Installed. Starting the deep scan...'); return act(path, body); }); }); });
      });
    }
    if (r && r.needsScopes) {
      return ensureScopes(r).then(function (ok) {
        if (ok) { return act(path, body); }
        if (path === 'assess' && !body.limitToGranted) { body.limitToGranted = true; toast('Sections that need more permissions are skipped.'); return act(path, body); }
        return null;
      });
    }
    if (r && r.needsWrite) { return ensureWrite(r.tenantIds, r.scopes).then(function (ok) { if (!ok) { toast('The sign-in was not completed.', true); return null; } return act(path, body); }); }
    if (r && r.needsConfirm) { return modal('Please confirm', r.message).then(function (ok) { if (!ok) { return null; } body.confirmed = true; return api('POST', path, body).then(function (r2) { if (r2 && r2.needsWrite) { return ensureWrite(r2.tenantIds, r2.scopes).then(function (ok) { return ok ? act(path, body) : null; }); } return handle(r2); }); }); }
    return handle(r);
  });
}
function handle(r) { if (r && r.ok === false) { toast(r.error || 'The action failed.', true); } else if (r && r.message) { toast(r.message); } poll(); return r; }
function persistSelected() { saveUi({ selected: selIds() }); }
function selIds() { return Object.keys(S.selected).filter(function (k) { return S.selected[k]; }); }
function needSel() { var s = selIds(); if (!s.length) { toast('Select one or more customers on the Customers page first.', true); } return s; }
function btn(label, cls, fn, extra) { return el('button', { class: 'btn ' + (cls || ''), text: label, onclick: fn, type: 'button', disabled: !!(extra && extra.disabled) }); }
function check(label, checked, id) { var i = el('input', { type: 'checkbox', id: id || null }); i.checked = !!checked; return { input: i, el: el('label', {}, [i, document.createTextNode(label)]) }; }
function card(kids, cls) { return el('div', { class: 'card ' + (cls || '') }, kids); }
function heading(eyebrow, title, sub) { return el('div', {}, [el('div', { class: 'eyebrow', text: eyebrow }), el('h1', { text: title }), sub ? el('p', { class: 'sub', text: sub }) : null]); }
function saveUi(patch) {
  Object.keys(patch).forEach(function (k) { S.ui[k] = patch[k]; S.uiPatch[k] = patch[k]; });
  clearTimeout(S.uiTimer);
  S.uiTimer = setTimeout(function () { var p = S.uiPatch; S.uiPatch = {}; api('POST', 'uistate', p); }, 600);
}
function uiField(key, input) { var f = S.ui.fields || {}; if (f[key]) { input.value = f[key]; } input.addEventListener('change', function () { var o = S.ui.fields || {}; o[key] = input.value; saveUi({ fields: o }); }); return input; }
function openLink(href) { return el('a', { href: href, target: '_blank', rel: 'noopener noreferrer' }); }
function note(text, cls) { return el('div', { class: 'note ' + (cls || ''), text: text }); }

/* ---------- table component (all cell text via textContent) ---------- */
function makeTable(o) {
  var st = { sort: null, dir: 1, q: '', sel: {}, rows: [] };
  var wrap = el('div', { class: 'card flush' });
  var bar = el('div', { class: 'tablebar' }); var search = el('input', { type: 'text', placeholder: 'Search...' }); var count = el('span', { class: 'muted' });
  if (o.search !== false) { bar.appendChild(search); bar.appendChild(count); wrap.appendChild(bar); }
  var tw = el('div', { class: 'tw' }); if (o.max && !o.fill) { tw.style.maxHeight = 'max(' + o.max + 'px, 38vh)'; } wrap.appendChild(tw);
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
        if (c.render) { c.render(td, r); tr.appendChild(td); return; }
        if (c.f) { v = c.f(v, r); }
        if (c.t === 'badge') { if (v !== null && v !== undefined && v !== '') { td.appendChild(el('span', { class: badgeClass(v), text: String(v) })); } }
        else if (c.t === 'score') { if (v === null || v === undefined || v === '') { td.appendChild(el('span', { class: 'muted', text: 'not assessed' })); } else { td.appendChild(el('span', { class: 'score ' + (v >= 80 ? 'ok' : v >= 60 ? 'warn' : 'bad'), text: String(v) })); } }
        else if (c.pre) { td.className += ' pre'; td.textContent = v === null || v === undefined ? '' : String(v); }
        else if (c.t === 'link') { if (v && /^https:\/\//.test(v)) { td.appendChild(el('a', { href: v, target: '_blank', rel: 'noopener noreferrer', text: 'Open' })); } }
        else if (v === true) { td.textContent = 'Yes'; } else if (v === false) { td.textContent = 'No'; } else if (v !== null && v !== undefined) { td.textContent = fmtLocal(String(v)); }
        tr.appendChild(td);
      });
      tr.onclick = function () { if (!o.select) { return; } if (o.select === 'single') { st.sel = {}; st.sel[r[o.key]] = true; } else if (st.sel[r[o.key]]) { delete st.sel[r[o.key]]; } else { st.sel[r[o.key]] = true; } changed(); draw(); };
      tb.appendChild(tr);
    });
    t.appendChild(tb); tw.appendChild(t);
  }
  function changed() { if (o.onChange) { o.onChange(Object.keys(st.sel)); } }
  search.oninput = function () { st.q = search.value.toLowerCase(); draw(); };
  var api2 = { el: wrap, set: function (rows) { st.rows = rows || []; var keep = {}; st.rows.forEach(function (r) { if (st.sel[r[o.key]]) { keep[r[o.key]] = true; } }); st.sel = keep; draw(); }, selected: function () { return Object.keys(st.sel); }, setSelected: function (ids) { st.sel = {}; ids.forEach(function (i) { st.sel[i] = true; }); draw(); }, selectedRows: function () { return st.rows.filter(function (r) { return st.sel[r[o.key]]; }); }, selectWhere: function (fn) { st.sel = {}; visible().forEach(function (r) { if (fn(r)) { st.sel[r[o.key]] = true; } }); changed(); draw(); }, selectAll: function () { visible().forEach(function (r) { st.sel[r[o.key]] = true; }); changed(); draw(); } };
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
  var n = selIds().length; $('#selchip').textContent = n + ' customer' + (n === 1 ? '' : 's') + ' selected'; Array.prototype.forEach.call(document.querySelectorAll('.selbar-n'), function (x) { x.textContent = n + ' selected'; });
  $('#syncstatus').textContent = s.sync;
  var bn = $('#banner'); var pu = s.policyUpdates || [];
  if (pu.length) { bn.classList.remove('hidden'); bn.textContent = ''; bn.appendChild(el('span', { text: 'Updated policies are available on GitHub: ' + pu.join(', ') + '. ' })); bn.appendChild(btn('Update now', 'sm primary', function () { act('sync', { force: true }); })); } else { bn.classList.add('hidden'); }
  var pr = s.progress || {}; var running = (s.jobs || []).filter(function (j) { return j.state === 'running'; });
  $('#progressfill').style.width = running.length ? (pr.value > 0 ? pr.value : 35) + '%' : '0';
  var tray = $('#jobtray'); tray.textContent = '';
  running.forEach(function (j) { tray.appendChild(el('div', { class: 'job' }, [el('b', {}, [el('span', { class: 'spin' }), document.createTextNode(j.name)]), el('span', { class: 'muted', text: pr.text || 'working...' })])); });
  if (s.queue && /^(Running|Queued)/.test(s.queue)) { tray.appendChild(el('div', { class: 'job' }, [el('b', { text: 'Console queue' }), el('span', { class: 'muted', text: s.queue })])); }
  var al = S.cache.alertsHigh; $$nav('alerts', al ? 'Alerts (' + al + ')' : 'Alerts');
}
function $$nav(p, label) { var a = $('#nav a[data-p="' + p + '"]'); if (a) { a.textContent = label; } }
function setTheme(t) { document.documentElement.setAttribute('data-theme', t); try { localStorage.setItem('aso-theme', t); } catch (e) { } $('#themebtn').textContent = t === 'dark' ? 'Light mode' : 'Dark mode'; saveUi({ theme: t }); }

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
    if (r.alertSeq !== undefined) {
      if (S.alertSeq !== null && r.alertSeq > S.alertSeq) {
        (r.newAlerts || []).slice(-3).forEach(function (a) { toast('New ' + a.Severity + ' alert - ' + a.Tenant + ': ' + a.Title, true); try { if (window.Notification && Notification.permission === 'granted') { new Notification('ALSecuro - ' + a.Tenant, { body: a.Title }); } } catch (e) { } });
        document.title = '(' + (r.alertSeq - S.alertSeq) + ') ALSecuro'; if (S.page === 'alerts' || S.page === 'dashboard') { refreshPage(); }
      }
      S.alertSeq = r.alertSeq;
    }
    if (finished || S.page === 'customers' || S.page === 'home') { refreshPage(); }
    S.timer = setTimeout(poll, r.busy ? 1000 : 4000);
  }).catch(function () { S.timer = setTimeout(poll, 5000); });
}

/* ---------- pages ---------- */
var view = {};
function show(p) {
  if (!PAGES.some(function (x) { return x[0] === p; })) { p = 'home'; }
  S.page = p; saveUi({ page: p }); document.title = 'ALSecuro by ALSO Group';
  Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) { a.classList.toggle('on', a.getAttribute('data-p') === p); });
  var main = $('#main'); main.textContent = ''; view = {}; S.cache.custSig = null; S.cache.repSig = null; S.cache.dsSig = null; S.cache.dsel2 = null; S.cache.cselSig = null; (pageBuilders[p] || pageBuilders.home)(main); refreshPage();
  if (S.autoAlerts) { clearInterval(S.autoAlerts); S.autoAlerts = null; }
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
function openCustomerPicker() {
  var rows = customerRows(); var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
  box.appendChild(el('h3', { text: 'Choose customers' })); var q = el('input', { type: 'text', placeholder: 'Search customers...', style: 'width:100%;margin:6px 0' }); box.appendChild(q);
  var list = el('div', { class: 'pickerlist' }); var cbs = [];
  rows.forEach(function (c) { var cb = el('input', { type: 'checkbox' }); cb.checked = !!S.selected[c.tenantId]; cbs.push({ cb: cb, c: c, row: null }); var row = el('label', { class: 'pickrow' }, [cb, el('span', { text: c.name }), el('span', { class: 'muted', text: '  ' + c.domain + (c.plan ? ' - ' + c.plan : '') })]); cbs[cbs.length - 1].row = row; list.appendChild(row); });
  if (!rows.length) { list.appendChild(el('p', { class: 'muted', text: 'No customers yet - add them on the Customers page.' })); }
  q.oninput = function () { var t = q.value.toLowerCase(); cbs.forEach(function (x) { x.row.style.display = (x.c.name + ' ' + x.c.domain).toLowerCase().indexOf(t) >= 0 ? '' : 'none'; }); };
  box.appendChild(list);
  function done() { S.selected = {}; cbs.forEach(function (x) { if (x.cb.checked) { S.selected[x.c.tenantId] = true; } }); persistSelected(); updateChrome(); ov.remove(); refreshPage(); }
  box.appendChild(el('div', { class: 'mactions' }, [btn('Select all', 'ghost', function () { cbs.forEach(function (x) { if (x.row.style.display !== 'none') { x.cb.checked = true; } }); }), btn('Select none', 'ghost', function () { cbs.forEach(function (x) { x.cb.checked = false; }); }), btn('Done', 'primary', done)]));
  document.body.appendChild(ov); q.focus();
}
function selBar() { var b = el('div', { class: 'selbar' }, [el('span', {}, [document.createTextNode('Customers: '), el('b', { class: 'selbar-n', text: String(selIds().length) + ' selected' })]), btn('Choose customers...', 'sm', openCustomerPicker)]); return b; }
function makeTSView() {
  var st = { rows: [], sel: {}, choice: {}, manual: [] }; var wrap = el('div', { class: 'planview' });
  function draw() {
    wrap.textContent = '';
    if (!st.rows.length) { wrap.appendChild(el('div', { class: 'empty', text: 'Loading...' })); return; }
    var areas = [], by = {}; st.rows.forEach(function (r) { if (!by[r.area]) { by[r.area] = []; areas.push(r.area); } by[r.area].push(r); });
    areas.forEach(function (a) {
      var rows = by[a]; var det = el('details', { class: 'psolution' }); det.setAttribute('open', '');
      var acb = el('input', { type: 'checkbox' }); acb.onclick = function (e) { e.stopPropagation(); }; acb.onchange = function () { rows.forEach(function (r) { if (acb.checked) { st.sel[r.id] = true; } else { delete st.sel[r.id]; } }); draw(); };
      det.appendChild(el('summary', {}, [acb, el('b', { text: a }), el('span', { class: 'muted', text: '  ' + rows.length + ' setting(s)' })]));
      var tb = el('table', { class: 'ptable' });
      rows.forEach(function (r) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = !!st.sel[r.id]; cb.onchange = function () { if (cb.checked) { st.sel[r.id] = true; } else { delete st.sel[r.id]; } };
        var sel = el('select', {}, [el('option', { value: 'recommended', text: r.recommended + ' (recommended)' }), el('option', { value: 'alternative', text: r.alternative })]); sel.value = st.choice[r.id] || 'recommended'; sel.onchange = function () { st.choice[r.id] = sel.value; };
        tb.appendChild(el('tr', {}, [el('td', { class: 'cb' }, [cb]), el('td', { text: r.title }), el('td', {}, [sel]), el('td', { class: 'muted', text: r.state })]));
      });
      det.appendChild(tb); wrap.appendChild(det);
      var n = rows.filter(function (r) { return st.sel[r.id]; }).length; acb.checked = n === rows.length; acb.indeterminate = n > 0 && n < rows.length;
    });
    if (st.manual.length) {
      var md = el('details', { class: 'psolution' }); md.appendChild(el('summary', {}, [el('b', { text: 'Portal-only settings (manual steps)' }), el('span', { class: 'muted', text: '  ' + st.manual.length + ' - Microsoft offers no API for these' })]));
      var mt = el('table', { class: 'ptable' }); st.manual.forEach(function (x) { mt.appendChild(el('tr', {}, [el('td', { text: x.area }), el('td', {}, [el('b', { text: x.title })]), el('td', { class: 'muted', text: x.how })])); }); md.appendChild(mt); wrap.appendChild(md);
    }
  }
  return { el: wrap, set: function (rows, manual) { st.rows = rows || []; st.manual = manual || []; draw(); }, selected: function () { return Object.keys(st.sel); }, choice: function (id) { return st.choice[id] || 'recommended'; }, selectAll: function () { st.rows.forEach(function (r) { st.sel[r.id] = true; }); draw(); } };
}
function openCustomerPickerPlaceholder() { }
function buildSolutionMenu(rows) {
  var menu = view.menu; menu.textContent = ''; var fams = {}, order = [];
  rows.forEach(function (r) { if (!fams[r.family]) { fams[r.family] = { id: r.family, title: r.title, tiers: [] }; order.push(r.family); } fams[r.family].tiers.push({ tier: r.tier, files: r.deployable, version: r.version }); });
  var groups = [['Identity and access', ['ConditionalAccess']], ['Windows', ['Windows', 'AIWindows11']], ['Apple (macOS, iOS, iPadOS)', ['MacOS', 'iOS']], ['Android', ['Android']], ['Servers and Linux', ['WindowsServer', 'LinuxServer', 'LinuxDesktop']]];
  var used = {}; groups.forEach(function (g) { g[1].forEach(function (f) { used[f] = true; }); }); var rest = order.filter(function (f) { return !used[f]; }); if (rest.length) { groups.push(['Other', rest]); }
  groups.forEach(function (g) {
    var ids = g[1].filter(function (f) { return fams[f]; }); if (!ids.length) { return; }
    var box = el('div', { class: 'solgroup' }); box.appendChild(el('h3', { text: g[0] })); var grid = el('div', { class: 'solgrid' });
    ids.forEach(function (f) {
      var fam = fams[f]; var cur = view.solSel[f] || { on: false, tier: 'auto' }; view.solSel[f] = cur;
      var cb = el('input', { type: 'checkbox' }); cb.checked = !!cur.on; cb.onchange = function () { cur.on = cb.checked; saveUi({ sol: view.solSel }); };
      var sel = el('select', {}, [el('option', { value: 'auto', text: 'Tier from licence (recommended)' })].concat(fam.tiers.map(function (t) { return el('option', { value: t.tier, text: 'Tier ' + t.tier + ' - ' + t.files + ' policies' }); }))); sel.value = cur.tier || 'auto'; sel.onchange = function () { cur.tier = sel.value; saveUi({ sol: view.solSel }); };
      grid.appendChild(el('div', { class: 'solcard' }, [el('label', { class: 'solhead' }, [cb, el('b', { text: fam.title })]), sel]));
    });
    box.appendChild(grid); menu.appendChild(box);
  });
}
function planCategory(t) {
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
      tdet.appendChild(el('summary', {}, [tids.length ? selCb(tids, 'Select everything missing for this customer') : null, el('b', { text: tn }), el('span', { class: 'muted', text: '  ' + trows.filter(function (r) { return r.state === 'Missing'; }).length + ' not deployed, ' + trows.filter(function (r) { return r.state === 'InDesiredState'; }).length + ' already in tenant' })]));
      var byF = groupBy(trows, function (r) { return r.family + '|' + r.tier; });
      byF.ord.forEach(function (fk) {
        var frows = byF.m[fk]; var first = frows[0]; var skipped = frows.filter(function (r) { return r.state === 'Skipped'; })[0];
        var miss = frows.filter(function (r) { return r.state === 'Missing'; }).length, have = frows.filter(function (r) { return r.state === 'InDesiredState'; }).length, diff = frows.filter(function (r) { return r.state === 'Drifted'; }).length;
        var key = 'f|' + tn + '|' + fk; var fdet = el('details', { class: 'psolution' }); if (st.open[key] === true) { fdet.setAttribute('open', ''); } fdet.ontoggle = function () { st.open[key] = fdet.open; };
        var fids = frows.filter(planSelectable).map(function (r) { return r.id; });
        var title = (first.familyTitle || first.family) + (first.tier ? ' - ' + first.tier : '');
        if (skipped) { fdet.appendChild(el('summary', {}, [el('b', { text: title }), el('span', { class: 'muted', text: '  Not applicable: ' + skipped.detail })])); tdet.appendChild(fdet); return; }
        fdet.appendChild(el('summary', {}, [fids.length ? selCb(fids, 'Select all missing in this solution') : null, el('b', { text: title }), el('span', { class: 'muted', text: '  ' + miss + ' not deployed, ' + have + ' already in tenant' + (diff ? ', ' + diff + ' differ' : '') })]));
        var byC = groupBy(frows, function (r) { return planCategory(r.type).join('|'); }); byC.ord.sort();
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
function deployDialog(rows) {
  rows = rows.filter(function (r) { return r.state === 'Missing' || (r.state === 'Drifted' && r.type !== 'ConditionalAccessPolicy'); });
  var nDrift = rows.filter(function (r) { return r.state === 'Drifted'; }).length;
  if (!rows.length) { toast('Select rows that are "Not deployed" first (or click Select all missing).', true); return; }
  var by = {}; rows.forEach(function (r) { (by[r.tenantId] = by[r.tenantId] || { name: r.tenant, rows: [] }).rows.push(r); });
  var cust = {}; customerRows().forEach(function (c) { cust[c.tenantId] = c; });
  var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
  function close() { ov.remove(); }
  box.appendChild(el('h3', { text: 'Deploy ' + rows.length + ' polic' + (rows.length === 1 ? 'y' : 'ies') + ' to ' + Object.keys(by).length + ' customer(s)' }));
  box.appendChild(note('Conditional Access policies are created OFF. Intune policies are created unassigned. Nothing is deleted. Groups and named locations the policies need are created automatically. A restore point is saved so you can undo.' + (nDrift ? ' ' + nDrift + ' existing polic' + (nDrift === 1 ? 'y' : 'ies') + ' that differ from the JSON will be UPDATED (the previous settings are saved in the restore point).' : '')));
  var t = el('table', { class: 'kvt' });
  Object.keys(by).forEach(function (id) {
    var g = by[id]; var ca = g.rows.filter(function (r) { return r.type === 'ConditionalAccessPolicy'; }).length; var intune = g.rows.filter(function (r) { return /^(Intune|AppProtection|Autopilot|Enrollment|Platform|Health|Driver|Update|Notification|AppConfig)/.test(r.type); }).length; var other = g.rows.length - ca - intune;
    var c = cust[id] || {}; var cell = el('td', {});
    cell.appendChild(el('span', { class: 'badge ' + (c.write ? 'b-ok' : ''), text: c.write ? 'Sign-in ready' : 'Asks for sign-in when you deploy' }));
    t.appendChild(el('tr', {}, [el('th', { text: g.name }), el('td', { text: g.rows.length + ' policies: ' + ca + ' Conditional Access (off), ' + intune + ' Intune (unassigned)' + (other ? ', ' + other + ' groups / locations' : '') }), cell]));
  });
  box.appendChild(t);
  var bgIn = uiField('bg', el('input', { type: 'text', placeholder: 'Break-glass group id (GUID) to exclude from new Conditional Access policies - optional', style: 'width:100%;margin-top:10px' })); box.appendChild(bgIn);
  var caSel = el('select', { style: 'margin-top:10px' }, [el('option', { value: 'off', text: 'Conditional Access policies: create OFF (recommended)' }), el('option', { value: 'report', text: 'Conditional Access policies: create in report-only' })]); box.appendChild(caSel);
  function go(dry) { var body = { rowIds: rows.map(function (r) { return r.id; }), dry: dry, bg: bgIn.value.trim(), caState: caSel.value, includeDrifted: nDrift > 0 }; if (!dry) { body.confirmed = true; } close(); act('pkg/apply', body); }
  box.appendChild(el('div', { class: 'mactions' }, [btn('Cancel', 'ghost', close), btn('Preview (no changes)', '', function () { go(true); }), btn('Deploy now', 'primary', function () { go(false); })]));
  document.body.appendChild(ov);
}
function portalLinks(tid) { return [['Entra', 'https://entra.microsoft.com/' + tid], ['Intune', 'https://intune.microsoft.com/' + tid], ['Defender', 'https://security.microsoft.com/?tid=' + tid], ['Azure', 'https://portal.azure.com/' + tid]]; }
function portalCell(td, r) { var tid = r.tenantId; if (!tid || /^[0-9a-f-]{36}$/i.test(tid) === false) { return; } portalLinks(tid).forEach(function (p) { td.appendChild(el('a', { href: p[1], target: '_blank', rel: 'noopener noreferrer', class: 'plink', text: p[0], onclick: function (e) { e.stopPropagation(); } })); }); }
function rowPortalCell(td, r) { if (r.portal && /^https:\/\/(entra|intune)\.microsoft\.com\//.test(r.portal)) { td.appendChild(el('a', { href: r.portal, target: '_blank', rel: 'noopener noreferrer', class: 'plink', text: 'Open in portal', onclick: function (e) { e.stopPropagation(); } })); } }
function showConsentLinks(ids) {
  api('GET', 'apps/consent?tenants=' + encodeURIComponent(ids.join(','))).then(function (r) {
    if (!r || r.ok === false) { toast((r && r.error) || 'Could not build the links.', true); return; }
    if (!r.registered) { toast('Register the ALSecuro apps first (Security page).', true); return; }
    var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wide' }); ov.appendChild(box);
    box.appendChild(el('h3', { text: 'Approval links' })); box.appendChild(el('p', { class: 'muted', text: 'A Global Administrator of the customer opens each link once and approves. The apps then show up in the customer\u2019s Entra admin center under Enterprise applications. GDAP customers: use Grant access instead.' }));
    var txt = []; (r.rows || []).forEach(function (c) { txt.push('# ' + c.tenant); (c.links || []).forEach(function (l) { txt.push(l.Name + ': ' + l.Url); }); txt.push(''); });
    var ta = el('textarea', { style: 'width:100%;height:240px;font-family:monospace;font-size:12px' }); ta.value = txt.join('\n'); box.appendChild(ta);
    box.appendChild(el('div', { class: 'mactions' }, [btn('Copy', 'ghost', function () { ta.select(); try { document.execCommand('copy'); toast('Copied.'); } catch (e) { } }), btn('Close', 'primary', function () { ov.remove(); })]));
    document.body.appendChild(ov);
  });
}
function openReport(id) { var w = window.open('about:blank', '_blank'); api('POST', 'report', { tenantId: id }).then(function (r) { if (r && r.ok !== false && r.url) { w.location = r.url + '#theme=' + document.documentElement.getAttribute('data-theme'); } else { if (w) { w.close(); } toast((r && r.error) || 'No report yet.', true); } }); }
function reportCell(td, r) { td.appendChild(btn('Read full report', 'sm', function (e) { e.stopPropagation(); openReport(r.tenantId); })); }
function showReport(id) {
  api('POST', 'report', { tenantId: id }).then(function (r) {
    if (!view.repbox) { return; }
    if (r && r.ok !== false && r.url) { view.repbox.style.display = ''; view.repframe.src = r.url + '#embed=1&theme=' + document.documentElement.getAttribute('data-theme'); view.repbar.textContent = ''; view.repbar.appendChild(btn('Open in new tab', '', function () { openReport(id); })); }
    else { view.repbox.style.display = 'none'; toast((r && r.error) || 'No report yet.', true); }
  });
}
function clickTile(label, value, cls, action, small) {
  var t = el('div', { class: 'tile click ' + (small ? 'small ' : '') + (cls || ''), tabindex: '0', role: 'button', title: 'Click for details' }, [el('div', { class: 'v', text: String(value) }), el('div', { class: 'l', text: label }), el('div', { class: 'hint', text: 'Click for details' })]);
  var go = function () { dashDetail(label, action); }; t.onclick = go; t.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
  return t;
}
function dashDetail(label, action) {
  var box = view.ddetail; if (!box) { return; } var d = view.dlast || {};
  function show(title, tbl, extra) { box.textContent = ''; box.appendChild(el('div', { class: 'detailhead' }, [el('h2', { text: title }), btn('Close', 'sm', function () { box.textContent = ''; })])); if (extra) { box.appendChild(extra); } box.appendChild(tbl.el); box.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }
  if (action === 'customers') { view.dcust.el.scrollIntoView({ behavior: 'smooth' }); return; }
  if (action === 'alerts') { view.dalertsBox.scrollIntoView({ behavior: 'smooth' }); return; }
  if (action === 'reauth') { var rr = (d.customers || []).filter(function (c) { return c.action; }); show(label, makeTable({ key: 'tenantId', search: false, columns: [{ k: 'name', l: 'Customer' }, { k: 'session', l: 'Sign-in', render: sessionCell }, { k: 'ageMinutes', l: 'Last data', f: function (v) { return ageText(v); } }], rows: rr, empty: 'Every customer is signed in.' })); return; }
  if (action.indexOf('f:') === 0) { var sev = action.slice(2); var fr = (d.attention || []).filter(function (x) { return x.severity === sev; }).map(function (x, i) { x.k = i; return x; }); show(sev + ' findings by customer', makeTable({ key: 'k', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'area', l: 'Area' }, { k: 'title', l: 'Finding' }, { k: 'count', l: 'Items', num: true }, { k: 'detail', l: 'Detail' }, { k: 'rec', l: 'What to do' }, { k: 'tenantId', l: 'Report', render: reportCell }], rows: fr, empty: 'None.' })); return; }
  if (action.indexOf('drill:') === 0) {
    api('GET', 'drill?metric=' + encodeURIComponent(action.slice(6))).then(function (r) {
      if (!r || r.ok === false) { toast((r && r.error) || 'No details.', true); return; }
      var cols = [{ k: 'tenant', l: 'Customer' }].concat(r.columns || []).concat([{ k: 'tenantId', l: 'Report', render: reportCell }]);
      var rows = (r.rows || []).map(function (x, i) { x.k = i; return x; });
      show(r.title + ' - ' + rows.length + ' item(s)', makeTable({ key: 'k', max: 420, columns: cols, rows: rows, empty: 'Nothing found - or no assessment data yet. Run an assessment.' }));
    });
  }
}
function sessionCell(td, r) {
  td.appendChild(el('span', { class: badgeClass(r.session), text: r.session }));
  if (r.action === 'reauth') { td.appendChild(btn('Re-authenticate', 'sm', function (e) { e.stopPropagation(); act('reauth', { tenantId: r.tenantId }); })); }
  else if (r.action === 'consent') { td.appendChild(btn('Grant access', 'sm', function (e) { e.stopPropagation(); act('consent', { tenantIds: [r.tenantId] }); })); }
  else if (r.action === 'partner') { td.appendChild(btn('Partner sign-in', 'sm', function (e) { e.stopPropagation(); act('partner'); })); }
}
function ageText(v) { if (v === null || v === undefined || v === '') { return 'never'; } if (v < 2) { return 'just now'; } if (v < 60) { return v + ' min ago'; } if (v < 1440) { return Math.round(v / 60) + ' h ago'; } return Math.round(v / 1440) + ' d ago'; }
function hot(n, cls) { return function (td, r) { var v = r[n]; if (v === null || v === undefined || v === '') { td.textContent = '-'; return; } td.appendChild(el('span', { class: (v > 0 ? cls : 'zero'), text: String(v) })); }; }
var CUSTCOLS = [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }, { k: 'session', l: 'Sign-in', render: sessionCell }, { k: 'plan', l: 'Licence plan' }, { k: 'lastAssessed', l: 'Last assessed' }, { k: 'score', l: 'Health score', t: 'score' }, { k: 'critical', l: 'Critical', num: true }, { k: 'high', l: 'High', num: true }, { k: 'tenantId', l: 'Report', render: reportCell }];
var DASHCOLS = [{ k: 'name', l: 'Customer' }, { k: 'secureScore', l: 'Secure Score %', num: true, render: function (td, r) { var v = r.secureScore; if (v === null || v === undefined) { td.textContent = '-'; return; } td.appendChild(el('span', { class: 'score ' + (v >= 70 ? 'ok' : v >= 50 ? 'warn' : 'bad'), text: String(Math.round(v)) })); } }, { k: 'score', l: 'Health score', t: 'score' }, { k: 'critical', l: 'Critical', num: true, render: hot('critical', 'hotc') }, { k: 'high', l: 'High', num: true, render: hot('high', 'hoth') }, { k: 'alertsHigh', l: 'High alerts', num: true, render: hot('alertsHigh', 'hotc') }, { k: 'vulnCritical', l: 'Critical CVEs', num: true, render: hot('vulnCritical', 'hotc') }, { k: 'vulnHigh', l: 'High CVEs', num: true, render: hot('vulnHigh', 'hoth') }, { k: 'globalAdmins', l: 'Global admins (active)', num: true, render: hot('globalAdmins', 'hoth') }, { k: 'gaEligible', l: 'Global admins (eligible, PIM)', num: true }, { k: 'adminNoPhish', l: 'Admins w/o phishing-resistant MFA', num: true, render: hot('adminNoPhish', 'hotc') }, { k: 'permPriv', l: 'Permanent privileged roles', num: true, render: hot('permPriv', 'hoth') }, { k: 'criticalApps', l: 'Apps with critical permissions', num: true, render: hot('criticalApps', 'hotc') }, { k: 'appsOwners', l: 'Apps with owners', num: true }, { k: 'drift', l: 'Tenant settings off baseline', num: true }, { k: 'tsHigh', l: 'High-risk settings', num: true, render: hot('tsHigh', 'hotc') }, { k: 'mfaPct', l: 'MFA %', num: true }, { k: 'azure', l: 'Azure' }, { k: 'ageMinutes', l: 'Updated', f: function (v) { return ageText(v); } }, { k: 'plan', l: 'Licence plan' }, { k: 'tenantId', l: 'Report', render: reportCell }];

var pageBuilders = {
  home: function (m) {
    var hero = el('div', { class: 'hero homehero' }, [
      el('div', { class: 'eyebrow', text: 'MSP security console' }), el('h1', { text: 'Secure every customer tenant.' }),
      el('p', { class: 'sub', text: 'Add your customers, then work through three steps. Everything runs on this computer.' }),
      el('h2', { class: 'homeh', text: 'Add customers' }),
      el('div', { class: 'toolbar' }, [btn('Onboard with GDAP (partner sign-in)', 'primary big', function () { act('partner'); }), btn('Sign in directly to a customer', 'big', function () { act('signin'); }), el('a', { href: '#customers', class: 'muted homelink', text: 'Customer overview' }), btn('Try with demo data', 'sm', function () { act('demo').then(function () { location.hash = '#customers'; }); })]),
      el('p', { class: 'muted', id: 'homestatus' })]);
    m.appendChild(hero);
    var steps = el('div', { class: 'grid3' });
    [['1', 'Assess', 'Scan your tenants. New customers are assessed automatically, and everything refreshes in the background.', [['Assess all customers', 'primary', function () { act('assess', { all: true, skipSignedOut: true }); }], ['Open assessment', '', '#assessment']]],
     ['2', 'Defend', 'Read the results and monitor: critical findings first, Defender alerts across all customers, one report per customer.', [['Open dashboard', 'primary', '#dashboard'], ['Alerts', '', '#alerts'], ['Reports', '', '#reports']]],
     ['3', 'Remediate', 'Fix the gaps: deploy the ALSO policies and tenant-wide settings, with a preview first and undo for every change.', [['Fix gaps', 'primary', '#packages'], ['Clone and backup', '', '#clone']]]].forEach(function (x) {
      var btns = x[3].map(function (b) { return typeof b[2] === 'string' ? el('a', { class: 'btn ' + b[1], href: b[2], text: b[0] }) : btn(b[0], b[1], b[2]); });
      steps.appendChild(el('div', { class: 'card pillar step' }, [el('div', { class: 'stepno', text: x[0] }), el('h2', { text: x[1] }), el('p', { class: 'muted', text: x[2] }), el('div', { class: 'toolbar' }, btns)]));
    });
    m.appendChild(steps);
  },
  customers: function (m) {
    m.appendChild(heading('CUSTOMERS', 'Customers', 'Select the customers the other pages work on. Sign-ins are remembered encrypted on this PC (read-only) - see Settings for exactly where.'));
    m.appendChild(el('div', { class: 'toolbar' }, [btn('+ Sign in to a customer', 'primary', function () { act('signin'); }), btn('Partner sign-in (GDAP import)', '', function () { act('partner'); }), btn('Assess selected', '', function () { var s = needSel(); if (s.length) { act('assess', { tenantIds: s, skipSignedOut: true }); } }), btn('Assess all', '', function () { act('assess', { all: true, skipSignedOut: true }); }), btn('Load demo customers', '', function () { act('demo'); }), btn('Remove selected', 'danger', function () { var s = needSel(); if (s.length) { act('remove', { tenantIds: s }); } }), btn('Sign out everywhere', '', function () { act('signout'); }), btn('Approval links for customers', '', function () { var s = needSel(); if (s.length) { showConsentLinks(s); } })]));
    view.tbl = makeTable({ key: 'tenantId', select: 'multi', columns: CUSTCOLS, empty: 'No customers yet. Sign in to a customer, import your GDAP customers, or load the demo customers.', onChange: function (ids) { S.selected = {}; ids.forEach(function (i) { S.selected[i] = true; }); persistSelected(); updateChrome(); } });
    m.appendChild(view.tbl.el);
    view.custwarn = el('div'); m.appendChild(view.custwarn);
    m.appendChild(note('Direct customers that need a new sign-in show a Re-authenticate button. GDAP customers never need one - they use your partner sign-in.'));
  },
  dashboard: function (m) {
    var head = el('div', { class: 'dashhead' }, [heading('OVERVIEW', 'Security posture across your customers', null), el('div', { class: 'toolbar' }, [btn('Refresh now', 'primary', function () { act('assess', { all: true, skipSignedOut: true }); }), btn('Printable report', '', function () { api('POST', 'dashboard', {}).then(function (r) { if (r && r.url) { window.open(r.url, '_blank', 'noopener'); } }); }), btn('Reports folder', '', function () { api('POST', 'openfolder', { what: 'reports' }); })])]);
    m.appendChild(head);
    view.dstamp = el('p', { class: 'muted', text: 'Loading...' }); m.appendChild(view.dstamp);
    view.dtiles = el('div', { class: 'tiles wide' }); m.appendChild(view.dtiles);
    m.appendChild(el('h2', { text: 'Key risks across all customers' })); view.dkey = el('div', { class: 'tiles wide' }); m.appendChild(view.dkey);
    view.ddetail = el('div', { class: 'card detail' }); m.appendChild(view.ddetail);
    view.dalertsBox = el('div'); m.appendChild(view.dalertsBox);
    view.dalerts = makeTable({ key: 'k', search: false, max: 240, columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'title', l: 'Alert' }, { k: 'source', l: 'Source' }, { k: 'ageHours', l: 'Age (h)', num: true }, { k: 'status', l: 'Status', t: 'badge' }, { k: 'link', l: 'Defender', t: 'link' }], empty: 'No open high-severity alerts.' });
    view.dalertsBox.appendChild(el('h2', { text: 'Critical and high Defender alerts' })); view.dalertsBox.appendChild(view.dalerts.el);
    m.appendChild(el('h2', { text: 'Needs attention now - critical first' }));
    view.dattn = makeTable({ key: 'k', max: 360, columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'area', l: 'Area' }, { k: 'title', l: 'Finding' }, { k: 'count', l: 'Items', num: true }, { k: 'detail', l: 'Detail' }, { k: 'rec', l: 'What to do' }, { k: 'tenantId', l: 'Report', render: reportCell }], empty: 'No critical or high findings. Run an assessment to check again.' });
    m.appendChild(view.dattn.el);
    m.appendChild(el('h2', { text: 'Customers - highest risk first' }));
    view.dcust = makeTable({ key: 'tenantId', columns: DASHCOLS, empty: 'No customers yet. Add customers on the Customers page.' });
    m.appendChild(view.dcust.el);
  },
  packages: function (m) {
    m.appendChild(heading('POLICIES', 'Compare and deploy ALSO policies', 'Choose how to work with the tabs below: automatic by licence, pick solutions yourself, or import JSON files. Conditional Access policies are created OFF and Intune policies are created unassigned: nothing is switched on or assigned until you do it. Every deployment can be undone from Delete / undo.'));
    var lo = uiField('lic', el('input', { type: 'text', placeholder: 'e.g. BP+DefenderSuite' })), to = uiField('tier', el('input', { type: 'text', placeholder: 'e.g. ConditionalAccess:E5,Windows:BP' })); view.lo = lo; view.to = to;
    view.lic = el('div');
    view.recs = makeTable({ key: 'k', columns: [{ k: 'tenant', l: 'Customer' }, { k: 'family', l: 'Package family' }, { k: 'tier', l: 'Tier', t: 'badge' }, { k: 'support', l: 'Support', t: 'badge' }, { k: 'applicable', l: 'Applicable' }, { k: 'devices', l: 'Devices' }, { k: 'evidence', l: 'Matched licence (from guide)' }], empty: 'Select customers and click Detect licences.' });
    var impInfo = el('p', { class: 'muted', text: 'No folder imported yet.' }); var impBtn;
    var folderIn = el('input', { type: 'file', webkitdirectory: true, multiple: true, style: 'display:none' });
    folderIn.onchange = function () {
      var fl = Array.prototype.filter.call(folderIn.files, function (f) { return /\.json$/i.test(f.name); }); if (!fl.length) { toast('No JSON files in that folder.', true); return; }
      var name = (fl[0].webkitRelativePath || '').split('/')[0] || 'folder'; var out = [], done = 0, total = 0; fl.forEach(function (f) { total += f.size; }); if (total > 38 * 1024 * 1024) { toast('That folder is too large (over 38 MB).', true); return; }
      impInfo.textContent = 'Reading ' + fl.length + ' file(s)...';
      fl.forEach(function (f) { var rd = new FileReader(); rd.onload = function () { out.push({ path: f.webkitRelativePath || f.name, content: String(rd.result) }); if (++done === fl.length) { api('POST', 'pkg/import', { name: name, files: out }).then(function (r) { if (r && r.ok) { S.importId = r.importId; impInfo.textContent = 'Imported "' + name + '": ' + r.summary; toast('Folder imported. Now click Compare.'); } else { impInfo.textContent = (r && r.error) || 'Import failed.'; toast(impInfo.textContent, true); } }); } }; rd.readAsText(f); });
      folderIn.value = '';
    };
    impBtn = btn('Choose folder...', '', function () { folderIn.click(); });
    var cc = check('Also compare policy content (detect settings that differ from the JSON, not only missing policies)', false);
    var cc2 = check('Also compare policy content (recommended for imports)', true);
    view.menu = el('div', { class: 'solmenu' });
    view.solSel = S.ui.sol || {};
    function compare() {
      var s = needSel(); if (!s.length) { return; }
      var fam = [], ov = [];
      Object.keys(view.solSel).forEach(function (f) { var x = view.solSel[f]; if (x && x.on) { fam.push(f); if (x.tier && x.tier !== 'auto') { ov.push(f + ':' + x.tier); } } });
      if (!fam.length) { toast('Tick at least one solution (for example Windows) in the list.', true); return; }
      act('pkg/compare', { tenantIds: s, families: fam, tierOverride: ov.join(','), all: true, contentCompare: cc.input.checked });
    }
    function compareImport() { var s = needSel(); if (!s.length) { return; } if (!S.importId) { toast('Choose a folder first.', true); return; } act('pkg/compare', { tenantIds: s, importId: S.importId, contentCompare: cc2.input.checked }); }
    m.appendChild(card([el('h2', { text: 'Guided deployment' }), el('p', { class: 'muted', text: 'The easiest way: choose customers, choose what to deploy, review, preview and deploy - step by step with Next / Back and status messages.' }), el('div', { class: 'toolbar' }, [btn('Start guided deployment', 'primary', openDeployWizard), btn('Undo a deployment', '', function () { showPolicyTab('delete'); })])]));
    m.appendChild(selBar());
    var ccM = check('Also compare policy content (detect settings that differ from the JSON, not only missing policies)', false);
    function compareAuto() { var s = needSel(); if (!s.length) { return; } act('pkg/compare', { tenantIds: s, tierOverride: to.value.trim(), all: true, contentCompare: cc.input.checked }); }
    var P = {}; var PANELS = ['auto', 'manual', 'import', 'settings', 'fixes', 'delete', 'review', 'log'];
    PANELS.forEach(function (n) { P[n] = el('div', { class: 'ppanel', style: 'display:none' }); });
    function add(n, e) { P[n].appendChild(e); }
    var TABS = [['auto', 'Automatic - by licence', ['auto', 'review', 'log']], ['manual', 'Pick solutions manually', ['manual', 'review', 'log']], ['import', 'Import JSON files', ['import', 'review', 'log']], ['settings', 'Tenant-wide settings', ['settings', 'log']], ['fixes', 'Fixes from findings', ['fixes', 'log']], ['delete', 'Delete / undo', ['delete', 'log']]];
    var tabBar = el('div', { class: 'ptabs' }); var tabBtns = {};
    function showTab(n) { var t = TABS.filter(function (x) { return x[0] === n; })[0] || TABS[0]; PANELS.forEach(function (p) { P[p].style.display = t[2].indexOf(p) >= 0 ? '' : 'none'; }); TABS.forEach(function (x) { tabBtns[x[0]].classList.toggle('on', x[0] === t[0]); }); saveUi({ ptab: t[0] }); }
    TABS.forEach(function (x) { var bt = el('button', { class: 'ptab', type: 'button', text: x[1] }); bt.onclick = function () { showTab(x[0]); }; tabBtns[x[0]] = bt; tabBar.appendChild(bt); });
    m.appendChild(tabBar); PANELS.forEach(function (n) { m.appendChild(P[n]); });
    add('auto', card([el('h2', { text: 'Automatic scan based on licences' }), el('p', { class: 'muted', text: 'ALSecuro reads each selected customer’s Microsoft licences, picks the matching ALSO tier for every solution (Conditional Access, Windows, macOS, iOS, Android, servers ...) from the licensing guides in your GitHub repositories, and compares it with the tenant.' }), view.lic,
      el('div', { class: 'toolbar' }, [btn('Compare with ALSO policies', 'primary', compareAuto), cc.el]),
      el('details', {}, [el('summary', { text: 'Licence detection and overrides' }), el('div', { class: 'toolbar' }, [btn('Detect licences', '', function () { var s = needSel(); if (s.length) { act('lic/detect', { tenantIds: s, override: lo.value.trim() }); } }), el('label', {}, [document.createTextNode('Licence override '), lo]), el('label', { style: 'margin-left:12px' }, [document.createTextNode('Tier override '), to])]), view.recs.el])]));
    add('manual', card([el('h2', { text: 'Pick solutions manually' }), el('p', { class: 'muted', text: 'Choose exactly the solutions the customers need - for example only Windows. The tier follows each customer’s licence unless you pick one.' }), view.menu,
      el('div', { class: 'toolbar' }, [btn('Compare with ALSO policies', 'primary', function () { var s = needSel(); if (!s.length) { return; } var fam = [], ov = []; Object.keys(view.solSel).forEach(function (f) { var x = view.solSel[f]; if (x && x.on) { fam.push(f); if (x.tier && x.tier !== 'auto') { ov.push(f + ':' + x.tier); } } }); if (!fam.length) { toast('Tick at least one solution (for example Windows) first.', true); return; } act('pkg/compare', { tenantIds: s, families: fam, tierOverride: ov.join(','), all: true, contentCompare: ccM.input.checked }); }), ccM.el])]));
    add('import', card([el('h2', { text: 'Import JSON files' }), el('p', { class: 'muted', text: 'Download a policy folder (for example a package from the ALSO GitHub repositories, or an exported policy folder) and choose it here. It must contain the export sub-folders such as ConditionalAccess, SettingsCatalog, CompliancePolicies, Groups, NamedLocations with JSON files. Groups and named locations that policies need are created automatically.' }), el('div', { class: 'toolbar' }, [btn('Choose folder...', '', function () { folderIn.click(); }), folderIn, btn('Compare with the imported policies', 'primary', compareImport), cc2.el]), impInfo]));
    view.pkg = makePlanView({ empty: 'Click "Compare with ALSO policies" to see every solution (Conditional Access, Windows, macOS, iOS, Android, servers ...) and what is deployed or missing.', onChange: function () { updDeploy(); } });
    view.psum = el('p', { class: 'muted' });
    var depBtn = btn('Deploy selected...', 'primary', function () { deployDialog(view.pkg.selectedRows()); }); view.depBtn = depBtn;
    function updDeploy() { var n = view.pkg.selectedRows().filter(function (r) { return r.state === 'Missing' || (r.state === 'Drifted' && r.type !== 'ConditionalAccessPolicy'); }).length; depBtn.textContent = n ? 'Deploy ' + n + ' selected...' : 'Deploy selected...'; depBtn.disabled = !n; }
    view.updDeploy = updDeploy;
    add('review', card([el('h2', { text: 'Review and deploy' }), view.psum,
      el('div', { class: 'toolbar' }, [btn('Select all missing', '', function () { view.pkg.selectWhere(function (r) { return r.state === 'Missing'; }); updDeploy(); }), btn('Select missing + differing', '', function () { view.pkg.selectWhere(function (r) { return r.state === 'Missing' || (r.state === 'Drifted' && r.type !== 'ConditionalAccessPolicy'); }); updDeploy(); }), btn('Select none', '', function () { view.pkg.setSelected([]); updDeploy(); }), depBtn, btn('Undo last deployment', 'danger', function () { var s = needSel(); if (s.length) { act('undo', { tenantIds: s, dry: false }); } })]),
      view.pkg.el, el('p', { class: 'muted', text: 'Tick a whole customer, a solution (for example Windows 11) or a group (for example Conditional Access), or single policies. Open sections with the arrow.' })]));
    updDeploy();

    view.tset = makeTSView();
    add('settings', card([el('h2', { text: 'Tenant-wide settings' }), el('p', { class: 'muted', text: 'Tick the settings you want to change, choose the value, and apply them to the selected customers. The previous values are saved, so the change can be undone.' }), selBar(), view.tset.el,
      el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Select all', '', function () { view.tset.selectAll(); }), btn('Preview (no changes)', '', function () { tsApply(true); }), btn('Apply to selected customers', 'primary', function () { tsApply(false); })])]));
    function tsApply(dry) { var s = needSel(); if (!s.length) { return; } var ids = view.tset.selected(); if (!ids.length) { toast('Tick at least one setting.', true); return; } act('tsettings/apply', { tenantIds: s, dry: dry, settings: ids.map(function (i) { return { id: i, option: view.tset.choice(i) }; }) }); }
    view.hist = makeTable({ key: 'id', select: 'multi', max: 380, columns: [{ k: 'when', l: 'When' }, { k: 'tenant', l: 'Customer' }, { k: 'what', l: 'What' }, { k: 'createdN', l: 'Created', num: true }, { k: 'changedN', l: 'Changed', num: true }, { k: 'status', l: 'Status', t: 'badge' }, { k: 'items', l: 'Policies / settings', pre: true }], empty: 'Nothing deployed yet.' });
    function histUndo(dry) { var ids = view.hist.selected(); if (!ids.length) { toast('Tick the deployments to undo.', true); return; } act('history/undo', { ids: ids, dry: dry }).then(function () { setTimeout(function () { pageRefresh.packages(); }, 3000); }); }
    add('delete', card([el('h2', { text: 'Delete / undo deployments' }), el('p', { class: 'muted', text: 'Every deployment and every tenant-wide settings change is listed here. Tick the ones that went to the wrong customer (or should be removed): undoing deletes the policies that deployment created and puts changed settings back to their previous values.' }), view.hist.el,
      el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Preview undo (no changes)', '', function () { histUndo(true); }), btn('Undo selected deployments...', 'danger', function () { histUndo(false); }), btn('Select all', '', function () { view.hist.selectAll(); })])]));
    view.applog = makeTable({ key: 'k', search: false, max: 320, columns: [{ k: 'outcome', l: 'Result', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Policy' }, { k: 'detail', l: 'Details / error', pre: true }], empty: 'No deployment run yet in this session.' });
    add('log', card([el('h2', { text: 'Latest result (what happened, including full error messages)' }), view.applog.el]));
    var bg = uiField('bg', el('input', { type: 'text', placeholder: 'break-glass group id (GUID, optional)' }));
    view.fix = makeTable({ key: 'id', select: 'multi', max: 520, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'severity', l: 'Severity', t: 'badge' }, { k: 'finding', l: 'Finding' }, { k: 'kind', l: 'Fix', t: 'badge', f: function (v) { return v === 'package' ? 'Automatic' : 'Manual'; } }, { k: 'action', l: 'Recommendation' }, { k: 'policies', l: 'ALSO policies that would be deployed', pre: true }, { k: 'howto', l: 'Manual steps', pre: true }], empty: 'Run assessments, then click Build fix plan.' });
    function fix(d) { var r = view.fix.selected(); if (!r.length) { toast('Select fixes first (use the search box and Select all).', true); return; } act('fix/apply', { rowIds: r, dry: d, bg: bg.value.trim() }); }
    add('fixes', card([el('h2', { text: 'Fixes proposed from the assessment findings' }), el('div', { class: 'toolbar' }, [btn('Build fix plan', 'primary', function () { var s = needSel(); if (s.length) { api('POST', 'fix/build', { tenantIds: s }).then(function (r) { if (r.ok === false) { toast(r.error, true); return; } view.fix.set(r.rows); toast(r.rows.length + ' proposed fix(es).'); }); } }), btn('Select all', '', function () { view.fix.selectAll(); }), btn('Preview selected (dry run)', '', function () { fix(true); }), btn('Apply selected', '', function () { fix(false); })]), btn('Export plan (Markdown)', '', function () { window.location = '/api/fix/export'; }), el('p', { class: 'muted', text: 'Recommendations come from the assessment findings and the tenant-wide settings. Where an ALSO policy exists in your repositories for the licence tier, it can be deployed automatically (dry run first, CA policies off, undo available). Everything else lists manual steps with portal links.' }), view.fix.el]));
    showTab(S.ui.ptab || 'auto');
  },
  reports: function (m) {
    m.appendChild(heading('REPORTS', 'Customer reports', 'The full report per customer: every assessment with its findings and detailed tables (admins, apps and permissions, MFA, devices, Conditional Access, alerts, tenant settings). Reports are rebuilt from the latest results every time you open one.'));
    view.rep = makeTable({ key: 'tenantId', select: 'single', max: 260, columns: [{ k: 'name', l: 'Customer' }, { k: 'score', l: 'Score', t: 'score' }, { k: 'critical', l: 'Critical', num: true }, { k: 'high', l: 'High', num: true }, { k: 'lastAssessed', l: 'Last assessed' }, { k: 'tenantId', l: 'Report', render: reportCell }], empty: 'No customers yet.', onChange: function (ids) { if (ids.length) { showReport(ids[0]); } } });
    m.appendChild(view.rep.el);
    view.repbar = el('div', { class: 'toolbar' }); m.appendChild(view.repbar);
    view.repframe = el('iframe', { class: 'iframe tall', title: 'Customer report' }); view.repbox = el('div', { class: 'card flush', style: 'display:none' }, [view.repframe]); m.appendChild(view.repbox);
  },
  docs: function (m) {
    m.appendChild(heading('DOCUMENTATION', 'Document customer configuration', 'Create a complete, setting-level document of what is configured in a customer tenant.'));
    view.dsel2 = makeTable({ key: 'tenantId', select: 'multi', max: 220, columns: [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }], empty: 'No customers yet.' });
    view.docs = makeTable({ key: 'name', search: false, max: 260, columns: [{ k: 'name', l: 'File' }, { k: 'kind', l: 'Format' }, { k: 'sizeKB', l: 'KB', num: true }, { k: 'modifiedUtc', l: 'Created' }, { k: 'url', l: 'Open', render: function (td, r) { var pdf = r.kind.indexOf('PDF') === 0; td.appendChild(el('a', { href: r.url + (pdf ? '#print' : ''), target: '_blank', rel: 'noopener noreferrer', text: pdf ? 'Open and save as PDF' : 'Download Word file' })); } }], empty: 'No documents yet.' });
    m.appendChild(card([el('h2', { text: 'Documentation' }), el('p', { class: 'muted', text: 'Documents the configuration of the ticked customers at setting level: every Conditional Access policy (users, apps, conditions, grant and session controls with names resolved), every Intune / Defender policy (compliance, device configuration, settings catalog and endpoint security with readable setting names and values, app protection) with its assignments, the tenant-wide settings and - for customers with Azure - the Azure settings. Output: a Word file and a print-ready page you can save as PDF. Read-only.' }), view.dsel2.el, el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Create documentation for ticked customers', 'primary', function () { var s = view.dsel2.selected(); if (!s.length) { toast('Tick one or more customers.', true); return; } act('docs/build', { tenantIds: s }).then(function () { setTimeout(function () { pageRefresh.docs(); }, 4000); }); }), btn('Select all', '', function () { view.dsel2.selectAll(); }), btn('Refresh list', '', function () { pageRefresh.docs(); })]), view.docs.el]));
  },
  vulns: function (m) {
    m.appendChild(heading('MONITORING', 'Vulnerabilities across customers', 'Critical and high vulnerabilities (CVEs) that Microsoft Defender Vulnerability Management finds on your customers’ devices. Customers without Defender for Endpoint / Defender Vulnerability Management are skipped automatically.'));
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh now', 'primary', function () { var s = selIds(); act('assess', { tenantIds: s, all: !s.length, ids: ['Vulnerabilities', 'SecureScore'], skipSignedOut: true }); })]));
    view.vtiles = el('div', { class: 'tiles wide' }); m.appendChild(view.vtiles);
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
    m.appendChild(heading('MONITORING', 'Defender alerts across customers', 'Pulled automatically from every signed-in customer’s Microsoft Defender XDR - new alerts are fetched every ~90 seconds and critical ones pop up here. Read-only.'));
    var f = el('select', {}, [el('option', { value: 'open', text: 'Open alerts' }), el('option', { value: 'high', text: 'High and critical, open' }), el('option', { value: 'all', text: 'All (30 days)' })]); view.af = f; if (S.ui.alertsFilter) { f.value = S.ui.alertsFilter; }
    view.asum = el('p', { class: 'muted' });
    f.onchange = function () { saveUi({ alertsFilter: f.value }); pageRefresh.alerts(); };
    view.alerts = makeTable({ key: 'k', columns: [{ k: 'severity', l: 'Severity', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'title', l: 'Alert' }, { k: 'status', l: 'Status', t: 'badge' }, { k: 'source', l: 'Source' }, { k: 'created', l: 'Created' }, { k: 'ageHours', l: 'Age (h)', num: true }, { k: 'assignedTo', l: 'Assigned to' }, { k: 'link', l: 'Defender', t: 'link' }], empty: 'No alert data yet. It appears within a minute of signing in.' });
    var nb = btn('Enable desktop notifications', '', function () { if (window.Notification) { Notification.requestPermission().then(function (p) { toast(p === 'granted' ? 'Desktop notifications on for new high alerts.' : 'Notifications were not allowed.'); }); } });
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Refresh now', 'primary', function () { act('alerts/refresh', { tenantIds: selIds(), all: !selIds().length }); }), f, el('span', { style: 'width:12px' }), nb])); m.appendChild(view.asum); m.appendChild(view.alerts.el);
  },
  clone: function (m) {
    m.appendChild(heading('CONFIGURATION AS CODE', 'Clone and backup tenant configuration', 'Snapshot one properly configured tenant (golden), compare any customer against it and apply the difference. Nothing is deleted. New Conditional Access policies are created report-only, Intune policies unassigned, and every apply writes a restore point you can undo. Backups keep an exact copy of a tenant’s own configuration for comparison and restore.'));
    view.csel = makeTable({ key: 'tenantId', select: 'multi', max: 260, columns: [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }, { k: 'session', l: 'Sign-in', render: sessionCell }, { k: 'plan', l: 'Licence plan' }], empty: 'No customers yet. Add customers on the Customers page.', onChange: function (ids) { S.selected = {}; ids.forEach(function (i) { S.selected[i] = true; }); persistSelected(); updateChrome(); if (view.bk) { pageRefresh.clone(); } } });
    m.appendChild(card([el('h2', { text: 'Customers' }), el('p', { class: 'muted', text: 'Tick the customers to snapshot, back up, compare or apply to. A golden snapshot needs exactly one customer ticked.' }), el('div', { class: 'toolbar' }, [btn('Select all', '', function () { view.csel.selectAll(); }), btn('Select none', '', function () { view.csel.setSelected([]); S.selected = {}; persistSelected(); updateChrome(); })]), view.csel.el]));
    var types = el('div', { class: 'checks' }); view.types = {}; view.typeBox = types;
    view.golden = makeTable({ key: 'id', select: 'single', max: 200, columns: [{ k: 'name', l: 'Golden configuration' }, { k: 'source', l: 'Source tenant' }, { k: 'created', l: 'Created' }, { k: 'resources', l: 'Resources', num: true }], empty: 'No golden configurations yet. Select ONE well configured customer and create one.' });
    var file = el('input', { type: 'file', accept: '.json', style: 'display:none' });
    file.onchange = function () { var f = file.files[0]; if (!f) { return; } var r = new FileReader(); r.onload = function () { act('golden/import', { content: String(r.result) }).then(refreshPage); }; r.readAsText(f); file.value = ''; };
    m.appendChild(card([el('h2', { text: '1  Golden configurations' }), types, el('div', { class: 'toolbar' }, [btn('Snapshot selected customer as golden', 'primary', function () { var s = needSel(); if (s.length !== 1) { toast('Select exactly ONE customer.', true); return; } var ty = Object.keys(view.types).filter(function (k) { return view.types[k].checked; }); modal('Name this golden configuration', 'Give the snapshot a name:', { input: true, value: 'Golden - ' + ((customerRows().filter(function (c) { return c.tenantId === s[0]; })[0] || {}).name || ''), ok: 'Create snapshot' }).then(function (n) { if (n) { act('golden/create', { tenantIds: s, name: n, types: ty }); } }); }), btn('Import file', '', function () { file.click(); }), btn('Export file', '', function () { var g = view.golden.selected()[0]; if (!g) { toast('Select a golden configuration.', true); return; } window.location = '/api/golden/export?id=' + encodeURIComponent(g); }), btn('Delete', 'danger', function () { var g = view.golden.selected()[0]; if (g) { act('golden/delete', { id: g }).then(refreshPage); } }), btn('Open folder', '', function () { api('POST', 'openfolder', { what: 'golden' }); }), file]), view.golden.el]));
    var dry = check('Dry run (no changes)', true), bg = el('input', { type: 'text', placeholder: 'break-glass group id (GUID)' }); view.cdry = dry.input;
    view.res = makeTable({ key: 'id', select: 'multi', max: 360, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'state', l: 'State', t: 'badge' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Resource' }, { k: 'risk', l: 'Risk' }, { k: 'detail', l: 'Detail' }], empty: 'Compare to see differences.' });
    m.appendChild(card([el('h2', { text: '2  Compare and apply to selected customers' }), el('div', { class: 'toolbar' }, [btn('Compare with golden', 'primary', function () { var s = needSel(); var g = view.golden.selected()[0]; if (!s.length) { return; } if (!g) { toast('Select a golden configuration first.', true); return; } act('clone/compare', { tenantIds: s, golden: g }); }), btn('Apply selected results', '', function () { var r = view.res.selected(); if (!r.length) { toast('Select Missing / Drifted rows.', true); return; } act('clone/apply', { rowIds: r, dry: dry.input.checked, bg: bg.value.trim() }); }), btn('Undo last apply', 'danger', function () { var s = needSel(); if (s.length) { act('undo', { tenantIds: s, dry: dry.input.checked }); } }), dry.el, bg]), view.res.el]));
    view.bk = makeTable({ key: 'created', max: 200, columns: [{ k: 'created', l: 'Backup (first selected customer)' }, { k: 'resources', l: 'Resources', num: true }, { k: 'sizeKB', l: 'Size KB', num: true }, { k: 'types', l: 'Areas' }], empty: 'No backups for the first selected customer.' });
    m.appendChild(card([el('h2', { text: '3  Backups (exact copy of a customer’s own configuration)' }), el('div', { class: 'toolbar' }, [btn('Back up selected now', 'primary', function () { var s = needSel(); if (s.length) { act('backup', { tenantIds: s }); } }), btn('Back up all customers', '', function () { act('backup', { all: true }); }), btn('Compare latest backup with live', '', function () { var s = needSel(); if (s.length) { act('backup/compare', { tenantIds: s }); } })]), el('p', { class: 'muted', text: 'To restore: Compare latest backup with live, select the rows to bring back in the results table above, and Apply. Restored Conditional Access policies come back report-only. Backups contain tenant configuration - keep this PC encrypted.' }), view.bk.el]));
  },
  assessment: function (m) {
    m.appendChild(heading('DETECT', 'Assessment', 'One security score per customer: tenant-wide settings (including email authentication), apps and permissions, admin roles, MFA, inactive users, devices, Conditional Access, licences and Defender alerts. Azure is added automatically for customers that have subscriptions. Assessments also refresh in the background.'));
    var checks = el('div', { class: 'checks' }); view.ac = {}; var saved = S.ui.assess || {};
    ((S.state && S.state.assessments) || []).forEach(function (a) { var c = check(a.title, saved[a.id] !== false); c.input.onchange = function () { var o = {}; Object.keys(view.ac).forEach(function (k) { o[k] = view.ac[k].checked; }); saveUi({ assess: o }); }; view.ac[a.id] = c.input; checks.appendChild(c.el); });
    function run(all) { var ids = Object.keys(view.ac).filter(function (k) { return view.ac[k].checked; }); act('assess', { tenantIds: all ? [] : needSel(), all: all, ids: ids, skipSignedOut: all }); }
    m.appendChild(card([el('div', { class: 'toolbar' }, [btn('Assess selected customers', 'primary', function () { run(false); }), btn('Assess all customers', '', function () { run(true); }), btn('Open dashboard', '', function () { location.hash = '#dashboard'; })]), el('details', {}, [el('summary', { text: 'Choose what to assess (all selected by default)' }), checks]), el('p', { class: 'muted', text: 'Read-only. Takes a few minutes per customer. Customers that need a re-authentication are skipped and flagged.' })]));
    var cols = [{ k: 'name', l: 'Customer' }, { k: 'secureScore', l: 'Microsoft Secure Score %', num: true }, { k: 'overallPct', l: 'ALSecuro score %', num: true }, { k: 'settings', l: 'Tenant settings with drift', num: true }, { k: 'azure', l: 'Azure', num: true }, { k: 'engine', l: 'Deep scan failures (high)', num: true }, { k: 'sources', l: 'Covers' }, { k: 'when', l: 'Last run' }];
    view.sa = makeTable({ key: 'tenantId', columns: cols, empty: 'No assessment yet. Click Assess.' });
    m.appendChild(el('h2', { text: 'Results per customer' })); m.appendChild(view.sa.el);
    m.appendChild(el('h2', { text: 'Enterprise apps with owners - who owns what' }));
    view.own = makeTable({ key: 'k', max: 420, columns: [{ k: 'tenant', l: 'Customer' }, { k: 'Owner', l: 'Owner' }, { k: 'Upn', l: 'UPN' }, { k: 'Type', l: 'Type' }, { k: 'Apps', l: 'Apps owned', num: true }, { k: 'AppNames', l: 'Applications' }], empty: 'No owner data yet. Run an assessment.' });
    m.appendChild(view.own.el);
  },
  deepscan: function (m) {
    m.appendChild(heading('DEEP SCAN', 'Deeper scans', 'A much deeper, slower scan of a tenant (hundreds of identity, device and data checks). Run it on selected customers or on all of them. Everything it needs is inside the ALSecuro folder - nothing is installed or downloaded. Its findings are merged into the Assessment score. Assessments never start a deep scan.'));
    view.zst = el('div'); m.appendChild(view.zst);
    view.dsel = makeTable({ key: 'tenantId', select: 'multi', max: 280, columns: [{ k: 'name', l: 'Customer' }, { k: 'domain', l: 'Domain' }, { k: 'source', l: 'Source' }, { k: 'session', l: 'Sign-in', render: sessionCell }], empty: 'No customers yet. Add customers on the Customers page.', onChange: function (ids) { S.selected = {}; ids.forEach(function (i) { S.selected[i] = true; }); persistSelected(); updateChrome(); } });
    m.appendChild(card([el('h2', { text: 'Choose customers' }), el('div', { class: 'toolbar' }, [btn('Select all', '', function () { view.dsel.selectAll(); })]), view.dsel.el]));
    m.appendChild(card([el('h2', { text: 'Run a deep scan' }), el('div', { class: 'toolbar' }, [btn('Deep scan selected customers', 'primary', function () { var s = needSel(); if (s.length) { act('zt/run', { tenantIds: s }); } }), btn('Deep scan all customers', '', function () { act('zt/run', { all: true }); }), btn('Open full report (first selected)', '', function () { var s = needSel(); if (s.length) { window.open('/ztreport/' + encodeURIComponent(s[0]), '_blank', 'noopener'); } })]), el('p', { class: 'muted', text: 'Each customer opens one sign-in window; scans run one after another and the results import automatically.' })]));
    var req = el('div', {}, [
      el('p', { text: 'To scan a customer the account you sign in with needs:' }),
      (function () { var ul = el('ul'); ['Microsoft Entra: Global Reader and Security Reader (Global Administrator also works).', 'Permission to consent to the read-only Microsoft Graph permissions the scan asks for - the first time this needs a Global Administrator or Application Administrator (or an admin who has already approved them for the tenant).', 'Azure resources (only if the customer has subscriptions): Reader on the subscriptions, so the Azure checks can read them.', 'Exchange Online and Teams checks: a read-only role such as View-Only Organization Management and Teams Reader (Global Reader covers most of it).', 'For GDAP customers: the GDAP relationship must include Global Reader and Security Reader (and Reader on Azure for the Azure part).', 'On this computer: PowerShell 7.6 or newer (the tool installs it for your user if it is older) and internet access to the customer tenant.', 'Sign-in: Microsoft Graph and Azure use the ALSecuro by ALSO Group Assessment app (approved once per customer, no extra Microsoft app). Exchange Online, Security & Compliance (Purview), SharePoint admin and Azure Information Protection checks use the sign-in built into Microsoft\u2019s own modules for those services; those modules are included in the ALSecuro folder. Each scan writes a log (see the Security page: Activity log folder).'].forEach(function (t) { ul.appendChild(el('li', { text: t })); }); return ul; })(),
      el('p', { class: 'muted', text: 'The scan is read-only: it never changes anything in the customer tenant. Azure is detected automatically - customers without subscriptions are skipped for the Azure part.' })]);
    var azDry = check('Preview only (-WhatIf): change nothing', true);
    function azAct(w) { var s = needSel(); if (s.length) { act('azure', { tenantIds: s, what: w, whatIf: azDry.input.checked }); } }
    m.appendChild(el('details', { class: 'card' }, [el('summary', { text: 'Azure remediation and rollback (changes Azure resources)' }), el('p', { class: 'muted', text: 'Azure baseline findings are detected automatically during every assessment. Remediation fixes them interactively per finding and writes a rollback snapshot; it asks for a separate Azure sign-in. You need Contributor or Owner on the subscriptions. Run the Azure part of an assessment first.' }), el('div', { class: 'toolbar' }, [btn('Remediate (interactive)', '', function () { azAct('Remediate'); }), btn('Rollback last remediation', 'danger', function () { azAct('Rollback'); }), azDry.el])]));
    m.appendChild(card([el('h2', { text: 'Requirements' }), req]));
  },
  security: function (m) {
    m.appendChild(heading('SECURITY', 'Security and data locations', 'ALSecuro runs only on this computer. This page shows exactly where data and sign-in tokens are stored, what is kept in memory only, and what ever leaves the PC.'));
    view.sec = card([el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(view.sec);
  },
  settings: function (m) {
    m.appendChild(heading('SETTINGS', 'Settings and activity', 'Policy sync, thresholds and the activity log. Security and data locations have their own page.'));
    m.appendChild(el('div', { class: 'toolbar' }, [btn('Security and data locations', '', function () { location.hash = '#security'; })]));
    view.set = card([el('p', { class: 'muted', text: 'Loading...' })]); m.appendChild(view.set);
    view.src = makeTable({ key: 'Id', search: false, columns: [{ k: 'Name', l: 'Policy repository (GitHub)' }, { k: 'Repo', l: 'Repository' }, { k: 'Type', l: 'Type' }, { k: 'Commit', l: 'Commit' }, { k: 'Cached', l: 'Cached' }] });
    view.sinfo = el('span', { class: 'muted' });
    m.appendChild(el('h2', { text: 'Policy repositories and licensing guides (one-way sync from GitHub)' })); m.appendChild(view.src.el); m.appendChild(el('div', { class: 'toolbar', style: 'margin-top:8px' }, [btn('Check for updates now', 'primary', function () { act('sync', { force: true }); }), view.sinfo]));
    var log = el('pre', { class: 'log', id: 'logbox' }); S.logPos = 0; m.appendChild(el('h2', { text: 'Activity log' })); m.appendChild(log);
  }
};

var pageRefresh = {
  home: function () {
    var rows = customerRows(); var t = $('#homestatus'); if (!t) { return; }
    var assessed = rows.filter(function (r) { return r.score !== null && r.score !== undefined; }); var crit = rows.reduce(function (a, r) { return a + (r.critical || 0); }, 0);
    t.textContent = rows.length ? rows.length + ' customer' + (rows.length === 1 ? '' : 's') + ' - ' + assessed.length + ' assessed - ' + crit + ' critical finding' + (crit === 1 ? '' : 's') : 'No customers yet - onboard your first customer above.';
  },
  reports: function () { if (view.rep && S.cache.repSig !== JSON.stringify(customerRows())) { S.cache.repSig = JSON.stringify(customerRows()); view.rep.set(customerRows()); } },
  customers: function () { var rows = customerRows(), sig = JSON.stringify(rows); if (view.custwarn) { var ra = rows.filter(function (c) { return c.action; }); view.custwarn.textContent = ''; if (ra.length) { view.custwarn.appendChild(note(ra.length + ' customer(s) need a sign-in before their data can refresh: ' + ra.map(function (c) { return c.name; }).join(', ') + '. Use the Re-authenticate button in the table.', 'warn')); } } if (view.tbl && S.cache.custSig !== sig) { S.cache.custSig = sig; S.cache.custInit = true; view.tbl.set(rows); view.tbl.setSelected(selIds().filter(function (i) { return rows.some(function (c) { return c.tenantId === i; }); })); } },
  dashboard: function () {
    api('GET', 'dashboard').then(function (r) {
      if (!view.dtiles || !r || r.ok === false) { return; }
      view.dlast = r; var t = r.totals; view.dstamp.textContent = 'Updated ' + (r.generatedUtc ? new Date(r.generatedUtc).toLocaleTimeString() : r.generated) + ' - data refreshes in the background every ' + r.refreshHours + ' h, Defender alerts every ~90 s.';
      view.dtiles.textContent = '';
      [['Customers', t.customers, 'first', 'customers'], ['Microsoft Secure Score (avg)', t.avgSecureScore === null || t.avgSecureScore === undefined ? 'n/a' : t.avgSecureScore + '%', t.avgSecureScore === null || t.avgSecureScore === undefined ? '' : (t.avgSecureScore >= 70 ? 'ok' : t.avgSecureScore >= 50 ? 'warn' : 'bad'), 'customers'], ['Critical findings', t.critical, t.critical ? 'bad' : 'ok', 'f:Critical'], ['High findings', t.high, t.high ? 'warn' : 'ok', 'f:High'], ['High alerts open', t.alertsHigh, t.alertsHigh ? 'bad' : 'ok', 'alerts']].forEach(function (x) { view.dtiles.appendChild(clickTile(x[0], x[1], x[2], x[3])); });
      var kr = r.totals.keyRisks || {}; view.dkey.textContent = '';
      [['Global admins - active', kr.globalAdmins, 'warn', 'globalAdmins'], ['Global admins - eligible (PIM)', kr.gaEligible, 'warn', 'gaEligible'], ['Permanent privileged roles (no PIM)', kr.permPriv, 'warn', 'permPriv'], ['Admins without phishing-resistant MFA', kr.adminNoPhish, 'bad', 'adminNoPhish'], ['Admins without any MFA', kr.adminNoMfa, 'bad', 'adminNoMfa'], ['Apps with critical permissions', kr.criticalApps, 'bad', 'criticalApps'], ['Apps with dangerous app permissions', kr.dangerousApps, 'warn', 'dangerousApps'], ['Expired app credentials', kr.expiredCreds, 'warn', 'expiredCreds'], ['Conditional Access gaps', kr.caGaps, 'warn', 'caGaps'], ['Critical vulnerabilities (Defender)', kr.vulnCritical, 'bad', 'vulnCritical'], ['High vulnerabilities (Defender)', kr.vulnHigh, 'warn', 'vulnHigh'], ['Vulnerabilities with known exploit', kr.vulnExploit, 'bad', 'vulnExploit'], ['Tenant settings off baseline', kr.tsDrift, 'warn', 'tsDrift'], ['High-risk tenant settings off baseline', kr.tsHigh, 'bad', 'tsHigh'], ['Azure baseline findings', kr.azureFindings, 'warn', 'azureFindings'], ['High-severity Azure findings', kr.azureHigh, 'bad', 'azureHigh']].forEach(function (x) { var n = x[1] || 0; view.dkey.appendChild(clickTile(x[0], n, n ? x[2] : 'ok', 'drill:' + x[3], true)); });
      view.dalertsBox.style.display = r.alerts.length ? '' : 'none';
      view.dalerts.set((r.alerts || []).map(function (x, i) { x.k = i; return x; }));
      view.dattn.set((r.attention || []).map(function (x, i) { x.k = i; return x; }));
      view.dcust.set(r.customers || []);
    });
  },
  packages: function () {
    api('GET', 'history').then(function (r) { if (view.hist) { view.hist.set(r.rows || []); } });
    api('GET', 'tsettings?tenants=' + encodeURIComponent(selIds().join(','))).then(function (r) { if (view.tset) { view.tset.set(r.rows || [], r.manual || []); } });
    api('GET', 'applylog').then(function (r) { if (view.applog) { view.applog.set((r.rows || []).map(function (x, i) { x.k = i; return x; })); } });
    api('GET', 'library').then(function (r) { if (view.menu) { buildSolutionMenu(r.rows || []); } });
    var s = selIds(); api('GET', 'recs?tenants=' + encodeURIComponent(s.join(','))).then(function (r) { if (!view.recs) { return; } view.recs.set((r.rows || []).map(function (x, i) { x.k = i; return x; })); });
    api('GET', 'licinfo?tenants=' + encodeURIComponent(s.join(','))).then(function (r) { if (!view.lic) { return; } view.lic.textContent = (r.rows || []).forEach ? '' : ''; (r.rows || []).forEach(function (x) { var box = el('div', { class: 'note' + (x.ok ? '' : ' warn') }); box.appendChild(el('b', { text: x.tenant + ': ' })); box.appendChild(document.createTextNode(x.ok ? x.plan + (x.addons ? ' + ' + x.addons : '') : (x.plan || 'not detected'))); if (x.evidence) { box.appendChild(el('div', { class: 'muted', text: 'Detected from: ' + x.evidence })); } if (x.skus) { box.appendChild(el('div', { class: 'muted', text: 'Active SKUs: ' + x.skus })); } view.lic.appendChild(box); }); });
    api('GET', 'pkg').then(function (r) { if (!view.pkg) { return; } view.pkg.set(r.rows || []); if (view.updDeploy) { view.updDeploy(); } var g = function (st) { return (r.rows || []).filter(function (x) { return x.state === st; }).length; }; if (view.psum) view.psum.textContent = 'To deploy (missing): ' + g('Missing') + '  |  Already present: ' + g('InDesiredState') + '  |  Manual (not auto-deployable): ' + g('Unsupported') + '  |  Unreadable: ' + g('Unreadable') + '  -  select rows and Deploy.'; });
  },
  docs: function () {
    if (view.dsel2) { var cr = customerRows(); var cs = JSON.stringify(cr.map(function (c) { return c.tenantId; })); if (S.cache.dsel2 !== cs) { S.cache.dsel2 = cs; view.dsel2.set(cr); } }
    api('GET', 'docs').then(function (r) { if (view.docs) { view.docs.set(r.rows || []); } });
  },
  vulns: function () {
    api('GET', 'vulns').then(function (r) {
      if (!view.vtiles || !r || r.ok === false) { return; } var t = r.totals; view.vtiles.textContent = '';
      [['Critical vulnerabilities', t.critical, t.critical ? 'bad' : 'ok'], ['High vulnerabilities', t.high, t.high ? 'warn' : 'ok'], ['With a known exploit', t.exploitable, t.exploitable ? 'bad' : 'ok'], ['Devices with a critical CVE', t.devicesCritical, t.devicesCritical ? 'bad' : 'ok'], ['Devices with any CVE', t.exposedDevices, ''], ['Customers with data', t.withData + ' / ' + t.customers, 'first']].forEach(function (x) { view.vtiles.appendChild(el('div', { class: 'tile ' + (x[2] || '') }, [el('div', { class: 'v', text: String(x[1]) }), el('div', { class: 'l', text: x[0] })])); });
      view.vcust.set(r.customers || []); view.vcves.set(r.cves || []); view.vsoft.set(r.software || []); view.vdev.set((r.devices || []).map(function (x, i) { x.k = i; return x; }));
    });
  },
  alerts: function () {
    api('GET', 'alerts?filter=' + encodeURIComponent(view.af ? view.af.value : 'open')).then(function (r) { if (!view.alerts) { return; } S.cache.alertsHigh = r.high; updateChrome(); view.alerts.set((r.rows || []).map(function (x, i) { x.k = i; return x; })); view.asum.textContent = r.rows && (r.open + ' open alert(s), ' + r.high + ' high severity, across ' + r.customers + ' customer(s). ' + ((S.state && S.state.alertsText) || '')); });
  },
  clone: function () {
    if (view.csel) { var rows = customerRows(), sg = JSON.stringify(rows.map(function (c) { return c.tenantId + c.session + c.plan; })); if (S.cache.cselSig !== sg) { S.cache.cselSig = sg; view.csel.set(rows); view.csel.setSelected(selIds().filter(function (i) { return rows.some(function (c) { return c.tenantId === i; }); })); } }
    api('GET', 'golden').then(function (r) {
      if (!view.golden) { return; }
      if (!Object.keys(view.types).length) { (r.types || []).forEach(function (t) { var c = check(t.title, true); view.types[t.id] = c.input; view.typeBox.appendChild(c.el); }); }
      view.golden.set(r.items || []);
    });
    api('GET', 'clone').then(function (r) { if (view.res) { view.res.set(r.rows || []); } });
    var s = selIds(); if (s.length) { api('GET', 'backups?tenant=' + encodeURIComponent(s[0])).then(function (r) { if (view.bk) { view.bk.set(r.backups || []); } }); } else if (view.bk) { view.bk.set([]); }
  },
  deepscan: function () {
    if (view.dsel) { var rows = customerRows(), sig = JSON.stringify(rows.map(function (c) { return c.tenantId + c.session; })); if (S.cache.dsSig !== sig) { S.cache.dsSig = sig; view.dsel.set(rows); view.dsel.setSelected(selIds().filter(function (i) { return rows.some(function (c) { return c.tenantId === i; }); })); } }
    api('GET', 'zt/status').then(function (r) {
      if (!view.zst) { return; } var s = r.status; view.zst.textContent = '';
      var c = card([]); view.zst.appendChild(c);
      c.appendChild(el('h2', { text: s.Ready ? 'Deep scan is ready' : (s.NeedsPwsh ? 'A newer PowerShell is needed' : 'Deep scan components missing') }));
      c.appendChild(note(s.Message, s.Ready ? '' : 'warn'));
      if (s.NeedsPwsh) { c.appendChild(el('div', { class: 'toolbar' }, [btn('Install the newest PowerShell for me (no admin rights)', 'primary', function () { act('zt/pwsh'); })])); }
    });
  },
  assessment: function () {
    api('GET', 'secassess').then(function (r) { if (view.sa) { view.sa.set((r.rows || []).map(function (x) { if (x.engine === null || x.engine === undefined) { x.engine = '-'; } return x; })); } });
    api('GET', 'owners').then(function (r) { if (view.own) { view.own.set((r.rows || []).map(function (x, i) { x.k = i; return x; })); } });
  },
  security: function () {
    api('GET', 'security').then(function (r) {
      if (!view.sec || !r || r.ok === false) { return; } var c = view.sec; c.textContent = '';
      c.appendChild(el('h2', { text: 'Where your data and sign-in tokens live' }));
      var t = el('table', { class: 'kvt' }); r.locations.forEach(function (l) { t.appendChild(el('tr', {}, [el('th', { text: l.what }), el('td', { class: 'pre', text: l.path }), el('td', { text: l.size || '' }), el('td', { class: 'muted', text: l.note })])); }); c.appendChild(el('div', { class: 'tw' }, [t]));
      c.appendChild(el('p', { class: 'muted', text: 'The data folder is locked to your Windows account (and SYSTEM). Customer data never leaves this computer except as listed below. Tip: keep the disk encrypted (BitLocker).' }));
      var rem = check('Remember read-only sign-ins on this PC (encrypted, so you do not have to sign in every time)', r.remember); rem.input.disabled = !r.canRemember;
      rem.input.onchange = function () { act('security/remember', { enabled: rem.input.checked }); };
      c.appendChild(el('div', { class: 'toolbar' }, [rem.el, btn('Forget all sign-ins', 'danger', function () { act('security/forget', {}).then(function () { pageRefresh.security(); }); }), btn('Open data folder', '', function () { api('POST', 'openfolder', { what: 'data' }); })]));
      c.appendChild(el('h3', { text: 'Only in memory (never written to disk)' })); var ul = el('ul'); r.memoryOnly.forEach(function (x) { ul.appendChild(el('li', { text: x })); }); c.appendChild(ul);
      c.appendChild(el('h3', { text: 'What leaves this computer' })); var ul2 = el('ul'); r.leaves.forEach(function (x) { ul2.appendChild(el('li', { text: x })); }); c.appendChild(ul2);
      c.appendChild(el('p', { class: 'muted', text: r.network }));
      c.appendChild(el('details', {}, [el('summary', { text: 'Permissions requested from Microsoft - only when the section needs them' }), el('p', { class: 'muted', text: 'Sign-in asks only for: ' + (r.scopes || []).join(', ') + '. Each section asks for its own read-only permissions the first time you use it; changes ask for the write permission of that kind of policy only.' }), el('p', { class: 'pre', text: (r.sectionScopes || []).map(function (x) { return x.section + ': ' + x.scopes.join(', '); }).join('\n') + '\n\nWhen deploying or changing:\n' + (r.writeScopes || []).map(function (x) { return x.type + ': ' + x.scopes.join(', '); }).join('\n') })]));
    });
  },
  settings: function () {
    api('GET', 'sources').then(function (r) { if (view.src) { view.src.set(r.sources || []); view.sinfo.textContent = '  ' + r.text; } });
    api('GET', 'settings').then(function (r) {
      if (!view.set) { return; } view.set.textContent = '';
      var ap = r.apps || {}; view.set.appendChild(el('div', { class: 'kv' }, [el('b', { text: 'Data folder' }), el('span', { text: r.dataDir }), el('b', { text: 'PowerShell' }), el('span', { text: r.pwsh })]));
      view.set.appendChild(el('div', { class: 'toolbar' }, [btn('Edit thresholds and refresh intervals (config\\app.json)', '', function () { api('POST', 'openconfig', {}); }), btn('Quit ALSecuro', 'danger', function () { modal('Quit ALSecuro', 'Stop the local server and close the tool? Running jobs will be cancelled.', { ok: 'Quit' }).then(function (ok) { if (ok) { api('POST', 'quit', {}).then(function () { document.body.textContent = 'ALSecuro has stopped. You can close this tab.'; }); } }); })]));
    });
    api('GET', 'log?pos=0').then(function (r) { var b = $('#logbox'); if (b) { b.textContent = r.text; b.scrollTop = b.scrollHeight; S.logPos = r.pos; } });
  }
};

/* ---------- boot ---------- */
buildNav();
$('#themebtn').textContent = document.documentElement.getAttribute('data-theme') === 'dark' ? 'Light mode' : 'Dark mode';
$('#themebtn').onclick = function () { setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); };
$('#selchip').onclick = openCustomerPicker;
window.addEventListener('hashchange', function () { show(location.hash.replace('#', '')); });
setInterval(function () { if (S.page === 'dashboard' || S.page === 'alerts') { refreshPage(); } }, 15000);
Promise.all([api('GET', 'state'), api('GET', 'uistate')]).then(function (rs) {
  var r = rs[0]; S.state = r; S.ui = (rs[1] && rs[1].state) || {};
  (r.jobs || []).forEach(function (j) { S.seen[j.id] = true; }); if (r.alertSeq !== undefined) { S.alertSeq = r.alertSeq; }
  (S.ui.selected || []).forEach(function (i) { S.selected[i] = true; });
  var start = location.hash.replace('#', '') || ((r.customers || []).length ? S.ui.page : '') || 'home';
  show(start); updateChrome(); poll();
});

/* ---------- ALSO policy templates: guided deployment (Next / Back wizard) ---------- */
function wzWaitJob(namePrefix, t0, onTick) {
  return new Promise(function (resolve) {
    var seen = false, start = Date.now();
    (function wait() {
      api('GET', 'state').then(function (s) {
        S.state = s; var js = (s.jobs || []).filter(function (j) { return j.name.indexOf(namePrefix) === 0 && Date.parse(j.started) >= t0 - 3000; });
        var run = js.filter(function (j) { return j.state === 'running'; })[0]; if (run) { seen = true; }
        if (onTick) { onTick(run, s.progress || {}); }
        if (!run && (seen || Date.now() - start > 6000)) { resolve(js.sort(function (a, b) { return b.id - a.id; })[0] || null); }
        else if (Date.now() - start > 900000) { resolve(null); } else { setTimeout(wait, 1200); }
      });
    })();
  });
}
function openDeployWizard() {
  var W = { step: 0, cust: {}, mode: 'auto', rows: [], plan: null, caState: 'off', bg: '', busy: false, dryDone: false, result: null };
  selIds().forEach(function (i) { W.cust[i] = true; });
  var STEPS = ['Customers', 'What to deploy', 'Check tenants', 'Review', 'Preview', 'Deploy', 'Result'];
  var ov = el('div', { class: 'modal' }); var box = el('div', { class: 'modalbox wizard' }); ov.appendChild(box);
  var head = el('div', { class: 'wzsteps' }), body = el('div', { class: 'wzbody' }), foot = el('div', { class: 'mactions' }), status = el('div', { class: 'wzstatus' });
  box.appendChild(el('h3', { text: 'Deploy ALSO policy templates' })); box.appendChild(head); box.appendChild(body); box.appendChild(status); box.appendChild(foot); document.body.appendChild(ov);
  var libLoaded = false, importInfo = el('p', { class: 'muted', text: S.importId ? 'A folder is already imported - you can compare it, or choose another.' : 'No folder chosen yet.' });
  function close() { ov.remove(); persistSelected(); refreshPage(); }
  function setStatus(t, cls) { status.textContent = ''; if (t) { status.appendChild(el('div', { class: 'note ' + (cls || '') }, [cls === 'busy' ? el('span', { class: 'spin' }) : null, document.createTextNode(t)])); } }
  function chosen() { return Object.keys(W.cust).filter(function (k) { return W.cust[k]; }); }
  function drawHead() { head.textContent = ''; STEPS.forEach(function (n, i) { head.appendChild(el('div', { class: 'wzstep' + (i === W.step ? ' on' : '') + (i < W.step ? ' done' : '') }, [el('span', { class: 'wzn', text: i < W.step ? '✓' : String(i + 1) }), el('span', { text: n })])); }); }
  function nav(back, next, nextLabel, nextDisabled, cancelLabel) {
    foot.textContent = '';
    foot.appendChild(btn(cancelLabel || 'Cancel', 'ghost', function () { if (W.busy && !confirm('A job is still running. Close this window anyway? The job continues in the background.')) { return; } close(); }));
    if (back) { foot.appendChild(btn('Back', '', back)); }
    if (next) { var b = btn(nextLabel || 'Next', 'primary', next); b.disabled = !!nextDisabled; foot.appendChild(b); return b; }
  }
  function go(n) { W.step = n; draw(); }
  function drawCustomers() {
    body.appendChild(el('h4', { text: 'Step 1 - Which customers?' })); body.appendChild(el('p', { class: 'muted', text: 'Tick the customers that should receive the policies. Nothing changes in a tenant until the last step.' }));
    var q = el('input', { type: 'text', placeholder: 'Search customers...', style: 'width:100%;margin:6px 0' }); body.appendChild(q);
    var list = el('div', { class: 'pickerlist' }); var rows = customerRows(); var items = [];
    rows.forEach(function (c) {
      var cb = el('input', { type: 'checkbox' }); cb.checked = !!W.cust[c.tenantId]; cb.onchange = function () { W.cust[c.tenantId] = cb.checked; upd(); };
      var row = el('label', { class: 'pickrow' }, [cb, el('span', { text: c.name }), el('span', { class: 'muted', text: '  ' + (c.domain || '') }), el('span', { class: 'badge', text: c.session || '' })]);
      list.appendChild(row); items.push({ c: c, row: row, cb: cb });
    });
    if (!rows.length) { list.appendChild(el('p', { class: 'muted', text: 'No customers yet - add them on the Customers page first.' })); }
    q.oninput = function () { var t = q.value.toLowerCase(); items.forEach(function (x) { x.row.style.display = (x.c.name + ' ' + (x.c.domain || '')).toLowerCase().indexOf(t) >= 0 ? '' : 'none'; }); };
    body.appendChild(list);
    body.appendChild(el('div', { class: 'toolbar' }, [btn('Select all', 'sm', function () { items.forEach(function (x) { if (x.row.style.display !== 'none') { x.cb.checked = true; W.cust[x.c.tenantId] = true; } }); upd(); }), btn('Select none', 'sm', function () { items.forEach(function (x) { x.cb.checked = false; W.cust[x.c.tenantId] = false; }); upd(); }), el('span', { class: 'muted', id: 'wzcount' })]));
    var nb = nav(null, function () { go(1); }, 'Next', true);
    function upd() { var n = chosen().length; $('#wzcount').textContent = n + ' selected'; nb.disabled = !n; }
    upd();
  }
  function drawWhat() {
    body.appendChild(el('h4', { text: 'Step 2 - What should be deployed?' }));
    var modes = [['auto', 'Automatic - by licence', 'ALSecuro reads each customer’s licences and picks the matching ALSO tier for every solution.'], ['manual', 'I choose the solutions', 'Pick exactly what the customers need, for example only Windows or only Conditional Access.'], ['import', 'Import a folder of JSON files', 'Use a policy folder you downloaded (Conditional Access, Settings catalog, Compliance ... sub-folders).']];
    var cards = el('div', { class: 'wzmodes' });
    modes.forEach(function (m) { var c = el('div', { class: 'wzmode' + (W.mode === m[0] ? ' on' : ''), onclick: function () { W.mode = m[0]; draw(); } }, [el('b', { text: m[1] }), el('span', { class: 'muted', text: m[2] })]); cards.appendChild(c); });
    body.appendChild(cards);
    var cc = check(W.mode === 'import' ? 'Also compare policy content (recommended for imports)' : 'Also compare policy content (find settings that differ, not only missing policies)', W.content === undefined ? W.mode === 'import' : W.content); cc.input.onchange = function () { W.content = cc.input.checked; };
    if (W.mode === 'manual') {
      var menu = el('div', { class: 'solmenu' }); body.appendChild(menu); view.solSel = view.solSel || S.ui.sol || {};
      var fill = function (rows) { var saved = view.menu; view.menu = menu; try { buildSolutionMenu(rows); } finally { view.menu = saved; } };
      if (W.lib) { fill(W.lib); } else { menu.appendChild(el('p', { class: 'muted', text: 'Loading the list of solutions...' })); api('GET', 'library').then(function (r) { W.lib = r.rows || []; menu.textContent = ''; fill(W.lib); }); }
    }
    if (W.mode === 'import') {
      var folderIn = el('input', { type: 'file', webkitdirectory: true, multiple: true, style: 'display:none' });
      folderIn.onchange = function () {
        var fl = Array.prototype.filter.call(folderIn.files, function (f) { return /\.json$/i.test(f.name); }); if (!fl.length) { toast('No JSON files in that folder.', true); return; }
        var name = (fl[0].webkitRelativePath || '').split('/')[0] || 'folder'; var out = [], done = 0, total = 0; fl.forEach(function (f) { total += f.size; }); if (total > 38 * 1024 * 1024) { toast('That folder is too large (over 38 MB).', true); return; }
        importInfo.textContent = 'Reading ' + fl.length + ' file(s)...';
        fl.forEach(function (f) { var rd = new FileReader(); rd.onload = function () { out.push({ path: f.webkitRelativePath || f.name, content: String(rd.result) }); if (++done === fl.length) { api('POST', 'pkg/import', { name: name, files: out }).then(function (r) { if (r && r.ok) { S.importId = r.importId; importInfo.textContent = 'Imported "' + name + '": ' + r.summary; } else { importInfo.textContent = (r && r.error) || 'Import failed.'; toast(importInfo.textContent, true); } draw2(); }); } }; rd.readAsText(f); });
        folderIn.value = '';
      };
      body.appendChild(el('div', { class: 'toolbar' }, [btn('Choose folder...', '', function () { folderIn.click(); }), folderIn])); body.appendChild(importInfo);
    }
    body.appendChild(cc.el);
    var nb = nav(function () { go(0); }, function () { if (W.mode === 'manual' && !manualFams().length) { toast('Tick at least one solution.', true); return; } if (W.mode === 'import' && !S.importId) { toast('Choose a folder first.', true); return; } go(2); }, 'Next: check the customers');
    function draw2() { if (W.step === 1) { draw(); } }
  }
  function manualFams() { var f = []; Object.keys(view.solSel || {}).forEach(function (k) { if (view.solSel[k] && view.solSel[k].on) { f.push(k); } }); return f; }
  function drawCheck() {
    body.appendChild(el('h4', { text: 'Step 3 - Reading the customers' }));
    var info = el('p', { class: 'muted', text: 'ALSecuro compares ' + chosen().length + ' customer(s) with the ALSO templates. This only reads - nothing is changed.' }); body.appendChild(info);
    var bar = el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill' })]); body.appendChild(bar);
    var fill = bar.firstChild; fill.style.width = '8%';
    W.busy = true; nav(function () { go(1); }, null, null, true); foot.firstChild.disabled = false;
    var req = { tenantIds: chosen() };
    if (W.mode === 'import') { req.importId = S.importId; req.contentCompare = W.content === undefined ? true : W.content; }
    else { req.all = true; req.contentCompare = !!W.content; if (W.mode === 'manual') { var fam = [], ov2 = []; Object.keys(view.solSel).forEach(function (f) { var x = view.solSel[f]; if (x && x.on) { fam.push(f); if (x.tier && x.tier !== 'auto') { ov2.push(f + ':' + x.tier); } } }); req.families = fam; req.tierOverride = ov2.join(','); } else { req.tierOverride = ''; } }
    var t0 = Date.now(); setStatus('Starting...', 'busy');
    act('pkg/compare', req).then(function (r) {
      if (!r || r.ok === false) { W.busy = false; setStatus((r && r.error) || 'The comparison did not start. Go back and try again.', 'warn'); nav(function () { go(1); }, function () { go(2); }, 'Try again'); return; }
      return wzWaitJob('Compare', t0, function (run, pr) { var v = pr.value > 0 ? pr.value : 30; fill.style.width = Math.max(8, v) + '%'; setStatus(pr.text || 'Reading the tenants...', 'busy'); }).then(function (job) {
        W.busy = false; fill.style.width = '100%';
        if (job && job.state === 'failed') { setStatus('The comparison failed: ' + (job.error || 'unknown error'), 'warn'); nav(function () { go(1); }, function () { go(2); }, 'Try again'); return; }
        api('GET', 'pkg').then(function (p) { W.rows = p.rows || []; setStatus(''); go(3); });
      });
    });
  }
  function selectable(r) { return r.state === 'Missing' || (r.state === 'Drifted' && r.type !== 'ConditionalAccessPolicy'); }
  function drawReview() {
    body.appendChild(el('h4', { text: 'Step 4 - Review and choose the policies' }));
    var miss = W.rows.filter(function (r) { return r.state === 'Missing'; }).length, have = W.rows.filter(function (r) { return r.state === 'InDesiredState'; }).length, diff = W.rows.filter(function (r) { return r.state === 'Drifted'; }).length;
    body.appendChild(el('p', {}, [el('span', { class: 'badge b-warn', text: miss + ' not deployed' }), document.createTextNode(' '), el('span', { class: 'badge b-ok', text: have + ' already in tenant' }), document.createTextNode(' '), diff ? el('span', { class: 'badge', text: diff + ' differ from the JSON' }) : null]));
    if (!W.rows.length) { body.appendChild(note('Nothing was found to deploy for this selection. Go back and choose other solutions or customers.', 'warn')); nav(function () { go(1); }, null); return; }
    var cnt = el('b', { text: '' });
    W.plan = makePlanView({ empty: 'Nothing to show.', onChange: function () { upd(); } }); W.plan.set(W.rows);
    W.plan.selectWhere(function (r) { return r.state === 'Missing'; });
    body.appendChild(el('div', { class: 'toolbar' }, [btn('Select all missing', 'sm', function () { W.plan.selectWhere(function (r) { return r.state === 'Missing'; }); upd(); }), btn('Missing + differing', 'sm', function () { W.plan.selectWhere(selectable); upd(); }), btn('Select none', 'sm', function () { W.plan.setSelected([]); upd(); }), el('span', {}, [cnt, document.createTextNode(' selected')])]));
    var scroll = el('div', { class: 'wzscroll' }, [W.plan.el]); body.appendChild(scroll);
    var nb = nav(function () { go(1); }, function () { W.sel = W.plan.selectedRows().filter(selectable); W.dryDone = false; go(4); }, 'Next: options and preview', true);
    function upd() { var n = W.plan.selectedRows().filter(selectable).length; cnt.textContent = String(n); if (nb) { nb.disabled = !n; } }
    upd();
  }
  function resultTable(rows) {
    var t = makeTable({ key: 'k', search: false, max: 260, columns: [{ k: 'outcome', l: 'Result', t: 'badge' }, { k: 'tenant', l: 'Customer' }, { k: 'type', l: 'Type' }, { k: 'name', l: 'Policy' }, { k: 'detail', l: 'Details / error', pre: true }], empty: 'No results.' });
    t.set((rows || []).map(function (x, i) { x.k = i; return x; })); return t;
  }
  function counts(rows) { var c = {}; (rows || []).forEach(function (r) { c[r.outcome] = (c[r.outcome] || 0) + 1; }); return Object.keys(c).map(function (k) { return c[k] + ' ' + k.toLowerCase(); }).join(', '); }
  function runApply(dry, done) {
    W.busy = true; var t0 = Date.now(); setStatus(dry ? 'Preparing the preview...' : 'Deploying...', 'busy'); foot.querySelectorAll('button').forEach(function (b) { if (b.textContent !== 'Cancel') { b.disabled = true; } });
    var body0 = { rowIds: W.sel.map(function (r) { return r.id; }), dry: dry, bg: W.bg, caState: W.caState, includeDrifted: W.sel.some(function (r) { return r.state === 'Drifted'; }) }; if (!dry) { body0.confirmed = true; }
    return act('pkg/apply', body0).then(function (r) {
      if (!r || r.ok === false) { W.busy = false; setStatus((r && r.error) || 'Cancelled before anything was changed.', r && r.error ? 'warn' : ''); if (W.step === 5) { go(4); } else { draw(); } return; }
      return wzWaitJob(dry ? 'Dry run' : 'Apply configuration', t0, function (run, pr) { setStatus((dry ? 'Preview: ' : 'Deploying: ') + (pr.text || 'working...'), 'busy'); }).then(function (job) {
        W.busy = false; return api('GET', 'applylog').then(function (a) { done(job, a.rows || []); });
      });
    });
  }
  function drawOptions() {
    body.appendChild(el('h4', { text: 'Step 5 - Options and preview' }));
    var by = {}; W.sel.forEach(function (r) { (by[r.tenantId] = by[r.tenantId] || { name: r.tenant, rows: [] }).rows.push(r); });
    var cust = {}; customerRows().forEach(function (c) { cust[c.tenantId] = c; });
    var t = el('table', { class: 'kvt' });
    Object.keys(by).forEach(function (id) { var g = by[id]; var ca = g.rows.filter(function (r) { return r.type === 'ConditionalAccessPolicy'; }).length; var oth = g.rows.length - ca; var c = cust[id] || {}; t.appendChild(el('tr', {}, [el('th', { text: g.name }), el('td', { text: g.rows.length + ' item(s): ' + ca + ' Conditional Access, ' + oth + ' Intune / groups / other' }), el('td', {}, [el('span', { class: 'badge ' + (c.write ? 'b-ok' : ''), text: c.write ? 'Sign-in ready' : 'You will be asked to approve the write permission' })])])); });
    body.appendChild(t);
    body.appendChild(note('Conditional Access policies are created OFF (or report-only). Intune policies are created unassigned. Nothing is deleted. Groups and named locations the policies need are created automatically. A restore point is saved so the whole deployment can be undone.'));
    var caSel = el('select', {}, [el('option', { value: 'off', text: 'Conditional Access policies: create OFF (recommended)' }), el('option', { value: 'report', text: 'Conditional Access policies: create in report-only' })]); caSel.value = W.caState; caSel.onchange = function () { W.caState = caSel.value; };
    var bgIn = uiField('bg', el('input', { type: 'text', placeholder: 'Break-glass group id (GUID) to exclude from new Conditional Access policies - optional', style: 'width:100%;margin-top:10px' })); bgIn.addEventListener('change', function () { W.bg = bgIn.value.trim(); }); W.bg = bgIn.value.trim();
    body.appendChild(caSel); body.appendChild(bgIn);
    var pv = el('div', { class: 'wzpreview' }); body.appendChild(pv);
    if (W.preview) { pv.appendChild(el('p', { class: 'muted', text: 'Preview result: ' + counts(W.preview) + '. Nothing was changed.' })); pv.appendChild(resultTable(W.preview).el); }
    var nb = nav(function () { go(3); }, function () { W.bg = bgIn.value.trim(); W.caState = caSel.value; if (confirm('Deploy ' + W.sel.length + ' item(s) to ' + Object.keys(by).length + ' customer(s) now?')) { go(5); } }, 'Deploy now');
    foot.insertBefore(btn('Preview (no changes)', '', function () { W.bg = bgIn.value.trim(); W.caState = caSel.value; runApply(true, function (job, rows) { W.preview = rows; draw(); setStatus(job && job.state === 'failed' ? 'The preview failed: ' + job.error : 'Preview finished - nothing was changed.', job && job.state === 'failed' ? 'warn' : 'ok'); }); }), nb);
  }
  function drawDeploy() {
    body.appendChild(el('h4', { text: 'Step 6 - Deploying' })); body.appendChild(el('p', { class: 'muted', text: 'Please keep this window open. If Microsoft asks for a sign-in or permission, approve it in the browser window that opens.' }));
    var bar = el('div', { class: 'wzbar' }, [el('div', { class: 'wzfill' })]); body.appendChild(bar); bar.firstChild.style.width = '10%'; nav(null, null);
    runApply(false, function (job, rows) { W.result = { job: job, rows: rows }; go(6); });
    var iv = setInterval(function () { if (!document.body.contains(ov) || W.step !== 5) { clearInterval(iv); return; } var pr = (S.state && S.state.progress) || {}; bar.firstChild.style.width = Math.max(10, pr.value || 30) + '%'; }, 1500);
  }
  function drawResult() {
    var r = W.result || { rows: [] }; var failed = r.rows.filter(function (x) { return x.outcome === 'Failed'; }), okc = r.rows.filter(function (x) { return /Created|Updated/.test(x.outcome); }).length;
    body.appendChild(el('h4', { text: 'Done' }));
    body.appendChild(note((failed.length ? okc + ' deployed, ' + failed.length + ' failed.' : 'All ' + okc + ' item(s) were deployed.') + ' (' + counts(r.rows) + ')', failed.length ? 'warn' : 'ok'));
    if (failed.length) { body.appendChild(note('Failed items are listed below with the reason. Fix the cause (often a missing permission or role) and run the deployment again: items that already exist are skipped automatically.', 'warn')); }
    body.appendChild(resultTable(r.rows).el);
    body.appendChild(el('p', { class: 'muted', text: 'Everything created can be removed again under Delete / undo.' }));
    nav(null, function () { close(); showPolicyTab('delete'); }, 'Open Delete / undo', false, 'Close');
    if (failed.length) { foot.insertBefore(btn('Deploy again', '', function () { W.rows = []; go(2); }), foot.lastChild); }
    setStatus('');
  }
  function draw() {
    body.textContent = ''; drawHead();
    [drawCustomers, drawWhat, drawCheck, drawReview, drawOptions, drawDeploy, drawResult][W.step === 6 ? 6 : W.step]();
  }
  draw();
}
function showPolicyTab(n) { var b = document.querySelectorAll('.ptab'); var map = { auto: 0, manual: 1, import: 2, settings: 3, fixes: 4, delete: 5 }; if (b[map[n]]) { b[map[n]].click(); } }
})();
