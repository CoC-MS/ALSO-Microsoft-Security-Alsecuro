/* ALSecuro Dashboard Redesign: customizable card catalogue, Security Assessment navigation tree,
   Overview with combined posture scores & info popovers, Microsoft 365 2x2 pillars & collapsible groups,
   Azure compact findings navigation / multi-facet filters / CSV & XLSX export, generic Details side panel,
   and Reports & History view. Plain vanilla JS, zero external dependencies, all tenant data escaped via textContent. */
(function () {
  'use strict';
  var C = null; // context injected from app.js
  var PANEL = { list: [], idx: -1, opener: null, keyHandler: null, activeKey: null };
  var POPOVER = null;
  var SEVRANK = { critical: 0, high: 1, medium: 2, moderate: 2, low: 3, informational: 4, info: 4, none: 5 };
  var AZ_CATS = ['Identity & Access', 'Compute', 'Network', 'Storage & Data', 'Governance & Compliance', 'Defender for Cloud'];
  var M365_PILLARS_FALLBACK = [
    { id: 'Identity', title: 'Identity', icon: 'user' },
    { id: 'Devices', title: 'Devices', icon: 'device' },
    { id: 'Data', title: 'Data', icon: 'mail' },
    { id: 'Apps', title: 'Applications', icon: 'app' }
  ];

  function $(s, r) { return (r || document).querySelector(s); }
  function el(t, a, k) { return C.el(t, a, k); }
  function btn(t, cls, fn) { return C.btn(t, cls, fn); }
  function note(t, cls) { return C.note(t, cls); }
  function esc(v) { return v === null || v === undefined ? '' : String(v); }
  function sevRank(s) { var v = SEVRANK[esc(s).toLowerCase()]; return v === undefined ? 9 : v; }
  function scoreCls(v, goodT, warnT) {
    if (v === null || v === undefined || v === '' || isNaN(Number(v))) { return 'na'; }
    var n = Number(v); goodT = goodT || 70; warnT = warnT || 50;
    return n >= goodT ? 'ok' : n >= warnT ? 'warn' : 'bad';
  }
  function svgIcon(name) {
    var paths = {
      overview: '<rect x="3" y="3" width="8" height="8"/><rect x="13" y="3" width="8" height="5"/><rect x="13" y="10" width="8" height="11"/><rect x="3" y="13" width="8" height="8"/>',
      m365: '<rect x="3" y="3" width="8" height="8"/><rect x="13" y="3" width="8" height="8"/><rect x="3" y="13" width="8" height="8"/><rect x="13" y="13" width="8" height="8"/>',
      azure: '<path d="M13 3L4 19h5l4-7.5L15.5 16H11l-1.5 3H20L13 3z"/>',
      user: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a6 6 0 0 1 12 0v2"/>',
      device: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
      mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
      app: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
      shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
      info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>'
    };
    var span = el('span', { class: 'dash-ico', 'aria-hidden': 'true' });
    span.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + (paths[name] || paths.shield) + '</svg>';
    return span;
  }

  /* ---------- state helpers (remembered via S.ui + saveUi) ---------- */
  function dashViewState() {
    var v = C.S.ui.dashView;
    if (!v || typeof v !== 'object') { v = { section: 'overview', pillar: '', sub: '', azTab: 'baseline' }; }
    if (!v.section) { v.section = 'overview'; }
    return v;
  }
  function setDashView(patch, pushHash) {
    var cur = Object.assign({ section: 'overview', pillar: '', sub: '', azTab: 'baseline' }, dashViewState(), patch || {});
    C.S.ui.dashView = cur;
    // keep dashFilter in sync with navigation tree
    var D = C.S.ui.dashFilter || { cat: '', sub: '', customers: [] };
    if (cur.section === 'm365') { D.cat = 'M365'; D.sub = cur.pillar || ''; }
    else if (cur.section === 'azure') { D.cat = 'Azure'; D.sub = cur.sub || ''; }
    else { D.cat = ''; D.sub = ''; }
    C.S.ui.dashFilter = D;
    if (C.getView().DF) { C.getView().DF = D; }
    C.saveUi({ dashView: cur, dashFilter: D });
    if (cur.section === 'azure' && cur.sub) {
      var af = azFilterState(); af.categories = [cur.sub]; saveAzFilter(af);
    } else if (cur.section === 'azure' && patch && 'sub' in patch && !patch.sub) {
      var af2 = azFilterState(); af2.categories = []; saveAzFilter(af2);
    }
    syncNavActive();
    if (pushHash !== false) {
      if (C.S.page !== 'dashboard') { location.hash = '#dashboard'; return; }
      window.scrollTo(0, 0);
      drawDashboard();
    }
  }
  function navTreeState() {
    var t = C.S.ui.navTree;
    if (!t || typeof t !== 'object') { t = { m365: true, azure: true }; }
    return t;
  }
  function groupExpandState() {
    var g = C.S.ui.dashGroups;
    if (!g || typeof g !== 'object') { g = {}; }
    return g;
  }
  function azFilterState() {
    var f = C.S.ui.azFilter;
    if (!f || typeof f !== 'object') { f = {}; }
    return {
      categories: Array.isArray(f.categories) ? f.categories.slice() : [],
      severities: Array.isArray(f.severities) ? f.severities.slice() : [],
      subscriptions: Array.isArray(f.subscriptions) ? f.subscriptions.slice() : [],
      resourceTypes: Array.isArray(f.resourceTypes) ? f.resourceTypes.slice() : [],
      recId: esc(f.recId || ''),
      q: esc(f.q || '')
    };
  }
  function saveAzFilter(f) {
    C.S.ui.azFilter = f;
    C.saveUi({ azFilter: f });
  }
  function tableColsState() {
    var tc = C.S.ui.tableCols;
    if (!tc || typeof tc !== 'object') { tc = {}; }
    return tc;
  }

  /* ---------- layout migration & customizable card catalogue ---------- */
  function migrateLayout() {
    var L = C.dashLayout();
    L.sizes = (L.sizes && typeof L.sizes === 'object' && !Array.isArray(L.sizes)) ? L.sizes : {};
    L.added = (L.added && typeof L.added === 'object' && !Array.isArray(L.added)) ? L.added : {};
    L.removed = (L.removed && typeof L.removed === 'object' && !Array.isArray(L.removed)) ? L.removed : {};
    L.sectionOrder = (L.sectionOrder && typeof L.sectionOrder === 'object' && !Array.isArray(L.sectionOrder)) ? L.sectionOrder : {};
    L.customCards = Array.isArray(L.customCards) ? L.customCards : [];
    // migrate legacy pin/hidden arrays into overview added/removed cleanly (only once)
    if (!L._migratedV2) {
      L._migratedV2 = true;
      (L.pin || []).forEach(function (k) {
        if (['secureScoreAvg', 'mdcSecureScoreAvg', 'm365ScoreAvg', 'cloudScoreAvg'].indexOf(k) < 0) {
          L.added.Overview = L.added.Overview || [];
          if (L.added.Overview.indexOf(k) < 0) { L.added.Overview.push(k); }
        }
      });
    }
    return L;
  }

  function buildCardCatalogue(r, L) {
    var cfg = (r && r.dashboardConfig) || {};
    var out = [], byId = {};
    // 1. Overview & posture cards from config/dashboard-cards.json
    (cfg.overviewCards || []).forEach(function (c) {
      var o = Object.assign({ key: c.id, label: c.title, field: c.metric, cat: c.section || 'Overview', sub: c.pillar || '', size: c.size || 'medium', kind: c.kind || 'metric', defaultVisible: c.defaultVisible !== false }, c);
      out.push(o); byId[o.id] = o;
    });
    // 2. All tiles from config/report-categories.json (preserving legacy cards like adminNoMfa, gaEligible, etc.)
    (r.tiles || []).forEach(function (t) {
      if (byId[t.key]) {
        byId[t.key].report = t.report || byId[t.key].report;
        if (!byId[t.key].drill && t.drill) { byId[t.key].drill = t.drill; }
        return;
      }
      var sec = t.cat === 'M365' ? 'M365' : (t.cat === 'Azure' ? 'Azure' : 'Overview');
      var o = Object.assign({}, t, {
        id: t.key, title: t.label, section: sec, pillar: t.sub || '', metric: t.field,
        kind: 'metric', size: 'small', defaultVisible: !t.defaultHidden,
        description: t.description || (t.cat === 'M365' ? 'Microsoft 365 / ' + (t.sub === '*' ? 'Overview' : t.sub) : t.cat === 'Azure' ? 'Azure / ' + (t.sub === '*' ? 'Overview' : t.sub) : 'Overview')
      });
      out.push(o); byId[o.id] = o;
    });
    // 3. User-created custom cards
    (L.customCards || []).forEach(function (cc) {
      if (!cc || !cc.id || byId[cc.id]) { return; }
      var o = Object.assign({ kind: 'custom', size: cc.size || 'small', defaultVisible: true, isCustom: true }, cc);
      out.push(o); byId[o.id] = o;
    });
    out.forEach(function (c) {
      c.isNew = !!(L.seen && L.seen.indexOf(c.id) < 0 && !c.isCustom);
      if (L.sizes && L.sizes[c.id]) { c.size = L.sizes[c.id]; }
    });
    return { list: out, byId: byId };
  }

  function getSectionCards(sectionId, r, L, catData) {
    var added = (L.added && L.added[sectionId]) || [];
    var removed = (L.removed && L.removed[sectionId]) || [];
    var list = catData.list.filter(function (c) {
      if (removed.indexOf(c.id) >= 0) { return false; }
      if (added.indexOf(c.id) >= 0) { return true; }
      if (sectionId === 'Overview') { return c.section === 'Overview' && c.defaultVisible; }
      if (sectionId === 'M365') { return c.section === 'M365' && c.isCustom && !c.pillar; }
      if (sectionId === 'Azure') { return c.section === 'Azure' && c.isCustom; }
      return false;
    });
    var ord = (L.sectionOrder && L.sectionOrder[sectionId]) || (L.order && L.order[sectionId]) || [];
    return list.map(function (c, i) { var idx = ord.indexOf(c.id); return { c: c, o: idx < 0 ? 1e6 + i : idx }; })
      .sort(function (a, b) { return a.o - b.o; }).map(function (x) { return x.c; });
  }

  function computeCustomerScope(r, D, customScope) {
    var all = (r && r.customers) || [];
    if (customScope && customScope !== 'current') {
      return all.filter(function (c) { return c.tenantId === customScope; });
    }
    var ids = (D && D.customers) || [];
    return ids.length ? all.filter(function (c) { return ids.indexOf(c.tenantId) >= 0; }) : all;
  }

  function computeMean(rows, field) {
    var vals = rows.map(function (c) { return c[field]; }).filter(function (v) { return v !== null && v !== undefined && v !== '' && !isNaN(Number(v)); });
    return { value: vals.length ? Math.round(10 * vals.reduce(function (a, b) { return a + Number(b); }, 0) / vals.length) / 10 : null, count: vals.length, total: rows.length };
  }

  function computeSum(rows, field) {
    var n = 0, any = false;
    rows.forEach(function (c) { var v = Number(c[field]); if (!isNaN(v) && c[field] !== null && c[field] !== undefined && c[field] !== '') { n += v; any = true; } });
    return any ? n : null;
  }

  function computePostureAggregate(rows, domain) {
    var prop = domain === 'm365' ? 'm365Posture' : 'azurePosture';
    var scores = [], compA = [], compE = [], singleOnly = 0, noMdc = 0;
    rows.forEach(function (c) {
      var p = c[prop];
      if (!p) { return; }
      if (p.Score !== null && p.Score !== undefined) { scores.push(Number(p.Score)); }
      if (p.Mode === 'single') { singleOnly++; }
      var comps = p.Components || [];
      if (comps[0] && comps[0].Available && comps[0].Value !== null && comps[0].Value !== undefined) { compA.push(Number(comps[0].Value)); }
      if (comps[1] && comps[1].Available && comps[1].Value !== null && comps[1].Value !== undefined) { compE.push(Number(comps[1].Value)); }
      else if (domain === 'azure' && p.Score !== null && p.Score !== undefined) { noMdc++; }
    });
    var avg = function (arr) { return arr.length ? Math.round(10 * arr.reduce(function (s, v) { return s + v; }, 0) / arr.length) / 10 : null; };
    var score = avg(scores);
    return {
      domain: domain,
      score: score,
      status: scoreCls(score),
      statusLabel: score === null ? 'No data' : (score >= 70 ? 'Good' : 'Needs attention'),
      included: scores.length,
      total: rows.length,
      alsecuroAvg: avg(compA),
      alsecuroCount: compA.length,
      externalAvg: avg(compE),
      externalCount: compE.length,
      singleOnly: singleOnly,
      noMdcCount: noMdc
    };
  }

  function computeCardPreview(card, r, rows) {
    if (card.kind === 'posture') {
      var pa = computePostureAggregate(rows, card.domain);
      return { text: pa.score === null ? 'n/a' : pa.score + '%', cls: pa.status, raw: pa.score };
    }
    if (card.kind === 'priority') {
      var crit = computeSum(rows, 'critical') || 0, high = computeSum(rows, 'high') || 0;
      return { text: (crit + high) + ' items', cls: crit ? 'bad' : (high ? 'warn' : 'ok'), raw: crit + high };
    }
    var scope = card.isCustom ? computeCustomerScope(r, C.getView().DF, card.customerScope) : rows;
    if (card.isCustom && card.severityFilter && card.severityFilter !== 'All' && (card.metric === 'azureNc' || card.metric === 'mdcRecs' || card.metric === 'm365Critical' || card.metric === 'm365High')) {
      var sv = card.severityFilter.toLowerCase();
      var tids = scope.map(function (x) { return x.tenantId; });
      var list = card.metric === 'azureNc' ? (r.azureFindings || []) : card.metric === 'mdcRecs' ? (r.mdcRecs || []) : (r.allM365Findings || []);
      var cnt = list.filter(function (x) { return tids.indexOf(x.tenantId) >= 0 && esc(x.severity).toLowerCase() === sv; }).length;
      return { text: String(cnt), cls: cnt ? (sv === 'critical' || sv === 'high' ? 'bad' : 'warn') : 'ok', raw: cnt };
    }
    var f = card.metric || card.field;
    if (f === '@customers') { return { text: String(scope.length), cls: 'info', raw: scope.length }; }
    if (card.agg === 'avg' || f === 'secureScore' || f === 'mdcSecureScore' || f === 'm365Score' || f === 'azureScore' || f === 'azureRawScore') {
      var m = computeMean(scope, f);
      return { text: m.value === null ? 'n/a' : m.value + '%', cls: scoreCls(m.value), raw: m.value, count: m.count, total: m.total };
    }
    var s = computeSum(scope, f);
    return { text: s === null ? 'n/a' : String(s), cls: s === null ? 'na' : (s ? (card.sev || 'warn') : 'ok'), raw: s };
  }

  /* ---------- Security Assessment collapsible sidebar tree ---------- */
  function buildNav() {
    var nav = $('#nav'); if (!nav) { return; }
    nav.textContent = '';
    var tree = navTreeState();
    var r = C.getView().dlast || {};
    var cfg = (r && r.dashboardConfig) || {};
    var m365Pillars = (cfg.m365Pillars && cfg.m365Pillars.length) ? cfg.m365Pillars : M365_PILLARS_FALLBACK;
    var azCatObj = ((r.categories || []).filter(function (x) { return x.id === 'Azure'; })[0]);
    var azSubs = (azCatObj && azCatObj.subs && azCatObj.subs.length) ? azCatObj.subs : AZ_CATS.map(function (x) { return { id: x, title: x }; });

    nav.appendChild(el('div', { class: 'navgrp', text: 'Security Assessment' }));

    function makeTreeLink(label, iconName, attrs, onClick) {
      var a = el('a', Object.assign({ href: attrs.href || '#dashboard', title: label }, attrs));
      if (iconName) {
        if (C.NAVICON && C.NAVICON[iconName]) {
          a.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true">' + C.NAVICON[iconName] + '</svg>';
        } else {
          a.appendChild(svgIcon(iconName));
        }
      }
      a.appendChild(el('span', { text: label }));
      if (onClick) { a.addEventListener('click', function (e) { e.preventDefault(); onClick(); }); }
      return a;
    }

    // 1. Overview
    nav.appendChild(makeTreeLink('Overview', 'dashboard', { 'data-p': 'dashboard', 'data-dv': 'overview', class: 'nav-item' }, function () {
      setDashView({ section: 'overview', pillar: '', sub: '' });
    }));

    // 2. Microsoft 365 expandable tree branch
    function buildBranch(key, title, iconKey, children, onHeadClick) {
      var wrap = el('div', { class: 'navbranch' });
      var open = tree[key] !== false;
      var row = el('div', { class: 'navbranch-row' });
      var chev = el('button', { type: 'button', class: 'navchev', 'aria-expanded': open ? 'true' : 'false', 'aria-label': 'Toggle ' + title, text: open ? '▾' : '▸' });
      var head = makeTreeLink(title, iconKey, { 'data-p': 'dashboard', 'data-dv': key, class: 'nav-item navbranch-link' }, onHeadClick);
      var kids = el('div', { class: 'navkids' + (open ? '' : ' hidden') });
      children.forEach(function (ch) { kids.appendChild(ch); });
      chev.onclick = function (e) {
        e.stopPropagation();
        var next = kids.classList.contains('hidden');
        kids.classList.toggle('hidden', !next);
        chev.textContent = next ? '▾' : '▸';
        chev.setAttribute('aria-expanded', next ? 'true' : 'false');
        var nt = navTreeState(); nt[key] = next; C.S.ui.navTree = nt; C.saveUi({ navTree: nt });
      };
      row.appendChild(chev); row.appendChild(head);
      wrap.appendChild(row); wrap.appendChild(kids);
      return wrap;
    }

    var m365Kids = m365Pillars.map(function (p) {
      return makeTreeLink(p.title, null, { 'data-p': 'dashboard', 'data-dv': 'm365:' + p.id, class: 'navsub' }, function () {
        setDashView({ section: 'm365', pillar: p.id, sub: '' });
      });
    });
    nav.appendChild(buildBranch('m365', 'Microsoft 365', 'm365', m365Kids, function () {
      setDashView({ section: 'm365', pillar: '', sub: '' });
    }));

    var azKids = azSubs.map(function (s) {
      return makeTreeLink(s.title, null, { 'data-p': 'dashboard', 'data-dv': 'azure:' + s.id, class: 'navsub' }, function () {
        setDashView({ section: 'azure', pillar: '', sub: s.id });
      });
    });
    nav.appendChild(buildBranch('azure', 'Azure', 'azure', azKids, function () {
      setDashView({ section: 'azure', pillar: '', sub: '' });
    }));

    // 4. Security Alerts + 5. Reports & History
    nav.appendChild(makeTreeLink('Security Alerts', 'alerts', { href: '#alerts', 'data-p': 'alerts', class: 'nav-item' }));
    nav.appendChild(makeTreeLink('Reports & History', 'reports', { href: '#reports', 'data-p': 'reports', class: 'nav-item' }));

    // Existing workspace pages kept reachable cleanly
    var OTHER = [
      ['Workspace', [['home', 'Home'], ['customers', 'Customers'], ['assessment', 'Assessment'], ['vulns', 'Vulnerabilities'], ['docs', 'Documentation']]],
      ['Changes', [['packages', 'Remediation / Deployment'], ['clone', 'Clone & Backup'], ['undo', 'Undo / Delete']]]
    ];
    OTHER.forEach(function (grp) {
      nav.appendChild(el('div', { class: 'navgrp', text: grp[0] }));
      grp[1].forEach(function (p) {
        nav.appendChild(makeTreeLink(p[1], p[0], { href: '#' + p[0], 'data-p': p[0], class: 'nav-item' }));
      });
    });
    var setA = makeTreeLink('Settings', 'settings', { href: '#settings', 'data-p': 'settings', class: 'nav-item navlow' });
    var secA = makeTreeLink('Security info', 'security', { href: '#security', 'data-p': 'security', class: 'nav-item' });
    nav.appendChild(setA); nav.appendChild(secA);
    syncNavActive();
  }

  function syncNavActive() {
    var p = C.S.page;
    var dv = dashViewState();
    var targetDv = dv.section === 'm365' ? (dv.pillar ? 'm365:' + dv.pillar : 'm365')
      : dv.section === 'azure' ? (dv.sub ? 'azure:' + dv.sub : 'azure') : 'overview';
    Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) {
      var dp = a.getAttribute('data-p');
      var adv = a.getAttribute('data-dv');
      var on = (dp === 'dashboard') ? (p === 'dashboard' && adv === targetDv) : (dp === p);
      a.classList.toggle('on', on);
      if (on) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
  }

  /* ---------- Score Info Popover ---------- */
  function closePopover() {
    if (POPOVER) { POPOVER.remove(); POPOVER = null; }
  }
  document.addEventListener('click', function (e) {
    if (POPOVER && !POPOVER.contains(e.target) && !e.target.closest('.info-btn')) { closePopover(); }
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && POPOVER) { closePopover(); }
  });

  function makeInfoButton(infoKey, r, extraLines) {
    var b = el('button', { type: 'button', class: 'info-btn', title: 'How this score is calculated', 'aria-label': 'Score calculation details' }, [svgIcon('info')]);
    b.onclick = function (e) {
      e.stopPropagation();
      var already = POPOVER && POPOVER._anchor === b;
      closePopover();
      if (already) { return; }
      var infoMap = (r && r.dashboardConfig && r.dashboardConfig.posture && r.dashboardConfig.posture.info) || {};
      var info = infoMap[infoKey] || { title: 'Score information', source: 'Derived from assessment data.', formula: '', missing: '' };
      var pop = el('div', { class: 'score-popover', role: 'dialog', 'aria-label': info.title });
      pop._anchor = b;
      pop.appendChild(el('div', { class: 'spop-head' }, [
        el('strong', { text: info.title }),
        btn('×', 'sm ghost', function (ev) { ev.stopPropagation(); closePopover(); })
      ]));
      if (info.source) { pop.appendChild(el('p', {}, [el('b', { text: 'Source: ' }), document.createTextNode(info.source)])); }
      if (info.formula) { pop.appendChild(el('p', {}, [el('b', { text: 'Calculation: ' }), document.createTextNode(info.formula)])); }
      if (info.missing) { pop.appendChild(el('p', {}, [el('b', { text: 'Missing data: ' }), document.createTextNode(info.missing)])); }
      (extraLines || []).forEach(function (ln) { if (ln) { pop.appendChild(el('p', { class: 'muted', text: ln })); } });
      if (r && r.generatedUtc) { pop.appendChild(el('p', { class: 'muted spop-ts', text: 'Last refreshed: ' + C.fmtLocal(r.generatedUtc) })); }
      document.body.appendChild(pop);
      var rect = b.getBoundingClientRect();
      var top = rect.bottom + 8 + window.scrollY;
      var left = Math.min(window.innerWidth - 370, Math.max(12, rect.left + window.scrollX - 140));
      pop.style.top = top + 'px';
      pop.style.left = left + 'px';
      POPOVER = pop;
    };
    return b;
  }

  /* ---------- Posture Card component ---------- */
  function renderPostureCard(card, r, rows, compact) {
    var pa = computePostureAggregate(rows, card.domain);
    var isM365 = card.domain === 'm365';
    var infoKey = isM365 ? 'm365Posture' : 'azurePosture';
    var extra = [
      'Customers included: ' + pa.included + ' of ' + pa.total + ' selected customer(s) have data.',
      isM365
        ? ('Components: ALSecuro Score M365 = ' + (pa.alsecuroAvg === null ? 'n/a' : pa.alsecuroAvg + '%') + ' · Microsoft Secure Score = ' + (pa.externalAvg === null ? 'n/a' : pa.externalAvg + '%'))
        : ('Components: ALSecuro Score Cloud = ' + (pa.alsecuroAvg === null ? 'n/a' : pa.alsecuroAvg + '%') + ' · Defender for Cloud = ' + (pa.externalAvg === null ? 'n/a (not applicable / no data)' : pa.externalAvg + '%'))
    ];
    if (!isM365 && pa.noMdcCount > 0 && pa.included > 0) {
      extra.push('Defender for Cloud had no score for ' + pa.noMdcCount + ' customer(s); those use ALSecuro Score Cloud alone (100% weight).');
    }

    var badgeCls = pa.status === 'ok' ? 'b-ok' : (pa.status === 'na' ? '' : (pa.status === 'bad' ? 'b-bad' : 'b-warn'));
    var ring = el('div', { class: 'posture-ring ' + pa.status });
    ring.style.setProperty('--p', pa.score === null ? 0 : Math.max(0, Math.min(100, pa.score)));
    ring.appendChild(el('span', { class: 'posture-val', text: pa.score === null ? 'n/a' : pa.score + '%' }));

    var compLine = el('div', { class: 'posture-comps' });
    if (isM365) {
      compLine.appendChild(el('span', { text: 'ALSecuro M365: ' + (pa.alsecuroAvg === null ? 'n/a' : pa.alsecuroAvg + '%') }));
      compLine.appendChild(el('span', { class: 'dot', text: '·' }));
      compLine.appendChild(el('span', { text: 'Microsoft Secure Score: ' + (pa.externalAvg === null ? 'n/a' : pa.externalAvg + '%') }));
    } else {
      compLine.appendChild(el('span', { text: 'ALSecuro Cloud: ' + (pa.alsecuroAvg === null ? 'n/a' : pa.alsecuroAvg + '%') }));
      compLine.appendChild(el('span', { class: 'dot', text: '·' }));
      compLine.appendChild(el('span', { text: pa.externalAvg === null ? 'Defender for Cloud: n/a (ALSecuro only)' : 'Defender for Cloud: ' + pa.externalAvg + '%' }));
    }

    var infoBtn = makeInfoButton(infoKey, r, extra);
    var head = el('div', { class: 'posture-head' }, [
      el('div', { class: 'posture-title' }, [svgIcon(isM365 ? 'm365' : 'azure'), el('span', { text: card.title })]),
      el('div', { class: 'posture-right' }, [
        el('span', { class: 'badge ' + badgeCls, text: pa.statusLabel }),
        infoBtn
      ])
    ]);
    var body = el('div', { class: 'posture-body' }, [
      ring,
      el('div', { class: 'posture-meta' }, [
        el('div', { class: 'posture-cap', text: 'Security posture score' }),
        compLine,
        el('div', { class: 'muted posture-cov', text: pa.total > 1 ? ('Average across ' + pa.included + ' of ' + pa.total + ' customer(s) with data') : (pa.included ? '1 customer assessed' : 'No assessment data yet') })
      ])
    ]);
    var node = el('div', { class: 'card posture-card' + (compact ? ' compact' : '') + ' dcard-' + (card.size || 'medium'), tabindex: compact ? '-1' : '0', role: compact ? null : 'button' }, [head, body]);
    if (!compact) {
      var go = function () { setDashView({ section: isM365 ? 'm365' : 'azure', pillar: '', sub: '' }); };
      node.onclick = function (e) { if (e.target.closest('.info-btn')) { return; } go(); };
      node.onkeydown = function (e) { if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('.info-btn')) { e.preventDefault(); go(); } };
    }
    return node;
  }

  /* ---------- Priority actions card ---------- */
  function renderPriorityCard(card, r, rows, tids) {
    var allCust = C.withStatus(C.customerRows());
    var scopedCust = tids ? allCust.filter(function (c) { return tids.indexOf(c.tenantId) >= 0; }) : allCust;
    var critN = computeSum(rows, 'critical') || 0;
    var highN = computeSum(rows, 'high') || 0;
    var staleN = scopedCust.filter(C.isStaleRow).length;
    var connN = scopedCust.filter(function (c) { return c.statusKey === 'conn'; }).length;
    var jobs = (C.S.state && C.S.state.jobs) || [];
    var since = Date.now() - 864e5;
    var failedJobs = jobs.filter(function (j) { var t = Date.parse(j.finished || j.started || ''); return j.finished && C.jobBad(j) && (isNaN(t) || t >= since); });

    var items = [
      { label: 'Critical findings', sub: 'Highest-impact security findings across selected customers', count: critN, cls: critN ? 'b-bad' : 'b-ok', go: function () { openPriorityFindings('Critical', r, tids); } },
      { label: 'High findings', sub: 'High-severity security issues requiring remediation', count: highN, cls: highN ? 'b-warn' : 'b-ok', go: function () { openPriorityFindings('High', r, tids); } },
      { label: 'Outdated assessments', sub: 'Never assessed, last refresh failed, or stale data', count: staleN, cls: staleN ? 'b-warn' : 'b-ok', go: function () { C.setCustFilter('stale'); } }
    ];
    if (scopedCust.length) {
      items.push({ label: 'Connection issues', sub: 'Sign-in, GDAP or approval needed before data can refresh', count: connN, cls: connN ? 'b-bad' : 'b-ok', go: function () { C.setCustFilter('conn'); } });
    }
    if (jobs.length || failedJobs.length) {
      items.push({ label: 'Failed operations (24 h)', sub: failedJobs.length ? failedJobs.slice(0, 2).map(function (j) { return j.name; }).join(', ') : 'No failed jobs in the last 24 hours', count: failedJobs.length, cls: failedJobs.length ? 'b-warn' : 'b-ok', go: function () { location.hash = '#settings'; } });
    }

    var list = el('div', { class: 'prio-list' });
    items.forEach(function (it) {
      var row = el('button', { type: 'button', class: 'prio-row' }, [
        el('div', { class: 'prio-main' }, [el('strong', { text: it.label }), el('span', { class: 'muted', text: it.sub })]),
        el('span', { class: 'badge ' + it.cls, text: String(it.count) }),
        el('span', { class: 'prio-arr', 'aria-hidden': 'true', text: '→' })
      ]);
      row.onclick = it.go;
      list.appendChild(row);
    });
    return el('div', { class: 'card priority-card dcard-' + (card.size || 'wide') }, [
      el('div', { class: 'card-head-row' }, [el('h3', { text: card.title || 'Priority actions' }), el('span', { class: 'muted', text: 'Click any item to inspect' })]),
      list
    ]);
  }

  function openPriorityFindings(sev, r, tids) {
    var box = C.getView().ddetail; if (!box) { return; }
    var inT = function (id) { return !tids || tids.indexOf(id) >= 0; };
    var list = (r.attention || []).filter(function (x) { return esc(x.severity).toLowerCase() === sev.toLowerCase() && inT(x.tenantId); }).map(function (x, i) { return Object.assign({ k: i }, x); });
    box.textContent = '';
    box.appendChild(el('div', { class: 'detailhead' }, [
      el('h2', { text: sev + ' findings (' + list.length + ')' }),
      btn('Close', 'sm', function () { box.textContent = ''; })
    ]));
    var tbl = C.makeTable({
      key: 'k', max: 380,
      columns: [
        { k: 'severity', l: 'Severity', t: 'badge' },
        { k: 'tenant', l: 'Customer' },
        { k: 'cat', l: 'Section', f: function (v) { return v === 'M365' ? 'Microsoft 365' : v; } },
        { k: 'sub', l: 'Category' },
        { k: 'title', l: 'Finding' },
        { k: 'count', l: 'Items', num: true },
        { k: 'k', l: 'Action', render: function (td, row) {
          td.appendChild(btn('View details', 'sm', function (e) {
            e.stopPropagation();
            var idx = list.indexOf(row);
            openFindingPanel(normalizeAttentionItem(row), list.map(normalizeAttentionItem), idx, e.currentTarget);
          }));
        } }
      ],
      rows: list,
      empty: 'No ' + sev.toLowerCase() + ' findings for the selected customers.'
    });
    box.appendChild(tbl.el);
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function normalizeAttentionItem(x) {
    var isAz = x.resultId === 'AzureBaseline' || x.cat === 'Azure';
    return {
      id: x.id || ((isAz ? 'azb:' : 'm365:') + (x.tenantId || '') + ':' + (x.controlId || x.key || x.title || '')),
      source: isAz ? 'baseline' : 'm365',
      tenantId: x.tenantId,
      tenant: x.tenant,
      resultId: x.resultId || (isAz ? 'AzureBaseline' : ''),
      controlId: x.controlId || x.key || '',
      title: x.title,
      severity: x.severity,
      category: x.sub || x.area || '',
      subscription: x.subscription || '',
      resource: x.resource || '',
      resourceId: x.resourceId || '',
      description: x.detail || '',
      hint: x.rec || ''
    };
  }

  /* ---------- Generic Metric Card (for Overview custom additions & M365 groups) ---------- */
  function renderMetricCard(card, r, rows, tids, sectionId) {
    var pv = computeCardPreview(card, r, rows);
    var node = el('div', { class: 'card mcard ' + pv.cls + ' dcard-' + (card.size || 'small'), tabindex: '0', role: 'button', title: card.description || 'Click for details' });
    var top = el('div', { class: 'mcard-top' }, [
      el('div', { class: 'mcard-val ' + pv.cls, text: pv.text }),
      card.infoKey ? makeInfoButton(card.infoKey, r, pv.count !== undefined ? ['Based on ' + pv.count + ' of ' + pv.total + ' customer(s) with data.'] : []) : null
    ]);
    node.appendChild(top);
    node.appendChild(el('div', { class: 'mcard-title', text: card.title || card.label }));
    if (card.isNew) { node.appendChild(el('span', { class: 'badge newb', text: 'New' })); }
    if (card.isCustom) { node.appendChild(el('span', { class: 'badge mcard-cust', text: 'Custom' })); }
    var go = function () {
      if (card.action === 'nav:m365') { setDashView({ section: 'm365', pillar: '', sub: '' }); return; }
      if (card.action === 'nav:azure') { setDashView({ section: 'azure', pillar: '', sub: '' }); return; }
      if (card.id === 'cloudScoreAvg' || card.id === 'azureRawScoreAvg' || card.id === 'azureFindings') { setDashView({ section: 'azure', sub: '', azTab: 'baseline' }); return; }
      if (card.id === 'mdcSecureScoreAvg' || card.id === 'mdcRecs') { setDashView({ section: 'azure', sub: '', azTab: 'mdcrecs' }); return; }
      if (card.id === 'mdcAlerts') { openSecurityAlerts('Microsoft Defender for Cloud'); return; }
      var drill = card.drill || ('cat:' + (card.cat || 'M365') + '|' + (card.sub || ''));
      C.dashDetail(card.title || card.label, C.dashAction(drill), tids, 'cat:' + (card.cat || 'M365') + '|' + (card.sub || ''));
    };
    node.onclick = function (e) { if (e.target.closest('.info-btn')) { return; } go(); };
    node.onkeydown = function (e) { if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('.info-btn')) { e.preventDefault(); go(); } };
    if (sectionId) { attachDragReorder(node, card.id, sectionId); }
    return node;
  }

  function attachDragReorder(node, cardId, sectionId) {
    node.draggable = true;
    node.setAttribute('data-cid', cardId);
    node.setAttribute('data-csec', sectionId);
    node.addEventListener('dragstart', function (e) {
      C.S.dragCard = node; node.classList.add('dragging');
      try { e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', cardId); } catch (x) { }
    });
    node.addEventListener('dragover', function (e) {
      var d = C.S.dragCard;
      if (!d || d === node || d.parentNode !== node.parentNode || d.getAttribute('data-csec') !== sectionId) { return; }
      e.preventDefault();
      var rect = node.getBoundingClientRect();
      var after = (e.clientX - rect.left) > rect.width / 2;
      node.parentNode.insertBefore(d, after ? node.nextSibling : node);
    });
    node.addEventListener('drop', function (e) { if (C.S.dragCard) { e.preventDefault(); } });
    node.addEventListener('dragend', function () {
      node.classList.remove('dragging');
      var d = C.S.dragCard; C.S.dragCard = null;
      if (!d || d !== node || !node.parentNode) { return; }
      var ids = Array.prototype.map.call(node.parentNode.querySelectorAll('[data-csec="' + sectionId + '"]'), function (x) { return x.getAttribute('data-cid'); });
      var L = migrateLayout();
      L.sectionOrder[sectionId] = ids;
      C.saveUi({ dashLayout: L }); if (C.flushUi) { C.flushUi(); }
    });
  }

  /* ---------- Card Catalogue & Customization Modal ("Add card" / "Customize") ---------- */
  function openCardCatalogue(targetSection, r, rows) {
    var L = migrateLayout();
    var catData = buildCardCatalogue(r, L);
    var sec = targetSection || 'Overview';
    var ov = el('div', { class: 'modal catmodal' });
    var box = el('div', { class: 'modalbox wide catbox', role: 'dialog', 'aria-label': 'Card catalogue and dashboard layout' });
    ov.appendChild(box);
    var qVal = '', modeTab = 'catalogue';

    function isShownIn(card, s) {
      var rem = (L.removed && L.removed[s]) || [];
      var add = (L.added && L.added[s]) || [];
      if (rem.indexOf(card.id) >= 0) { return false; }
      if (add.indexOf(card.id) >= 0) { return true; }
      if (s === 'Overview') { return card.section === 'Overview' && card.defaultVisible; }
      return card.section === s && card.defaultVisible;
    }

    function toggleCard(card, s, want) {
      L.added[s] = L.added[s] || []; L.removed[s] = L.removed[s] || [];
      var ai = L.added[s].indexOf(card.id), ri = L.removed[s].indexOf(card.id);
      if (want) {
        if (ri >= 0) { L.removed[s].splice(ri, 1); }
        if (ai < 0) { L.added[s].push(card.id); }
      } else {
        if (ai >= 0) { L.added[s].splice(ai, 1); }
        if (ri < 0) { L.removed[s].push(card.id); }
      }
      // keep legacy hidden/shown arrays aligned for M365/Azure tiles
      if (card.defaultHidden) {
        var si = L.shown.indexOf(card.id);
        if (want && si < 0) { L.shown.push(card.id); } else if (!want && si >= 0) { L.shown.splice(si, 1); }
      } else if (s !== 'Overview') {
        var hi = L.hidden.indexOf(card.id);
        if (!want && hi < 0) { L.hidden.push(card.id); } else if (want && hi >= 0) { L.hidden.splice(hi, 1); }
      }
      C.saveUi({ dashLayout: L });
      drawDashboard();
      redrawModal();
    }

    function moveInSection(cardId, s, dir) {
      var active = getSectionCards(s, r, L, buildCardCatalogue(r, L)).map(function (x) { return x.id; });
      var i = active.indexOf(cardId), j = i + dir;
      if (i < 0 || j < 0 || j >= active.length) { return; }
      var tmp = active[i]; active[i] = active[j]; active[j] = tmp;
      L.sectionOrder[s] = active;
      C.saveUi({ dashLayout: L });
      drawDashboard();
      redrawModal();
    }

    function redrawModal() {
      catData = buildCardCatalogue(r, L);
      box.textContent = '';
      box.appendChild(el('div', { class: 'detailhead' }, [
        el('div', {}, [
          el('h3', { text: 'Customize dashboard & card catalogue' }),
          el('p', { class: 'muted', text: 'Add, remove, resize (Small / Medium / Wide), reorder cards or create a custom card. Layout is saved on this PC.' })
        ]),
        btn('Close', 'sm', function () { closeCat(); })
      ]));
      var tabs = el('div', { class: 'ptabs' }, [
        btn('Card catalogue (' + catData.list.length + ')', 'ptab' + (modeTab === 'catalogue' ? ' on' : ''), function () { modeTab = 'catalogue'; redrawModal(); }),
        btn('Active on ' + (sec === 'M365' ? 'Microsoft 365' : sec), 'ptab' + (modeTab === 'active' ? ' on' : ''), function () { modeTab = 'active'; redrawModal(); }),
        btn('+ Create custom card', 'ptab' + (modeTab === 'custom' ? ' on' : ''), function () { modeTab = 'custom'; redrawModal(); })
      ]);
      box.appendChild(tabs);

      var body = el('div', { class: 'catbody' });
      if (modeTab === 'active') {
        var secSel = el('select', {}, [['Overview', 'Overview'], ['M365', 'Microsoft 365'], ['Azure', 'Azure']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
        secSel.value = sec; secSel.onchange = function () { sec = secSel.value; redrawModal(); };
        body.appendChild(el('div', { class: 'toolbar' }, [el('label', {}, [document.createTextNode('Section: '), secSel])]));
        var actList = getSectionCards(sec, r, L, catData);
        if (!actList.length) { body.appendChild(note('No cards active in this section. Switch to Card catalogue to add cards.')); }
        actList.forEach(function (card, i) {
          var pv = computeCardPreview(card, r, rows);
          var sz = el('select', { 'aria-label': 'Size for ' + card.title }, [['small', 'Small'], ['medium', 'Medium'], ['wide', 'Wide']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
          sz.value = card.size || 'small';
          sz.onchange = function () { L.sizes[card.id] = sz.value; C.saveUi({ dashLayout: L }); drawDashboard(); redrawModal(); };
          var row = el('div', { class: 'catrow' }, [
            el('div', { class: 'catrow-info' }, [
              el('strong', { text: card.title }),
              el('div', { class: 'muted', text: card.description || '' })
            ]),
            el('span', { class: 'badge ' + (pv.cls === 'bad' ? 'b-bad' : pv.cls === 'warn' ? 'b-warn' : pv.cls === 'ok' ? 'b-ok' : ''), text: pv.text }),
            sz,
            btn('▲', 'sm', function () { moveInSection(card.id, sec, -1); }),
            btn('▼', 'sm', function () { moveInSection(card.id, sec, 1); }),
            btn('Remove', 'sm danger', function () { toggleCard(card, sec, false); })
          ]);
          if (i === 0) { row.querySelectorAll('button')[0].disabled = true; }
          if (i === actList.length - 1) { row.querySelectorAll('button')[1].disabled = true; }
          body.appendChild(row);
        });
      } else if (modeTab === 'custom') {
        body.appendChild(el('p', { class: 'muted', text: 'Create a custom dashboard card from any metric, customer scope and severity filter.' }));
        var fTitle = el('input', { type: 'text', placeholder: 'Card title (e.g. Contoso High Azure findings)', style: 'width:100%' });
        var metricOpts = [
          ['azureNc', 'ALSO Azure baseline findings'], ['mdcRecs', 'Defender for Cloud recommendations'], ['mdcAlerts', 'Defender for Cloud alerts'],
          ['m365Critical', 'Critical findings (Microsoft 365)'], ['m365High', 'High findings (Microsoft 365)'], ['alertsHigh', 'High Defender XDR alerts'],
          ['secureScore', 'Microsoft Secure Score (%)'], ['mdcSecureScore', 'Cloud Secure Score (%)'], ['m365Score', 'ALSecuro Score M365 (%)'],
          ['azureScore', 'ALSecuro Score Cloud (%)'], ['adminNoMfa', 'Admins without MFA'], ['adminNoPhish', 'Admins without phishing-resistant MFA'],
          ['caGaps', 'Conditional Access gaps'], ['nonCompliant', 'Non-compliant devices'], ['vulnCritical', 'Critical CVEs'], ['criticalApps', 'Apps with critical permissions']
        ];
        var fMetric = el('select', {}, metricOpts.map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
        var fSec = el('select', {}, [['Overview', 'Overview'], ['M365', 'Microsoft 365'], ['Azure', 'Azure']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
        fSec.value = sec;
        var custOpts = [['current', 'Current customer filter (all selected)']].concat((r.customers || []).map(function (c) { return [c.tenantId, c.name]; }));
        var fCust = el('select', {}, custOpts.map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
        var fSev = el('select', {}, ['All', 'Critical', 'High', 'Medium', 'Low'].map(function (x) { return el('option', { value: x, text: x }); }));
        var fSize = el('select', {}, [['small', 'Small'], ['medium', 'Medium'], ['wide', 'Wide']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
        var form = el('div', { class: 'custcard-form' }, [
          el('label', {}, [el('span', { text: 'Card title' }), fTitle]),
          el('label', {}, [el('span', { text: 'Metric' }), fMetric]),
          el('label', {}, [el('span', { text: 'Add to section' }), fSec]),
          el('label', {}, [el('span', { text: 'Customer scope' }), fCust]),
          el('label', {}, [el('span', { text: 'Severity filter (for findings metrics)' }), fSev]),
          el('label', {}, [el('span', { text: 'Card size' }), fSize])
        ]);
        body.appendChild(form);
        body.appendChild(el('div', { class: 'toolbar', style: 'margin-top:12px' }, [
          btn('Save custom card', 'primary', function () {
            var mLabel = metricOpts.filter(function (x) { return x[0] === fMetric.value; })[0][1];
            var title = fTitle.value.trim() || mLabel;
            var id = 'custom-' + Date.now();
            var isAvg = ['secureScore', 'mdcSecureScore', 'm365Score', 'azureScore'].indexOf(fMetric.value) >= 0;
            var cc = { id: id, title: title, section: fSec.value, metric: fMetric.value, agg: isAvg ? 'avg' : 'sum', sev: isAvg ? 'auto' : 'warn', size: fSize.value, customerScope: fCust.value, severityFilter: fSev.value, description: 'Custom card (' + mLabel + ')', isCustom: true, defaultVisible: true };
            L.customCards.push(cc);
            L.added[fSec.value] = L.added[fSec.value] || []; L.added[fSec.value].push(id);
            C.saveUi({ dashLayout: L });
            drawDashboard();
            C.toast('Custom card "' + title + '" added to ' + fSec.value + '.');
            modeTab = 'active'; sec = fSec.value; redrawModal();
          })
        ]));
        if (L.customCards.length) {
          body.appendChild(el('h4', { text: 'Your custom cards' }));
          L.customCards.forEach(function (cc) {
            body.appendChild(el('div', { class: 'catrow' }, [
              el('div', { class: 'catrow-info' }, [el('strong', { text: cc.title }), el('div', { class: 'muted', text: cc.section + ' · ' + cc.description })]),
              btn('Delete', 'sm danger', function () {
                L.customCards = L.customCards.filter(function (x) { return x.id !== cc.id; });
                ['Overview', 'M365', 'Azure'].forEach(function (s) { if (L.added[s]) { L.added[s] = L.added[s].filter(function (x) { return x !== cc.id; }); } });
                C.saveUi({ dashLayout: L }); drawDashboard(); redrawModal();
              })
            ]));
          });
        }
      } else {
        var search = el('input', { type: 'text', placeholder: 'Search cards (e.g. MFA, PIM, Secure Score, Azure)...', value: qVal, style: 'flex:1;min-width:220px' });
        search.oninput = function () { qVal = search.value; redrawList(); };
        var secPick = el('select', {}, [['Overview', 'Add to: Overview'], ['M365', 'Add to: Microsoft 365'], ['Azure', 'Add to: Azure']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
        secPick.value = sec; secPick.onchange = function () { sec = secPick.value; redrawList(); };
        body.appendChild(el('div', { class: 'toolbar' }, [search, secPick]));
        var listHost = el('div', { class: 'catlist' });
        body.appendChild(listHost);
        function redrawList() {
          listHost.textContent = '';
          var q = qVal.trim().toLowerCase();
          var groups = {}, order = [];
          catData.list.forEach(function (card) {
            if (q && (card.title + ' ' + (card.description || '') + ' ' + card.section + ' ' + (card.pillar || '')).toLowerCase().indexOf(q) < 0) { return; }
            var gName = card.isCustom ? 'Custom cards'
              : card.section === 'Overview' ? 'Overview & Scores'
              : card.section === 'M365' ? ('Microsoft 365 / ' + (card.pillar === '*' || !card.pillar ? 'Summary' : card.pillar === 'Apps' ? 'Applications' : card.pillar))
              : ('Azure / ' + (card.pillar === '*' || !card.pillar ? 'Summary' : card.pillar));
            if (!groups[gName]) { groups[gName] = []; order.push(gName); }
            groups[gName].push(card);
          });
          if (!order.length) { listHost.appendChild(note('No cards match "' + qVal + '".')); return; }
          order.forEach(function (gName) {
            listHost.appendChild(el('h4', { class: 'catgrp-h', text: gName }));
            groups[gName].forEach(function (card) {
              var on = isShownIn(card, sec);
              var pv = computeCardPreview(card, r, rows);
              var sz = el('select', { 'aria-label': 'Card size' }, [['small', 'Small'], ['medium', 'Medium'], ['wide', 'Wide']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
              sz.value = card.size || 'small';
              sz.onchange = function () { L.sizes[card.id] = sz.value; C.saveUi({ dashLayout: L }); drawDashboard(); };
              var actBtn = btn(on ? 'Remove' : '+ Add', 'sm ' + (on ? '' : 'primary'), function () { toggleCard(card, sec, !on); });
              listHost.appendChild(el('div', { class: 'catrow' + (on ? ' active' : '') }, [
                el('div', { class: 'catrow-info' }, [
                  el('div', {}, [el('strong', { text: card.title }), card.isNew ? el('span', { class: 'badge', style: 'margin-left:6px', text: 'New' }) : null]),
                  el('div', { class: 'muted', text: card.description || '' })
                ]),
                el('span', { class: 'badge ' + (pv.cls === 'bad' ? 'b-bad' : pv.cls === 'warn' ? 'b-warn' : pv.cls === 'ok' ? 'b-ok' : ''), title: 'Live preview value', text: pv.text }),
                sz,
                actBtn
              ]));
            });
          });
        }
        redrawList();
      }
      box.appendChild(body);
      box.appendChild(el('div', { class: 'mactions' }, [
        btn('Reset to default', '', function () {
          L.hidden = []; L.shown = []; L.pin = []; L.order = {}; L.sizes = {}; L.added = {}; L.removed = {}; L.sectionOrder = {}; L.customCards = [];
          L.seen = catData.list.map(function (c) { return c.id; });
          C.saveUi({ dashLayout: L }); drawDashboard(); redrawModal(); C.toast('Dashboard layout reset to default.');
        }),
        btn('Done', 'primary', function () {
          L.seen = catData.list.map(function (c) { return c.id; });
          C.saveUi({ dashLayout: L }); if (C.flushUi) { C.flushUi(); } closeCat(); drawDashboard(); C.toast('Dashboard layout saved.');
        })
      ]));
    }

    function closeCat() { document.removeEventListener('keydown', onEsc); ov.remove(); }
    function onEsc(e) { if (e.key === 'Escape') { closeCat(); } }
    document.addEventListener('keydown', onEsc);
    ov.addEventListener('click', function (e) { if (e.target === ov) { closeCat(); } });
    document.body.appendChild(ov);
    redrawModal();
  }

  function makeCompactCustPicker(r, D, rerender) {
    var counts = {}, idByName = {}, nameById = {};
    (r.customers || []).forEach(function (c) { counts[c.name] = 1; idByName[c.name] = c.tenantId; nameById[c.tenantId] = c.name; });
    return C.facetPicker('Customers', counts, (D.customers || []).map(function (i) { return nameById[i]; }).filter(Boolean), function (names) {
      D.customers = names.map(function (n) { return idByName[n]; }).filter(Boolean);
      C.saveUi({ dashFilter: D });
      rerender();
    }, 'All customers');
  }

  function openSecurityAlerts(sourceLabel) {
    if (sourceLabel) {
      var A = C.S.ui.alertFilters || { f: {}, range: '30d', q: '', asset: '', incident: '' };
      A.f = A.f || {}; A.f.source = [sourceLabel];
      C.S.ui.alertFilters = A; C.saveUi({ alertFilters: A });
    }
    location.hash = '#alerts';
  }

  /* ---------- 1. OVERVIEW PAGE ---------- */
  function renderOverview(root, r, rows, tids, L, catData, D) {
    var allCust = C.withStatus(C.customerRows());
    var scopedCust = tids ? allCust.filter(function (c) { return tids.indexOf(c.tenantId) >= 0; }) : allCust;
    var connIssues = scopedCust.filter(function (c) { return c.statusKey === 'conn'; }).length;
    var critN = computeSum(rows, 'critical') || 0;
    var highN = computeSum(rows, 'high') || 0;
    var xdrAlerts = computeSum(rows, 'alertsHigh') || 0;
    var mdcAlerts = computeSum(rows, 'mdcAlerts') || 0;
    var totalAlerts = xdrAlerts + mdcAlerts;
    var updatedTxt = r.generatedUtc ? C.fmtLocal(r.generatedUtc) : (r.generated || 'now');

    // Security overview header card
    var connBadge = el('button', { type: 'button', class: 'badge ov-conn ' + (connIssues ? 'b-bad' : 'b-ok'), text: connIssues ? (connIssues + ' connection issue' + (connIssues === 1 ? '' : 's')) : 'Connected' });
    connBadge.onclick = function () { C.setCustFilter(connIssues ? 'conn' : ''); };

    var actions = el('div', { class: 'toolbar' }, [
      makeCompactCustPicker(r, D, drawDashboard),
      btn('+ Add card', 'sm primary', function () { openCardCatalogue('Overview', r, rows); }),
      btn('Customize', 'sm', function () { openCardCatalogue('Overview', r, rows); }),
      btn('Refresh now', 'sm', function () { C.act('assess', { all: true, skipSignedOut: true, limitToGranted: true }).then(function (res) { if (res && res.ok !== false && !res.message) { C.toast('Refreshing all signed-in customers in the background.'); } }); }),
      btn('Printable report', 'sm', function () { C.openPrintableDashboard(); }),
      btn('Reports folder', 'sm', function () { C.api('POST', 'openfolder', { what: 'reports' }); })
    ]);

    function kpiPill(label, val, cls, onClick) {
      var b = el('button', { type: 'button', class: 'ov-stat ' + (cls || '') }, [
        el('span', { class: 'ov-stat-v', text: String(val) }),
        el('span', { class: 'ov-stat-l', text: label })
      ]);
      b.onclick = onClick;
      return b;
    }

    var statsRow = el('div', { class: 'ov-stats' }, [
      kpiPill('Customers', rows.length, 'info', function () { var t = $('#dash-cust-wrap'); if (t) { t.open = true; t.scrollIntoView({ behavior: 'smooth' }); } }),
      kpiPill('Critical findings', critN, critN ? 'bad' : 'ok', function () { openPriorityFindings('Critical', r, tids); }),
      kpiPill('High findings', highN, highN ? 'warn' : 'ok', function () { openPriorityFindings('High', r, tids); }),
      kpiPill('Security alerts', totalAlerts, totalAlerts ? 'bad' : 'ok', function () { location.hash = '#alerts'; })
    ]);

    var headerCard = el('div', { class: 'card ov-header' }, [
      el('div', { class: 'ov-head-top' }, [
        el('div', {}, [
          el('div', { class: 'ov-title-row' }, [el('h1', { text: 'Security overview' }), connBadge]),
          el('p', { class: 'muted ov-sub', text: 'Customer security posture | Last updated: ' + updatedTxt })
        ]),
        actions
      ]),
      statsRow
    ]);
    root.appendChild(headerCard);

    if (!rows.length) {
      root.appendChild(note('No customers yet - add customers on the Customers page (GDAP partner sign-in or direct sign-in), or load the demo customers.'));
      return;
    }

    // Customizable Overview Card Canvas (posture cards, priority actions, and any added catalogue cards)
    var canvas = el('div', { class: 'dcanvas' });
    var cards = getSectionCards('Overview', r, L, catData);
    if (!cards.length) {
      canvas.appendChild(note('All Overview cards are hidden. Click "+ Add card" or "Customize" to add cards back.', 'warn'));
    } else {
      cards.forEach(function (card) {
        var elCard = null;
        if (card.kind === 'posture') { elCard = renderPostureCard(card, r, rows, false); }
        else if (card.kind === 'priority') { elCard = renderPriorityCard(card, r, rows, tids); }
        else { elCard = renderMetricCard(card, r, rows, tids, 'Overview'); }
        attachDragReorder(elCard, card.id, 'Overview');
        canvas.appendChild(elCard);
      });
    }
    root.appendChild(canvas);

    // Inline detail area (when clicking Critical/High/etc.)
    var det = el('div', { class: 'card detail' });
    C.getView().ddetail = det;
    root.appendChild(det);

    // Compact collapsible Customer posture matrix
    var custDet = el('details', { class: 'card ov-cust-det', id: 'dash-cust-wrap' });
    custDet.appendChild(el('summary', { text: 'Customers - highest risk first (' + rows.length + ')' }));
    var custCols = [
      { k: 'name', l: 'Customer' },
      { k: 'm365PostureScore', l: 'M365 Posture %', num: true, render: function (td, row) { var v = row.m365PostureScore; td.textContent = v === null || v === undefined ? 'n/a' : v + '%'; } },
      { k: 'azurePostureScore', l: 'Azure Posture %', num: true, render: function (td, row) { var v = row.azurePostureScore; td.textContent = v === null || v === undefined ? 'n/a' : v + '%'; } },
      { k: 'secureScore', l: 'Microsoft Secure Score %', num: true, render: function (td, row) { var v = row.secureScore; td.textContent = v === null || v === undefined ? 'n/a' : Math.round(v) + '%'; } },
      { k: 'mdcSecureScore', l: 'Cloud Secure Score %', num: true, render: function (td, row) { var v = row.mdcSecureScore; td.textContent = v === null || v === undefined ? 'n/a' : v + '%'; } },
      { k: 'critical', l: 'Critical', num: true },
      { k: 'high', l: 'High', num: true },
      { k: 'alertsHigh', l: 'High alerts', num: true },
      { k: 'ageMinutes', l: 'Updated', f: C.ageText },
      { k: 'tenantId', l: 'Report', render: C.reportCell }
    ];
    var ct = C.makeTable({ key: 'tenantId', columns: custCols, rows: rows, empty: 'No customers yet.' });
    C.getView().dcust = ct;
    custDet.appendChild(ct.el);
    root.appendChild(custDet);
  }

  /* ---------- 2. MICROSOFT 365 SECTION (2x2 Pillars + Numbered Collapsible Groups) ---------- */
  function renderM365Section(root, r, rows, tids, L, catData, D, dv) {
    var cfg = (r && r.dashboardConfig) || {};
    var pillars = (cfg.m365Pillars && cfg.m365Pillars.length) ? cfg.m365Pillars : M365_PILLARS_FALLBACK;
    var inScope = function (id) { return !tids || tids.indexOf(id) >= 0; };
    var allM365 = (r.allM365Findings || []).filter(function (f) { return inScope(f.tenantId); });
    var critN = computeSum(rows, 'm365Critical') || 0;
    var highN = computeSum(rows, 'm365High') || 0;
    var openAlerts = computeSum(rows, 'alertsHigh') || 0;

    // Aggregate pillar & group finding stats from filtered findings
    var pStats = {}, gStats = {};
    pillars.forEach(function (p) {
      pStats[p.id] = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
      (p.groups || []).forEach(function (g) { gStats[g.id] = { total: 0, critical: 0, high: 0, medium: 0, low: 0 }; });
    });
    allM365.forEach(function (f) {
      var sv = esc(f.severity).toLowerCase();
      if (pStats[f.sub]) { pStats[f.sub].total++; if (sv in pStats[f.sub]) { pStats[f.sub][sv]++; } }
      if (f.groupId && gStats[f.groupId]) { gStats[f.groupId].total++; if (sv in gStats[f.groupId]) { gStats[f.groupId][sv]++; } }
    });

    if (!dv.pillar) {
      // M365 Overview: Header + posture score + 2x2 Security Pillars grid
      var postureCard = renderPostureCard({ id: 'postureM365', title: 'Microsoft 365', domain: 'm365', size: 'medium' }, r, rows, true);
      var header = el('div', { class: 'card sec-header' }, [
        el('div', { class: 'ov-head-top' }, [
          el('div', {}, [
            el('div', { class: 'ov-title-row' }, [el('h1', { text: 'Microsoft 365 Security' }), el('span', { class: 'badge', text: 'Assessment overview' })]),
            el('p', { class: 'muted ov-sub', text: 'Select a security pillar below to inspect numbered check groups and individual findings.' })
          ]),
          el('div', { class: 'toolbar' }, [
            makeCompactCustPicker(r, D, drawDashboard),
            btn('+ Add card', 'sm primary', function () { openCardCatalogue('M365', r, rows); }),
            btn('Customize', 'sm', function () { openCardCatalogue('M365', r, rows); })
          ])
        ]),
        el('div', { class: 'sec-head-grid' }, [
          el('div', { class: 'ov-stats' }, [
            makeStatBtn('Critical findings', critN, critN ? 'bad' : 'ok', function () { showM365FindingsTable(root, allM365.filter(function (x) { return esc(x.severity).toLowerCase() === 'critical'; }), 'Critical Microsoft 365 findings'); }),
            makeStatBtn('High findings', highN, highN ? 'warn' : 'ok', function () { showM365FindingsTable(root, allM365.filter(function (x) { return esc(x.severity).toLowerCase() === 'high'; }), 'High Microsoft 365 findings'); }),
            makeStatBtn('Open alerts', openAlerts, openAlerts ? 'bad' : 'ok', function () { location.hash = '#alerts'; })
          ]),
          postureCard
        ])
      ]);
      root.appendChild(header);

      root.appendChild(el('h2', { class: 'sec-subh', text: 'Security pillars' }));
      var grid = el('div', { class: 'pillar-grid' });
      pillars.forEach(function (p) {
        var st = pStats[p.id] || { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
        var needsAttn = st.critical > 0 || st.high > 0;
        var badgeText = needsAttn ? 'Needs attention' : (st.total > 0 ? 'Review' : 'Good');
        var badgeCls = needsAttn ? 'b-bad' : (st.total > 0 ? 'b-warn' : 'b-ok');
        var pCard = el('div', { class: 'card pillar-card', tabindex: '0', role: 'button' }, [
          el('div', { class: 'pillar-top' }, [
            el('div', { class: 'pillar-name' }, [svgIcon(p.icon || 'shield'), el('h3', { text: p.title })]),
            el('span', { class: 'badge ' + badgeCls, text: badgeText })
          ]),
          el('div', { class: 'pillar-count-row' }, [
            el('span', { class: 'pillar-num ' + (needsAttn ? 'bad' : st.total ? 'warn' : 'ok'), text: String(st.total) }),
            el('span', { class: 'pillar-lbl', text: 'Security findings' })
          ]),
          el('p', { class: 'muted pillar-desc', text: p.description || '' }),
          el('div', { class: 'pillar-foot' }, [
            el('span', { class: 'muted', text: st.critical + ' critical · ' + st.high + ' high · ' + (st.medium + st.low) + ' med/low' }),
            el('span', { class: 'pillar-go', text: 'Open pillar →' })
          ])
        ]);
        var go = function () { setDashView({ section: 'm365', pillar: p.id, sub: '' }); };
        pCard.onclick = go;
        pCard.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
        grid.appendChild(pCard);
      });
      root.appendChild(grid);

      // Any user-added M365 section cards
      var extraM365 = getSectionCards('M365', r, L, catData);
      if (extraM365.length) {
        root.appendChild(el('h2', { class: 'sec-subh', text: 'Pinned Microsoft 365 cards' }));
        var ec = el('div', { class: 'dcanvas' });
        extraM365.forEach(function (c) { ec.appendChild(renderMetricCard(c, r, rows, tids, 'M365')); });
        root.appendChild(ec);
      }

      var det = el('div', { class: 'card detail' }); C.getView().ddetail = det; root.appendChild(det);
      return;
    }

    // M365 Pillar detail view with numbered, collapsible sub-category groups
    var pillarObj = pillars.filter(function (x) { return x.id === dv.pillar; })[0] || pillars[0];
    var pFindings = allM365.filter(function (f) { return f.sub === pillarObj.id; });
    var gExp = groupExpandState();
    var groups = pillarObj.groups || [];
    var groupDetailsEls = [];

    var bread = el('div', { class: 'breadcrumb' }, [
      btn('← Microsoft 365 Security', 'sm ghost', function () { setDashView({ section: 'm365', pillar: '', sub: '' }); }),
      el('span', { class: 'muted', text: '/ ' + pillarObj.title + ' Security' })
    ]);
    var pHead = el('div', { class: 'card sec-header' }, [
      bread,
      el('div', { class: 'ov-head-top', style: 'margin-top:6px' }, [
        el('div', {}, [
          el('div', { class: 'ov-title-row' }, [svgIcon(pillarObj.icon || 'shield'), el('h1', { text: pillarObj.title + ' Security' }), el('span', { class: 'badge', text: pFindings.length + ' finding' + (pFindings.length === 1 ? '' : 's') })]),
          el('p', { class: 'muted ov-sub', text: pillarObj.description || '' })
        ]),
        el('div', { class: 'toolbar' }, [
          makeCompactCustPicker(r, D, drawDashboard),
          btn('Expand all', 'sm', function () {
            groupDetailsEls.forEach(function (d) { d.open = true; d.querySelector('summary').setAttribute('aria-expanded', 'true'); gExp[d.getAttribute('data-gid')] = true; });
            C.saveUi({ dashGroups: gExp });
          }),
          btn('Collapse all', 'sm', function () {
            groupDetailsEls.forEach(function (d) { d.open = false; d.querySelector('summary').setAttribute('aria-expanded', 'false'); gExp[d.getAttribute('data-gid')] = false; });
            C.saveUi({ dashGroups: gExp });
          }),
          btn('+ Add card', 'sm primary', function () { openCardCatalogue('M365', r, rows); })
        ])
      ])
    ]);
    root.appendChild(pHead);

    var findingsHost = el('div', { class: 'm365-findings-host' });
    var grpList = el('div', { class: 'm365-groups' });
    groups.forEach(function (g) {
      var st = gStats[g.id] || { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
      var hasUrgent = st.critical > 0 || st.high > 0;
      var defaultOpen = hasUrgent;
      var isOpen = (g.id in gExp) ? !!gExp[g.id] : defaultOpen;
      var badgeCls = hasUrgent ? 'b-bad' : (st.total > 0 ? 'b-warn' : 'b-ok');
      var badgeTxt = st.total === 0 ? 'Good' : (st.total + ' finding' + (st.total === 1 ? '' : 's'));

      var detEl = el('details', { class: 'card m365-grp', 'data-gid': g.id });
      detEl.open = isOpen;
      var sumEl = el('summary', { class: 'm365-grp-sum', 'aria-expanded': isOpen ? 'true' : 'false' }, [
        el('span', { class: 'm365-grp-num', text: g.number + '.' }),
        el('span', { class: 'm365-grp-title', text: g.title }),
        el('span', { class: 'badge ' + badgeCls, text: badgeTxt })
      ]);
      detEl.appendChild(sumEl);
      detEl.addEventListener('toggle', function () {
        sumEl.setAttribute('aria-expanded', detEl.open ? 'true' : 'false');
        gExp[g.id] = detEl.open;
        C.saveUi({ dashGroups: gExp });
      });

      var body = el('div', { class: 'm365-grp-body' });
      if (g.description) { body.appendChild(el('p', { class: 'muted', text: g.description })); }

      // Group metric cards (driven by config + user customization)
      var metricIds = (g.metrics || []).slice();
      (g.catalogueMetrics || []).forEach(function (mid) {
        if (metricIds.indexOf(mid) < 0 && L.shown.indexOf(mid) >= 0) { metricIds.push(mid); }
      });
      var mCards = metricIds.map(function (id) { return catData.byId[id]; }).filter(function (c) {
        if (!c) { return false; }
        if (L.hidden.indexOf(c.id) >= 0) { return false; }
        var remM = (L.removed && L.removed.M365) || [];
        return remM.indexOf(c.id) < 0;
      });
      if (mCards.length) {
        var mGrid = el('div', { class: 'm365-mgrid' });
        mCards.forEach(function (mc) { mGrid.appendChild(renderMetricCard(mc, r, rows, tids, null)); });
        body.appendChild(mGrid);
      }

      var gFindings = pFindings.filter(function (f) { return f.groupId === g.id; });
      var viewLink = el('button', { type: 'button', class: 'link-btn', text: 'View all ' + g.title + ' checks (' + gFindings.length + ') →' });
      viewLink.onclick = function () {
        showM365FindingsTable(findingsHost, gFindings, pillarObj.title + ' / ' + g.title + ' findings');
      };
      body.appendChild(el('div', { class: 'm365-grp-foot' }, [viewLink]));
      detEl.appendChild(body);
      grpList.appendChild(detEl);
      groupDetailsEls.push(detEl);
    });
    root.appendChild(grpList);
    root.appendChild(findingsHost);

    // Show pillar findings table right below so users can immediately click View details
    showM365FindingsTable(findingsHost, pFindings, 'All ' + pillarObj.title + ' findings', true);
    var det = el('div', { class: 'card detail' }); C.getView().ddetail = det; root.appendChild(det);
  }

  function makeStatBtn(label, val, cls, onClick) {
    var b = el('button', { type: 'button', class: 'ov-stat ' + (cls || '') }, [
      el('span', { class: 'ov-stat-v', text: String(val) }),
      el('span', { class: 'ov-stat-l', text: label })
    ]);
    b.onclick = onClick;
    return b;
  }

  function showM365FindingsTable(host, list, title, quiet) {
    if (!host) { return; }
    var target = host.classList && host.classList.contains('m365-findings-host') ? host : (C.getView().ddetail || host);
    target.textContent = '';
    var items = (list || []).map(function (x, i) { return Object.assign({ k: i }, x); });
    var normList = items.map(normalizeAttentionItem);
    var wrap = el('div', { class: 'card m365-ftbl-card' });
    wrap.appendChild(el('div', { class: 'detailhead' }, [
      el('h3', { text: title + ' (' + items.length + ')' }),
      quiet ? null : btn('Close', 'sm', function () { target.textContent = ''; })
    ]));
    var tbl = C.makeTable({
      key: 'k', max: 380,
      columns: [
        { k: 'severity', l: 'Severity', t: 'badge' },
        { k: 'tenant', l: 'Customer' },
        { k: 'area', l: 'Source' },
        { k: 'title', l: 'Finding' },
        { k: 'count', l: 'Items', num: true },
        { k: 'detail', l: 'Detail' },
        { k: 'k', l: 'Action', render: function (td, row) {
          var b = btn('View details', 'sm', function (e) {
            e.stopPropagation();
            var idx = items.indexOf(row);
            openFindingPanel(normList[idx], normList, idx, b);
          });
          td.appendChild(b);
        } }
      ],
      rows: items,
      empty: 'No findings in this group.'
    });
    wrap.appendChild(tbl.el);
    target.appendChild(wrap);
    if (!quiet) { target.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }
  }

  /* ---------- 3. AZURE SECTION (Compact nav, segmented tabs, matrix, multi-facet filters, paged table, CSV & XLSX export) ---------- */
  function renderAzureSection(root, r, rows, tids, L, catData, D, dv) {
    var inScope = function (id) { return !tids || tids.indexOf(id) >= 0; };
    var tab = dv.azTab === 'mdcrecs' ? 'mdcrecs' : 'baseline';
    var baseAll = (r.azureFindings || []).filter(function (x) { return inScope(x.tenantId); });
    var mdcAll = (r.mdcRecs || []).filter(function (x) { return inScope(x.tenantId); });
    var mdcAlertsCount = computeSum(rows, 'mdcAlerts');
    var anyBaseline = rows.some(function (c) { return !!c.azHasBaseline; });
    var anyMdc = rows.some(function (c) { return !!c.azHasMdc; });

    // Sub-category evaluation stats (so areas with 0 resources show N/A in baseline summary)
    var subEval = {};
    AZ_CATS.forEach(function (c) { subEval[c] = 0; });
    rows.forEach(function (c) {
      var ss = c.azSubStats || {};
      Object.keys(ss).forEach(function (k) { subEval[k] = (subEval[k] || 0) + Number((ss[k] && ss[k].evaluated) || 0); });
    });

    var critTotal = baseAll.filter(function (x) { return esc(x.severity).toLowerCase() === 'critical'; }).length + mdcAll.filter(function (x) { return esc(x.severity).toLowerCase() === 'critical'; }).length;
    var highTotal = baseAll.filter(function (x) { return esc(x.severity).toLowerCase() === 'high'; }).length + mdcAll.filter(function (x) { return esc(x.severity).toLowerCase() === 'high'; }).length;

    // Header card with Azure posture score + info popover + Critical/High + Defender for Cloud Alerts link
    var postureCard = renderPostureCard({ id: 'postureAzure', title: 'Azure', domain: 'azure', size: 'medium' }, r, rows, true);
    var mdcAlertLink = el('button', { type: 'button', class: 'ov-stat ' + (mdcAlertsCount ? 'bad' : (anyMdc ? 'ok' : '')) }, [
      el('span', { class: 'ov-stat-v', text: anyMdc ? String(mdcAlertsCount || 0) : 'n/a' }),
      el('span', { class: 'ov-stat-l', text: 'Defender for Cloud Alerts →' })
    ]);
    mdcAlertLink.onclick = function () { openSecurityAlerts('Microsoft Defender for Cloud'); };

    var header = el('div', { class: 'card sec-header' }, [
      el('div', { class: 'ov-head-top' }, [
        el('div', {}, [
          el('div', { class: 'ov-title-row' }, [el('h1', { text: 'Azure Security' }), el('span', { class: 'badge', text: 'Baseline & Defender for Cloud' })]),
          el('p', { class: 'muted ov-sub', text: 'Filter ALSO Azure baseline findings and Microsoft Defender for Cloud recommendations by category, severity, subscription, resource type or ID.' })
        ]),
        el('div', { class: 'toolbar' }, [
          makeCompactCustPicker(r, D, drawDashboard),
          btn('+ Add card', 'sm primary', function () { openCardCatalogue('Azure', r, rows); }),
          btn('Customize', 'sm', function () { openCardCatalogue('Azure', r, rows); })
        ])
      ]),
      el('div', { class: 'sec-head-grid' }, [
        el('div', { class: 'ov-stats' }, [
          makeStatBtn('Critical findings', critTotal, critTotal ? 'bad' : 'ok', function () { var f = azFilterState(); f.severities = ['Critical']; saveAzFilter(f); drawAzureBody(); }),
          makeStatBtn('High findings', highTotal, highTotal ? 'warn' : 'ok', function () { var f = azFilterState(); f.severities = ['High']; saveAzFilter(f); drawAzureBody(); }),
          mdcAlertLink
        ]),
        postureCard
      ])
    ]);
    root.appendChild(header);

    // Optional user-added custom Azure cards
    var extraAz = getSectionCards('Azure', r, L, catData);
    if (extraAz.length) {
      var ec = el('div', { class: 'dcanvas', style: 'margin-bottom:14px' });
      extraAz.forEach(function (c) { ec.appendChild(renderMetricCard(c, r, rows, tids, 'Azure')); });
      root.appendChild(ec);
    }

    // Segmented tabs: ALSO Azure baseline findings vs Microsoft Defender for Cloud recommendations
    var segWrap = el('div', { class: 'ptabs az-segtabs', role: 'tablist' });
    var bodyHost = el('div', { class: 'az-body-host' });
    var pageState = { page: 0, pageSize: 50, sort: 'severity', dir: 1 };

    function renderSegTabs() {
      segWrap.textContent = '';
      var t1 = el('button', { type: 'button', role: 'tab', 'aria-selected': tab === 'baseline' ? 'true' : 'false', class: 'ptab' + (tab === 'baseline' ? ' on' : '') }, [
        document.createTextNode('ALSO Azure baseline findings '),
        el('span', { class: 'tcnt', text: anyBaseline ? String(baseAll.length) : 'n/a' })
      ]);
      t1.onclick = function () { tab = 'baseline'; pageState.page = 0; dv.azTab = tab; C.S.ui.dashView = dv; C.saveUi({ dashView: dv }); renderSegTabs(); drawAzureBody(); };
      var t2 = el('button', { type: 'button', role: 'tab', 'aria-selected': tab === 'mdcrecs' ? 'true' : 'false', class: 'ptab' + (tab === 'mdcrecs' ? ' on' : '') }, [
        document.createTextNode('Microsoft Defender for Cloud recommendations '),
        el('span', { class: 'tcnt', text: anyMdc ? String(mdcAll.length) : 'n/a' })
      ]);
      t2.onclick = function () { tab = 'mdcrecs'; pageState.page = 0; dv.azTab = tab; C.S.ui.dashView = dv; C.saveUi({ dashView: dv }); renderSegTabs(); drawAzureBody(); };
      segWrap.appendChild(t1); segWrap.appendChild(t2);
    }

    function applyAzFilters(list, F) {
      return list.filter(function (x) {
        if (F.categories.length && F.categories.indexOf(x.category) < 0) { return false; }
        if (F.severities.length && F.severities.map(function (s) { return s.toLowerCase(); }).indexOf(esc(x.severity).toLowerCase()) < 0) { return false; }
        if (F.subscriptions.length && F.subscriptions.indexOf(x.subscription) < 0) { return false; }
        if (F.resourceTypes.length && F.resourceTypes.indexOf(x.resourceType) < 0) { return false; }
        if (F.recId) {
          var rq = F.recId.toLowerCase();
          if ((esc(x.controlId) + ' ' + esc(x.title)).toLowerCase().indexOf(rq) < 0) { return false; }
        }
        if (F.q) {
          var qq = F.q.toLowerCase();
          var hay = (esc(x.tenant) + ' ' + esc(x.severity) + ' ' + esc(x.title) + ' ' + esc(x.controlId) + ' ' + esc(x.category) + ' ' + esc(x.subscription) + ' ' + esc(x.resource) + ' ' + esc(x.resourceType) + ' ' + esc(x.resourceId) + ' ' + esc(x.current) + ' ' + esc(x.expected)).toLowerCase();
          if (hay.indexOf(qq) < 0) { return false; }
        }
        return true;
      });
    }

    function downloadExport(fmt, F) {
      var payload = {
        format: fmt,
        source: tab === 'mdcrecs' ? 'mdcrec' : 'baseline',
        filters: {
          tenants: tids || [],
          categories: F.categories,
          severities: F.severities,
          subscriptions: F.subscriptions,
          resourceTypes: F.resourceTypes,
          recId: F.recId,
          q: F.q
        }
      };
      fetch('/api/findings/export', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'X-ALSecuro': '1', 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      }).then(function (resp) {
        if (!resp.ok) { throw new Error('HTTP ' + resp.status); }
        var cd = resp.headers.get('Content-Disposition') || '';
        var m = /filename="([^"]+)"/.exec(cd);
        var fname = m ? m[1] : ('ALSecuro-Azure-Findings.' + fmt);
        return resp.blob().then(function (blob) { return { blob: blob, fname: fname }; });
      }).then(function (res) {
        var url = URL.createObjectURL(res.blob);
        var a = el('a', { href: url, download: res.fname });
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        C.toast('Exported filtered findings (' + fmt.toUpperCase() + ').');
      }).catch(function (e) { C.toast('Export failed: ' + (e.message || e), true); });
    }

    function drawAzureBody() {
      bodyHost.textContent = '';
      var srcRows = tab === 'mdcrecs' ? mdcAll : baseAll;
      var hasSource = tab === 'mdcrecs' ? anyMdc : anyBaseline;
      var F = azFilterState();

      // Compact navigation: severity chips + category-by-severity summary matrix
      var sevCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
      srcRows.forEach(function (x) {
        var k = esc(x.severity);
        if (k in sevCounts) { sevCounts[k]++; }
      });
      var sevBar = el('div', { class: 'chipbar', role: 'toolbar', 'aria-label': 'Filter by severity' });
      var mkSevChip = function (label, key, n, cls) {
        var on = key ? (F.severities.length === 1 && F.severities[0] === key) : (!F.severities.length);
        var b = el('button', { type: 'button', class: 'fchip' + (on ? ' on' : '') + (cls ? ' ' + cls : ''), 'aria-pressed': on ? 'true' : 'false' }, [el('span', { text: label }), el('b', { text: String(n) })]);
        b.onclick = function () { F.severities = key ? (on ? [] : [key]) : []; pageState.page = 0; saveAzFilter(F); drawAzureBody(); };
        sevBar.appendChild(b);
      };
      mkSevChip('All findings', '', srcRows.length, '');
      mkSevChip('Critical', 'Critical', sevCounts.Critical, 'fc-crit');
      mkSevChip('High', 'High', sevCounts.High, 'fc-attn');
      mkSevChip('Medium', 'Medium', sevCounts.Medium, '');
      mkSevChip('Low', 'Low', sevCounts.Low, 'fc-ok');
      bodyHost.appendChild(sevBar);

      // Category-by-severity summary table
      var matCard = el('div', { class: 'card az-mat-card' });
      matCard.appendChild(el('div', { class: 'card-head-row' }, [
        el('h3', { text: 'Findings by category & severity' }),
        el('span', { class: 'muted', text: 'Click any cell to filter the findings table below' })
      ]));
      var mt = el('table', { class: 'az-matrix' });
      mt.appendChild(el('thead', {}, [el('tr', {}, ['Category', 'Critical', 'High', 'Medium', 'Low', 'Total'].map(function (h, i) { return el('th', { class: i > 0 ? 'num' : '', text: h }); }))]));
      var mtb = el('tbody');
      AZ_CATS.forEach(function (catName) {
        var inCat = srcRows.filter(function (x) { return x.category === catName; });
        var cC = inCat.filter(function (x) { return x.severity === 'Critical'; }).length;
        var cH = inCat.filter(function (x) { return x.severity === 'High'; }).length;
        var cM = inCat.filter(function (x) { return x.severity === 'Medium'; }).length;
        var cL = inCat.filter(function (x) { return x.severity === 'Low'; }).length;
        var isNa = tab === 'baseline' && anyBaseline && (subEval[catName] || 0) === 0 && inCat.length === 0;
        var tr = el('tr', { class: F.categories.indexOf(catName) >= 0 ? 'sel' : '' });
        var catTd = el('td', { class: 'clickcell' }, [el('strong', { text: catName }), isNa ? el('span', { class: 'badge', style: 'margin-left:8px', text: 'N/A' }) : null]);
        catTd.onclick = function () { F.categories = (F.categories.length === 1 && F.categories[0] === catName) ? [] : [catName]; F.severities = []; pageState.page = 0; saveAzFilter(F); syncNavActive(); drawAzureBody(); };
        tr.appendChild(catTd);
        [[cC, 'Critical', 'hotc'], [cH, 'High', 'hoth'], [cM, 'Medium', ''], [cL, 'Low', ''], [inCat.length, '', '']].forEach(function (cell) {
          var td = el('td', { class: 'num clickcell' });
          if (isNa && !cell[1]) { td.appendChild(el('span', { class: 'muted', text: 'N/A' })); }
          else { td.appendChild(el('span', { class: cell[0] > 0 && cell[2] ? cell[2] : (cell[0] === 0 ? 'zero' : ''), text: String(cell[0]) })); }
          td.onclick = function () {
            F.categories = [catName];
            F.severities = cell[1] ? [cell[1]] : [];
            pageState.page = 0; saveAzFilter(F); drawAzureBody();
          };
          tr.appendChild(td);
        });
        mtb.appendChild(tr);
      });
      mt.appendChild(mtb);
      matCard.appendChild(el('div', { class: 'tw', style: 'min-height:0;max-height:none' }, [mt]));
      bodyHost.appendChild(matCard);

      // Multi-facet AND filter bar
      var facetVals = function (key) {
        var m = {};
        srcRows.forEach(function (x) { var v = esc(x[key]); if (v) { m[v] = (m[v] || 0) + 1; } });
        return m;
      };
      var fBar = el('div', { class: 'card afbar' });
      var line1 = el('div', { class: 'facets' });
      line1.appendChild(C.facetPicker('Category', facetVals('category'), F.categories, function (v) { F.categories = v; pageState.page = 0; saveAzFilter(F); drawAzureBody(); }));
      line1.appendChild(C.facetPicker('Severity', facetVals('severity'), F.severities, function (v) { F.severities = v; pageState.page = 0; saveAzFilter(F); drawAzureBody(); }));
      line1.appendChild(C.facetPicker('Subscription', facetVals('subscription'), F.subscriptions, function (v) { F.subscriptions = v; pageState.page = 0; saveAzFilter(F); drawAzureBody(); }));
      line1.appendChild(C.facetPicker('Resource type', facetVals('resourceType'), F.resourceTypes, function (v) { F.resourceTypes = v; pageState.page = 0; saveAzFilter(F); drawAzureBody(); }));
      var recInp = el('input', { type: 'text', placeholder: tab === 'mdcrecs' ? 'Recommendation ID...' : 'Control ID (e.g. NET-01)...', value: F.recId, style: 'min-width:170px' });
      recInp.onchange = function () { F.recId = recInp.value.trim(); pageState.page = 0; saveAzFilter(F); drawAzureBody(); };
      var qInp = el('input', { type: 'text', placeholder: 'Search findings, resource, state...', value: F.q, style: 'min-width:210px;flex:1' });
      qInp.onchange = function () { F.q = qInp.value.trim(); pageState.page = 0; saveAzFilter(F); drawAzureBody(); };
      line1.appendChild(recInp); line1.appendChild(qInp);
      fBar.appendChild(line1);

      // Removable active filter chips
      var chips = el('div', { class: 'chips' }); var anyF = false;
      [['Category', 'categories'], ['Severity', 'severities'], ['Subscription', 'subscriptions'], ['Resource type', 'resourceTypes']].forEach(function (pair) {
        (F[pair[1]] || []).forEach(function (val) {
          anyF = true;
          chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode(pair[0] + ': ' + val + ' '), el('b', { text: '×', onclick: function () { F[pair[1]] = F[pair[1]].filter(function (x) { return x !== val; }); pageState.page = 0; saveAzFilter(F); drawAzureBody(); } })]));
        });
      });
      if (F.recId) { anyF = true; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode('ID: ' + F.recId + ' '), el('b', { text: '×', onclick: function () { F.recId = ''; pageState.page = 0; saveAzFilter(F); drawAzureBody(); } })])); }
      if (F.q) { anyF = true; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode('Search: ' + F.q + ' '), el('b', { text: '×', onclick: function () { F.q = ''; pageState.page = 0; saveAzFilter(F); drawAzureBody(); } })])); }
      if (anyF) {
        chips.appendChild(btn('Clear filters', 'sm', function () {
          saveAzFilter({ categories: [], severities: [], subscriptions: [], resourceTypes: [], recId: '', q: '' });
          pageState.page = 0; drawAzureBody();
        }));
        fBar.appendChild(chips);
      }
      bodyHost.appendChild(fBar);

      // Filtered & sorted rows
      var filtered = applyAzFilters(srcRows, F);
      filtered.sort(function (a, b) {
        var k = pageState.sort, d = pageState.dir;
        if (k === 'severity') { var sr = sevRank(a.severity) - sevRank(b.severity); if (sr !== 0) { return sr * d; } }
        var x = a[k], y = b[k];
        if (x === y) { return 0; }
        if (x === null || x === undefined || x === '') { return 1; }
        if (y === null || y === undefined || y === '') { return -1; }
        return esc(x).localeCompare(esc(y)) * d;
      });

      // Column visibility picker (remembered per user in S.ui.tableCols)
      var multiCust = rows.length > 1;
      var allCols = (multiCust ? [{ k: 'tenant', l: 'Customer' }] : []).concat([
        { k: 'severity', l: 'Severity', t: 'badge' },
        { k: 'title', l: 'Finding' },
        { k: 'category', l: 'Category' },
        { k: 'subscription', l: 'Subscription' },
        { k: 'resource', l: 'Resource' },
        { k: 'current', l: 'Current state' },
        { k: 'expected', l: 'Recommendation' }
      ]);
      var colStore = tableColsState();
      var hiddenCols = Array.isArray(colStore.azure) ? colStore.azure : [];
      var visCols = allCols.filter(function (c) { return hiddenCols.indexOf(c.k) < 0; });

      // Table card with Export CSV / Export Excel / Columns picker + Paging
      var tblCard = el('div', { class: 'card flush az-ftbl' });
      var colDet = el('details', { class: 'facet' });
      colDet.appendChild(el('summary', { text: 'Columns (' + visCols.length + '/' + allCols.length + ')' }));
      var colList = el('div', { class: 'facetlist' });
      allCols.forEach(function (c) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = hiddenCols.indexOf(c.k) < 0;
        cb.onchange = function () {
          var next = hiddenCols.slice();
          var ix = next.indexOf(c.k);
          if (cb.checked && ix >= 0) { next.splice(ix, 1); }
          else if (!cb.checked && ix < 0 && visCols.length > 1) { next.push(c.k); }
          colStore.azure = next; C.S.ui.tableCols = colStore; C.saveUi({ tableCols: colStore });
          drawAzureBody();
        };
        colList.appendChild(el('label', { class: 'facetopt' }, [cb, el('span', { text: c.l })]));
      });
      colDet.appendChild(colList);

      var totalPages = Math.max(1, Math.ceil(filtered.length / pageState.pageSize));
      if (pageState.page >= totalPages) { pageState.page = totalPages - 1; }
      var start = pageState.page * pageState.pageSize;
      var pageRows = filtered.slice(start, start + pageState.pageSize);

      var topBar = el('div', { class: 'tablebar' }, [
        el('strong', { text: filtered.length + ' of ' + srcRows.length + ' finding' + (srcRows.length === 1 ? '' : 's') }),
        el('span', { class: 'spacer' }),
        colDet,
        btn('Export CSV', 'sm', function () { downloadExport('csv', F); }),
        btn('Export Excel (.xlsx)', 'sm', function () { downloadExport('xlsx', F); })
      ]);
      tblCard.appendChild(topBar);

      if (!filtered.length) {
        tblCard.appendChild(el('div', { class: 'empty', text: !hasSource ? 'No resources to evaluate - N/A.' : 'No findings match the current filters.' }));
      } else {
        var tw = el('div', { class: 'tw az-tw' });
        var table = el('table', { class: 'az-table' });
        var hr = el('tr');
        visCols.forEach(function (c) {
          var th = el('th', { text: c.l + (pageState.sort === c.k ? (pageState.dir > 0 ? ' ▲' : ' ▼') : '') });
          th.onclick = function () { if (pageState.sort === c.k) { pageState.dir = -pageState.dir; } else { pageState.sort = c.k; pageState.dir = 1; } drawAzureBody(); };
          hr.appendChild(th);
        });
        hr.appendChild(el('th', { text: 'Action' }));
        table.appendChild(el('thead', {}, [hr]));
        var tb = el('tbody');
        pageRows.forEach(function (row, idxOnPage) {
          var globalIdx = start + idxOnPage;
          var tr = el('tr', { class: 'az-frow' + (PANEL.activeKey === row.id ? ' f-active' : ''), 'data-fid': row.id });
          visCols.forEach(function (c) {
            var v = esc(row[c.k]);
            var td = el('td', { title: v });
            if (c.t === 'badge') { td.appendChild(el('span', { class: C.badgeClass(v), text: v })); }
            else { td.appendChild(el('span', { class: 'trunc', text: v })); }
            tr.appendChild(td);
          });
          var actTd = el('td');
          var vb = btn('View details', 'sm', function (e) {
            e.stopPropagation();
            openFindingPanel(row, filtered, globalIdx, vb);
          });
          actTd.appendChild(vb);
          tr.appendChild(actTd);
          tr.onclick = function () { openFindingPanel(row, filtered, globalIdx, tr); };
          tb.appendChild(tr);
        });
        table.appendChild(tb);
        tw.appendChild(table);
        tblCard.appendChild(tw);

        if (totalPages > 1) {
          var pager = el('div', { class: 'tablebar pager' }, [
            btn('← Previous', 'sm', function () { if (pageState.page > 0) { pageState.page--; drawAzureBody(); } }),
            el('span', { class: 'muted', text: 'Page ' + (pageState.page + 1) + ' of ' + totalPages + ' (' + (start + 1) + '–' + Math.min(filtered.length, start + pageState.pageSize) + ' of ' + filtered.length + ')' }),
            btn('Next →', 'sm', function () { if (pageState.page < totalPages - 1) { pageState.page++; drawAzureBody(); } })
          ]);
          pager.querySelectorAll('button')[0].disabled = pageState.page === 0;
          pager.querySelectorAll('button')[1].disabled = pageState.page >= totalPages - 1;
          tblCard.appendChild(pager);
        }
      }
      bodyHost.appendChild(tblCard);
    }

    root.appendChild(segWrap);
    root.appendChild(bodyHost);
    renderSegTabs();
    drawAzureBody();
  }

  /* ---------- 4. GENERIC DETAILS SIDE PANEL (Azure & Microsoft 365) ---------- */
  function highlightActiveRow(fid) {
    Array.prototype.forEach.call(document.querySelectorAll('tr.f-active'), function (tr) { tr.classList.remove('f-active'); });
    if (fid) {
      var match = document.querySelector('tr[data-fid="' + String(fid).replace(/"/g, '') + '"]');
      if (match) { match.classList.add('f-active'); }
    }
  }

  function closeFindingPanel() {
    var p = $('#findingpanel');
    if (p) { p.classList.add('hidden'); p.textContent = ''; }
    document.body.classList.remove('fpanel-open');
    highlightActiveRow(null);
    PANEL.activeKey = null;
    if (PANEL.keyHandler) { document.removeEventListener('keydown', PANEL.keyHandler); PANEL.keyHandler = null; }
    if (PANEL.opener && document.body.contains(PANEL.opener)) { try { PANEL.opener.focus(); } catch (e) { } }
    PANEL.opener = null;
  }

  function openFindingPanel(item, list, idx, opener) {
    var p = $('#findingpanel'); if (!p || !item) { return; }
    PANEL.list = list || [item];
    PANEL.idx = typeof idx === 'number' && idx >= 0 ? idx : 0;
    if (opener) { PANEL.opener = opener; }
    PANEL.activeKey = item.id || null;
    highlightActiveRow(PANEL.activeKey);
    p.classList.remove('hidden');
    document.body.classList.add('fpanel-open');

    if (!PANEL.keyHandler) {
      PANEL.keyHandler = function (e) {
        if (e.key === 'Escape') { closeFindingPanel(); }
      };
      document.addEventListener('keydown', PANEL.keyHandler);
    }

    function renderLoading() {
      p.textContent = '';
      p.appendChild(buildPanelChrome(item.title || 'Finding details'));
      p.appendChild(el('div', { class: 'fpanel-body' }, [el('p', { class: 'muted', text: 'Loading details...' })]));
    }

    function buildPanelChrome(headingText) {
      var prevB = btn('← Prev', 'sm', function () { if (PANEL.idx > 0) { openFindingPanel(PANEL.list[PANEL.idx - 1], PANEL.list, PANEL.idx - 1); } });
      var nextB = btn('Next →', 'sm', function () { if (PANEL.idx < PANEL.list.length - 1) { openFindingPanel(PANEL.list[PANEL.idx + 1], PANEL.list, PANEL.idx + 1); } });
      prevB.disabled = PANEL.idx <= 0;
      nextB.disabled = PANEL.idx >= PANEL.list.length - 1;
      var closeB = btn('Close', 'sm', closeFindingPanel);
      closeB.setAttribute('aria-label', 'Close details panel');
      var hdr = el('header', { class: 'fpanel-head' }, [
        el('div', { class: 'fpanel-nav' }, [
          prevB,
          el('span', { class: 'muted', text: (PANEL.idx + 1) + ' / ' + PANEL.list.length }),
          nextB
        ]),
        closeB
      ]);
      setTimeout(function () { try { closeB.focus(); } catch (e) { } }, 10);
      return hdr;
    }

    function copyText(txt, label) {
      var done = function () { C.toast((label || 'Copied') + ' copied to clipboard.'); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(done, function () { fallbackCopy(txt, done); });
      } else { fallbackCopy(txt, done); }
    }
    function fallbackCopy(txt, done) {
      var ta = el('textarea', { style: 'position:fixed;left:-9999px' }); ta.value = txt;
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { C.toast('Could not copy automatically.', true); }
      ta.remove();
    }

    function renderDetail(f) {
      p.textContent = '';
      p.appendChild(buildPanelChrome(f.title));
      var body = el('div', { class: 'fpanel-body' });

      // Section 1: Title, severity, control/rec ID, customer, subscription/tenant, status
      var meta = el('div', { class: 'fp-sec fp-top' }, [
        el('div', { class: 'fp-badges' }, [
          f.severity ? el('span', { class: C.badgeClass(f.severity), text: f.severity }) : null,
          f.controlId ? el('code', { class: 'fp-id', text: f.controlId }) : null,
          f.status ? el('span', { class: C.badgeClass(f.status), text: f.status }) : null
        ]),
        el('h2', { class: 'fp-title', text: f.title || '' }),
        el('div', { class: 'fp-kv' }, [
          f.customer ? el('div', {}, [el('b', { text: 'Customer: ' }), document.createTextNode(f.customer)]) : null,
          f.subscription ? el('div', {}, [el('b', { text: f.source === 'm365' ? 'Tenant: ' : 'Subscription: ' }), document.createTextNode(f.subscription)]) : null
        ])
      ]);
      body.appendChild(meta);

      // Section 2: Full description
      if (f.description) {
        body.appendChild(el('section', { class: 'fp-sec' }, [
          el('h4', { text: 'Description' }),
          el('p', { text: f.description })
        ]));
      }

      // Section 3: Affected resource (with Copy Resource ID & Show all)
      var res = f.resource || {};
      var hasRes = res.name || res.resourceId || res.resourceType || res.resourceGroup || (res.affected && res.affected.length);
      if (hasRes) {
        var rs = el('section', { class: 'fp-sec' }, [el('h4', { text: 'Affected resource' })]);
        if (res.name) { rs.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Resource: ' }), document.createTextNode(res.name)])); }
        if (res.resourceType) { rs.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Resource type: ' }), document.createTextNode(res.resourceType)])); }
        if (res.resourceGroup) { rs.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Resource group: ' }), document.createTextNode(res.resourceGroup)])); }
        if (res.resourceId) {
          rs.appendChild(el('div', { class: 'fp-rid-box' }, [
            el('div', { class: 'fp-rid-head' }, [
              el('b', { text: 'Resource ID' }),
              btn('Copy Resource ID', 'sm', function () { copyText(res.resourceId, 'Resource ID'); })
            ]),
            el('code', { class: 'fp-rid', text: res.resourceId })
          ]));
        }
        var aff = res.affected || [];
        if (aff.length) {
          var showAll = false;
          var affWrap = el('div', { class: 'fp-aff' });
          function drawAff() {
            affWrap.textContent = '';
            affWrap.appendChild(el('b', { text: 'Affected items (' + aff.length + ')' }));
            var ul = el('ul', { class: 'fp-aff-list' });
            (showAll ? aff : aff.slice(0, 5)).forEach(function (a) { ul.appendChild(el('li', {}, [el('code', { text: String(a) })])); });
            affWrap.appendChild(ul);
            if (aff.length > 5) {
              affWrap.appendChild(btn(showAll ? 'Show fewer' : 'Show all (' + aff.length + ')', 'sm ghost', function () { showAll = !showAll; drawAff(); }));
            }
          }
          drawAff();
          rs.appendChild(affWrap);
        }
        body.appendChild(rs);
      }

      // Section 4: Current vs expected configuration (two columns)
      var cfg = f.config || {};
      if (cfg.current || cfg.expected) {
        body.appendChild(el('section', { class: 'fp-sec' }, [
          el('h4', { text: 'Current vs expected configuration' }),
          el('div', { class: 'fp-diff' }, [
            el('div', { class: 'fp-diff-col cur' }, [el('b', { text: 'Current state' }), el('div', { text: cfg.current || '-' })]),
            el('div', { class: 'fp-diff-col exp' }, [el('b', { text: 'Expected configuration' }), el('div', { text: cfg.expected || '-' })])
          ])
        ]));
      }

      // Section 5: Why this matters
      if (f.why) {
        body.appendChild(el('section', { class: 'fp-sec' }, [
          el('h4', { text: 'Why this matters' }),
          el('p', { text: f.why })
        ]));
      }

      // Section 6: Remediation instructions
      var rem = f.remediation || {};
      var hasRem = rem.instructions || (rem.steps && rem.steps.length) || rem.alsecuroFixHash || (rem.portalLinks && rem.portalLinks.length);
      if (hasRem) {
        var remSec = el('section', { class: 'fp-sec' }, [el('h4', { text: 'Remediation instructions' })]);
        if (rem.autoRemediable) {
          remSec.appendChild(el('div', { class: 'note' }, [
            el('strong', { text: 'ALSecuro approval-based remediation available' }),
            rem.impactLevel ? el('span', { class: 'badge', style: 'margin-left:8px', text: 'Impact: ' + rem.impactLevel }) : null
          ]));
        }
        if (rem.steps && rem.steps.length) {
          var ol = el('ol', { class: 'fp-steps' });
          rem.steps.forEach(function (st) { ol.appendChild(el('li', { text: String(st) })); });
          remSec.appendChild(ol);
        } else if (rem.instructions) {
          remSec.appendChild(el('p', { text: rem.instructions }));
        }
        var actRow = el('div', { class: 'toolbar', style: 'margin-top:8px' });
        if (rem.alsecuroFixHash) {
          actRow.appendChild(btn(rem.alsecuroFixLabel || 'Open ALSecuro remediation (preview first)', 'sm primary', function () {
            closeFindingPanel();
            location.hash = rem.alsecuroFixHash;
          }));
        }
        (rem.portalLinks || []).forEach(function (pl) {
          if (pl && /^https:\/\/(entra|intune|security|admin|portal)\.(microsoft|azure)\.com\//.test(pl.url)) {
            actRow.appendChild(el('a', { class: 'btn sm', href: pl.url, target: '_blank', rel: 'noopener noreferrer', text: pl.label + ' ↗' }));
          }
        });
        if (actRow.childNodes.length) { remSec.appendChild(actRow); }
        body.appendChild(remSec);
      }

      // Section 7: Microsoft documentation links (Microsoft HTTPS only)
      var docs = (f.docs || []).filter(function (d) { return d && /^https:\/\/(learn|docs)\.microsoft\.com\//.test(d.url); });
      if (docs.length) {
        var dSec = el('section', { class: 'fp-sec' }, [el('h4', { text: 'Microsoft documentation' })]);
        var dul = el('ul', { class: 'fp-docs' });
        docs.forEach(function (d) {
          dul.appendChild(el('li', {}, [el('a', { href: d.url, target: '_blank', rel: 'noopener noreferrer', text: d.label + ' ↗' })]));
        });
        dSec.appendChild(dul);
        body.appendChild(dSec);
      }

      p.appendChild(body);
    }

    renderLoading();
    var qs = 'source=' + encodeURIComponent(item.source || 'baseline')
      + '&tenantId=' + encodeURIComponent(item.tenantId || '')
      + (item.controlId ? '&controlId=' + encodeURIComponent(item.controlId) : '')
      + (item.resultId ? '&resultId=' + encodeURIComponent(item.resultId) : '')
      + (item.title ? '&title=' + encodeURIComponent(item.title) : '')
      + (item.resourceId ? '&resourceId=' + encodeURIComponent(item.resourceId) : '')
      + (item.resource ? '&resource=' + encodeURIComponent(item.resource) : '')
      + (item.subscription ? '&subscription=' + encodeURIComponent(item.subscription) : '');

    C.api('GET', 'finding?' + qs).then(function (res) {
      if (PANEL.activeKey !== (item.id || null)) { return; }
      if (res && res.ok !== false && res.finding) { renderDetail(res.finding); }
      else {
        // Fallback cleanly to the row's own known data (never invent values)
        renderDetail({
          source: item.source, title: item.title, severity: item.severity, controlId: item.controlId,
          customer: item.tenant, subscription: item.subscription, status: item.status || 'Active',
          description: item.description || '',
          resource: { name: item.resource || '', resourceId: item.resourceId || '', resourceType: item.resourceType || '', resourceGroup: item.resourceGroup || '', affected: item.affectedResources || [] },
          config: { current: item.current || '', expected: item.expected || '' },
          why: '', remediation: { instructions: item.hint || '', steps: [], portalLinks: [] }, docs: []
        });
      }
    });
  }

  /* ---------- 5. MAIN DASHBOARD ENTRY ---------- */
  function buildDashboardPage(m) {
    var v = C.getView();
    v.dashRoot = el('div', { class: 'dash-root' });
    v.dtiles = el('div'); // sentinel checked by app.js pageRefresh.dashboard
    v.dsections = v.dashRoot;
    m.appendChild(v.dashRoot);
    v.dashRoot.appendChild(el('p', { class: 'muted', text: 'Loading dashboard...' }));
  }

  function drawDashboard() {
    var v = C.getView();
    var r = v.dlast; if (!r || !v.dashRoot) { return; }
    try {
      var D = v.DF = C.S.ui.dashFilter || { cat: '', sub: '', customers: [] };
      D.customers = (D.customers || []).filter(function (id) { return (r.customers || []).some(function (c) { return c.tenantId === id; }); });
      var rows = computeCustomerScope(r, D);
      var tids = D.customers.length ? D.customers : null;
      var L = migrateLayout();
      var catData = buildCardCatalogue(r, L);
      if (!L.seen) { L.seen = catData.list.map(function (c) { return c.id; }); C.saveUi({ dashLayout: L }); catData.list.forEach(function (c) { c.isNew = false; }); }
      var dv = dashViewState();
      syncNavActive();
      v.dashRoot.textContent = '';
      if (dv.section === 'm365') { renderM365Section(v.dashRoot, r, rows, tids, L, catData, D, dv); }
      else if (dv.section === 'azure') { renderAzureSection(v.dashRoot, r, rows, tids, L, catData, D, dv); }
      else { renderOverview(v.dashRoot, r, rows, tids, L, catData, D); }
    } catch (e) {
      v.dashRoot.textContent = '';
      v.dashRoot.appendChild(note('The dashboard could not be drawn: ' + (e && e.message ? e.message : e), 'warn'));
      if (window.console) { console.error(e); }
    }
  }

  /* ---------- 6. REPORTS & HISTORY ENHANCEMENT ---------- */
  function enhanceReportsPage(m) {
    var histBox = el('div', { class: 'card rep-hist', style: 'margin-top:18px' });
    histBox.appendChild(el('h2', { text: 'Historical results & remediation progress' }));
    histBox.appendChild(el('p', { class: 'muted', text: 'Score history from previous assessments and remediation / deployment restore points stored on this PC.' }));
    var tabBar = el('div', { class: 'ptabs' });
    var tabBody = el('div');
    var curTab = 'trends';
    var data = { trends: [], remediations: [] };
    function drawTabs() {
      tabBar.textContent = '';
      [['trends', 'Assessment score history (' + data.trends.length + ')'], ['rem', 'Remediation & deployment progress (' + data.remediations.length + ')']].forEach(function (x) {
        tabBar.appendChild(btn(x[1], 'ptab' + (curTab === x[0] ? ' on' : ''), function () { curTab = x[0]; drawTabs(); drawBody(); }));
      });
    }
    function drawBody() {
      tabBody.textContent = '';
      if (curTab === 'trends') {
        tabBody.appendChild(C.makeTable({
          key: 'k', max: 320,
          columns: [{ k: 'utc', l: 'Recorded' }, { k: 'tenant', l: 'Customer' }, { k: 'assessment', l: 'Assessment' }, { k: 'score', l: 'Score' }],
          rows: data.trends.map(function (x, i) { return Object.assign({ k: i }, x); }),
          empty: 'No historical assessment snapshots recorded yet.'
        }).el);
      } else {
        tabBody.appendChild(C.makeTable({
          key: 'k', max: 320,
          columns: [{ k: 'when', l: 'Date' }, { k: 'tenant', l: 'Customer' }, { k: 'what', l: 'Operation' }, { k: 'created', l: 'Created', num: true }, { k: 'updated', l: 'Updated', num: true }, { k: 'deleted', l: 'Deleted', num: true }, { k: 'status', l: 'Status', t: 'badge' }],
          rows: data.remediations.map(function (x, i) { return Object.assign({ k: i }, x); }),
          empty: 'No remediation or deployment history recorded yet.'
        }).el);
      }
    }
    histBox.appendChild(tabBar); histBox.appendChild(tabBody);
    m.appendChild(histBox);
    drawTabs(); drawBody();
    C.api('GET', 'reports/history').then(function (r) {
      if (!r || r.ok === false || !document.body.contains(histBox)) { return; }
      data.trends = r.trends || []; data.remediations = r.remediations || [];
      drawTabs(); drawBody();
    });
  }

  window.AsoDash = {
    init: function (ctx) { C = ctx; },
    buildNav: buildNav,
    syncNavActive: syncNavActive,
    buildDashboardPage: buildDashboardPage,
    drawDashboard: drawDashboard,
    openCardCatalogue: openCardCatalogue,
    openFindingPanel: openFindingPanel,
    closeFindingPanel: closeFindingPanel,
    enhanceReportsPage: enhanceReportsPage,
    handleHashParams: function (p, q) {
      if (p !== 'dashboard' || !q) { return; }
      var a = {}; q.split('&').forEach(function (kv) { var i = kv.indexOf('='); if (i > 0) { a[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1)); } });
      if (a.view) {
        setDashView({ section: a.view, pillar: a.pillar || '', sub: a.sub || '', azTab: a.tab || 'baseline' }, false);
      }
    }
  };
})();
