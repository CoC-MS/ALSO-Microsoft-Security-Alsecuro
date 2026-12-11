/* ALSecuro Dashboard Redesign: customizable card catalogue, Security Assessment navigation tree,
   Overview with combined posture scores & info popovers, Microsoft 365 2x2 pillars & collapsible groups,
   Azure compact findings navigation / multi-facet filters / CSV & XLSX export, generic Details side panel,
   and Reports & History view. Plain vanilla JS, zero external dependencies, all tenant data escaped via textContent. */
(function () {
  'use strict';
  var C = null; // context injected from app.js
  var PANEL = { list: [], idx: -1, opener: null, keyHandler: null, activeKey: null };
  var POPOVER = null;
  var OVERVIEW_VIEWS_KEY = 'aso-overview-views-v1';
  var OVERVIEW_REQUIRED_CARDS = ['selectedCustomers', 'criticalM365', 'criticalAzureBaseline', 'criticalAlerts', 'criticalVulnerabilities'];
  var overviewEditing = false;
  var currentOverviewView = '';
  var SEVRANK = { critical: 0, high: 1, medium: 2, moderate: 2, low: 3, informational: 4, info: 4, none: 5 };
  var AZ_CATS = ['Identity & Access', 'Compute', 'Network', 'Storage & Data', 'Governance & Compliance', 'Defender for Cloud'];
  var M365_PILLARS_FALLBACK = [
    { id: 'Identity', title: 'Identity', icon: 'user' },
    { id: 'Devices', title: 'Devices', icon: 'device' },
    { id: 'Data', title: 'Data', icon: 'mail' },
    { id: 'Apps', title: 'Applications', icon: 'app' }
  ];
  var DEFAULT_NAV = {
    showSubCategories: false,
    groups: [
      {
        id: 'workspace', title: 'Workspace',
        items: [
          { id: 'home', label: 'Home', icon: 'home', href: '#home' },
          { id: 'customers', label: 'Customers', icon: 'customers', href: '#customers' },
          { id: 'docs', label: 'Documentation', icon: 'docs', href: '#docs' },
          { id: 'msp', label: 'MSP playbooks', icon: 'docs', href: '#msp' }
        ]
      },
      {
        id: 'reports-group', title: 'Reports',
        items: [
          { id: 'dashboard:overview', page: 'dashboard', dv: 'overview', label: 'Overview', icon: 'dashboard', href: '#dashboard?view=overview' },
          { id: 'dashboard:m365', page: 'dashboard', dv: 'm365', branch: 'm365', label: 'Microsoft 365', icon: 'm365', href: '#dashboard?view=m365' },
          { id: 'dashboard:azure', page: 'dashboard', dv: 'azure', branch: 'azure', label: 'Azure', icon: 'azure', href: '#dashboard?view=azure' }
        ]
      },
      {
        id: 'monitoring', title: 'Monitoring',
        items: [
          { id: 'alerts', label: 'Security Alerts', icon: 'alerts', href: '#alerts' }
        ]
      },
      {
        id: 'changes', title: 'Changes',
        items: [
          { id: 'packages', label: 'Remediation / Deployment', icon: 'packages', href: '#packages' },
          { id: 'clone', label: 'Clone & Backup', icon: 'clone', href: '#clone' },
          { id: 'undo', label: 'Undo / Delete', icon: 'undo', href: '#undo' },
          { id: 'activity', label: 'Activity log', icon: 'reports', href: '#activity' }
        ]
      }
    ],
    footer: [
      { id: 'settings', label: 'Settings', icon: 'settings', href: '#settings', low: true },
      { id: 'security', label: 'Security info', icon: 'security', href: '#security' }
    ]
  };
  var navTreeMigrated = false;

  function normalizePillarId(raw) {
    var s = esc(raw).trim().toLowerCase();
    if (!s) { return ''; }
    if (s === 'identity') { return 'Identity'; }
    if (s === 'devices' || s === 'device') { return 'Devices'; }
    if (s === 'data') { return 'Data'; }
    if (s === 'apps' || s === 'applications' || s === 'application') { return 'Apps'; }
    return '';
  }

  function normalizeAzureCat(raw) {
    var s = esc(raw).trim().toLowerCase();
    if (!s) { return ''; }
    for (var i = 0; i < AZ_CATS.length; i++) {
      if (AZ_CATS[i].toLowerCase() === s) { return AZ_CATS[i]; }
    }
    var aliases = {
      'identity': 'Identity & Access', 'access': 'Identity & Access', 'access & identity': 'Identity & Access', 'iam': 'Identity & Access',
      'compute': 'Compute', 'app service': 'Compute', 'aks': 'Compute',
      'network': 'Network', 'networking': 'Network', 'infrastructure & networking': 'Network',
      'storage': 'Storage & Data', 'databases': 'Storage & Data', 'key vault': 'Storage & Data', 'sql': 'Storage & Data',
      'governance': 'Governance & Compliance', 'logging & auditing': 'Governance & Compliance', 'resilience & recovery': 'Governance & Compliance',
      'defender': 'Defender for Cloud', 'mdc': 'Defender for Cloud'
    };
    return aliases[s] || '';
  }

  function getNavConfig() {
    var v = C && C.getView ? C.getView() : null;
    var fromDash = v && v.dlast && v.dlast.dashboardConfig && v.dlast.dashboardConfig.nav;
    var fromState = C && C.S && C.S.state && C.S.state.navConfig;
    return fromDash || fromState || DEFAULT_NAV;
  }

  function getThresholds(r) {
    var th = r && r.dashboardConfig && r.dashboardConfig.posture && r.dashboardConfig.posture.thresholds;
    return { good: (th && th.good !== undefined) ? Number(th.good) : 70, warn: (th && th.warn !== undefined) ? Number(th.warn) : 50 };
  }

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
      alert: '<path d="M12 3 2 20h20L12 3zM12 9v5m0 3h.01"/>',
      bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9m-8 4h4"/>',
      clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
      check: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
      info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>'
    };
    var span = el('span', { class: 'dash-ico', 'aria-hidden': 'true' });
    span.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + (paths[name] || paths.shield) + '</svg>';
    return span;
  }

  /* ---------- state helpers (remembered via S.ui + saveUi + URL hash) ---------- */
  function dashViewState() {
    var v = C.S.ui.dashView;
    if (!v || typeof v !== 'object') { v = { section: 'overview', pillar: '', sub: '', azTab: 'baseline' }; }
    if (!v.section) { v.section = 'overview'; }
    return v;
  }

  function buildDashHash(dv) {
    var sec = (dv && dv.section) || 'overview';
    if (sec === 'm365') {
      return '#dashboard?view=m365' + (dv.pillar ? '&pillar=' + encodeURIComponent(dv.pillar) : '') +
        (dv.severity ? '&severity=' + encodeURIComponent(dv.severity) : '') +
        (dv.vulnSeverity ? '&vulns=1&vulnSeverity=' + encodeURIComponent(dv.vulnSeverity) : '');
    }
    if (sec === 'azure') {
      var q = 'view=azure';
      if (dv.azTab === 'mdcrecs') {
        q += '&tab=mdcrecs';
        if (dv.mdcClass && dv.mdcClass !== 'All') { q += '&mdc=' + encodeURIComponent(dv.mdcClass); }
      } else if (dv.sub) {
        q += '&sub=' + encodeURIComponent(dv.sub);
      }
      if (dv.severity === 'Critical') { q += '&severity=Critical'; }
      return '#dashboard?' + q;
    }
    return '#dashboard?view=overview';
  }

  function pageTitle() {
    var dv = dashViewState();
    if (dv.section === 'm365') {
      if (dv.pillar) {
        var lbl = dv.pillar === 'Apps' ? 'Applications' : dv.pillar;
        return 'Microsoft 365: ' + lbl;
      }
      return 'Microsoft 365 Security';
    }
    if (dv.section === 'azure') {
      if (dv.azTab === 'mdcrecs') {
        return dv.mdcClass && dv.mdcClass !== 'All' ? ('Azure Defender for Cloud: ' + dv.mdcClass) : 'Azure Defender for Cloud';
      }
      return dv.sub ? ('Azure: ' + dv.sub) : 'Azure Security';
    }
    return 'Security Overview';
  }

  function setDashView(patch, pushHash) {
    var cur = Object.assign({ section: 'overview', pillar: '', sub: '', azTab: 'baseline', mdcClass: 'All' }, dashViewState(), patch || {});
    if (patch && patch.section && patch.section !== dashViewState().section) {
      if (!Object.prototype.hasOwnProperty.call(patch, 'severity')) { cur.severity = ''; }
      if (!Object.prototype.hasOwnProperty.call(patch, 'vulnSeverity')) { cur.vulnSeverity = ''; }
    }
    if (cur.pillar) { cur.pillar = normalizePillarId(cur.pillar) || cur.pillar; }
    if (cur.section === 'azure' && cur.azTab === 'mdcrecs') {
      // MDC tab never uses ALSecuro categories; ignore any legacy sub/category
      cur.sub = '';
    } else if (cur.sub) {
      cur.sub = normalizeAzureCat(cur.sub) || cur.sub;
    }
    C.S.ui.dashView = cur;
    // keep dashFilter in sync with navigation
    var D = C.S.ui.dashFilter || { cat: '', sub: '', customers: [] };
    if (cur.section === 'm365') { D.cat = 'M365'; D.sub = cur.pillar || ''; }
    else if (cur.section === 'azure') { D.cat = 'Azure'; D.sub = cur.azTab === 'mdcrecs' ? '' : (cur.sub || ''); }
    else { D.cat = ''; D.sub = ''; }
    C.S.ui.dashFilter = D;
    if (C.getView().DF) { C.getView().DF = D; }
    C.saveUi({ dashView: cur, dashFilter: D });
    if (cur.section === 'azure' && cur.azTab !== 'mdcrecs') {
      if (cur.sub) {
        var af = azFilterState('baseline'); af.categories = [cur.sub]; af.allFlags.categories = false; saveAzFilter(af, 'baseline');
      } else if (patch && 'sub' in patch && !patch.sub) {
        var af2 = azFilterState('baseline'); af2.categories = []; af2.allFlags.categories = false; saveAzFilter(af2, 'baseline');
      }
    }
    syncNavActive();
    if (pushHash !== false) {
      var targetHash = buildDashHash(cur);
      if (C.S.page !== 'dashboard' || location.hash !== targetHash) {
        location.hash = targetHash;
        return;
      }
      if (C.setAlertTitle) { C.S.pageTitle = pageTitle() + ' - ALSecuro'; C.setAlertTitle(); }
      window.scrollTo(0, 0);
      drawDashboard();
    }
  }

  function resolveDeepLink(page, query) {
    var rawP = esc(page).trim();
    var pLow = rawP.toLowerCase();
    // 1. Legacy direct hashes like #m365, #m365/Identity, #m365:Devices, #azure/Compute, #Identity, #Compute, #Storage%20%26%20Data
    var decoded = rawP;
    try { decoded = decodeURIComponent(rawP); } catch (e) { }
    var dLow = decoded.toLowerCase();

    if (pLow === 'm365' || dLow.indexOf('m365/') === 0 || dLow.indexOf('m365:') === 0) {
      var tailM = decoded.indexOf('/') >= 0 ? decoded.slice(decoded.indexOf('/') + 1) : (decoded.indexOf(':') >= 0 ? decoded.slice(decoded.indexOf(':') + 1) : '');
      var pil = normalizePillarId(tailM);
      var qM = 'view=m365' + (pil ? '&pillar=' + encodeURIComponent(pil) : '');
      return { page: 'dashboard', query: qM, canonicalHash: '#dashboard?' + qM };
    }
    if (pLow === 'azure' || dLow.indexOf('azure/') === 0 || dLow.indexOf('azure:') === 0) {
      var tailA = decoded.indexOf('/') >= 0 ? decoded.slice(decoded.indexOf('/') + 1) : (decoded.indexOf(':') >= 0 ? decoded.slice(decoded.indexOf(':') + 1) : '');
      var catA = normalizeAzureCat(tailA);
      var qA = 'view=azure' + (catA ? '&sub=' + encodeURIComponent(catA) : '');
      return { page: 'dashboard', query: qA, canonicalHash: '#dashboard?' + qA };
    }
    if (pLow === 'vulns' || pLow === 'vulnerabilities') {
      return { page: 'dashboard', query: 'view=m365&vulns=1', canonicalHash: '#dashboard?view=m365&vulns=1' };
    }
    if (pLow === 'reports') {
      return { page: 'activity', query: 'cat=history', canonicalHash: '#activity?cat=history' };
    }
    if (pLow === 'status') {
      return { page: 'home', query: '', canonicalHash: '#home' };
    }
    if (pLow === 'overview') {
      return { page: 'dashboard', query: 'view=overview', canonicalHash: '#dashboard?view=overview' };
    }
    // Bare category deep link (e.g. #Identity, #Devices, #Applications, #Compute, #Network, #Storage%20%26%20Data)
    var barePillar = normalizePillarId(decoded);
    if (barePillar) {
      var qBP = 'view=m365&pillar=' + encodeURIComponent(barePillar);
      return { page: 'dashboard', query: qBP, canonicalHash: '#dashboard?' + qBP };
    }
    var bareAz = normalizeAzureCat(decoded);
    if (bareAz) {
      var qBA = 'view=azure&sub=' + encodeURIComponent(bareAz);
      return { page: 'dashboard', query: qBA, canonicalHash: '#dashboard?' + qBA };
    }
    // 2. Legacy dashboard query params like #dashboard?cat=M365&sub=Identity or #dashboard?cat=Azure&sub=Compute or #dashboard?view=azure&tab=mdcrecs&sub=Compute
    if (pLow === 'dashboard' && query) {
      var a = {};
      query.split('&').forEach(function (kv) { var i = kv.indexOf('='); if (i > 0) { a[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1)); } });
      if (!a.view && a.cat) {
        var cLow = esc(a.cat).toLowerCase();
        if (cLow === 'm365' || cLow === 'microsoft 365') {
          var p2 = normalizePillarId(a.sub || a.pillar || '');
          var q2 = 'view=m365' + (p2 ? '&pillar=' + encodeURIComponent(p2) : '');
          return { page: 'dashboard', query: q2, canonicalHash: '#dashboard?' + q2 };
        }
        if (cLow === 'azure') {
          var isMdc = a.tab === 'mdcrecs';
          var s2 = isMdc ? '' : normalizeAzureCat(a.sub || a.category || '');
          var q3 = 'view=azure' + (isMdc ? '&tab=mdcrecs' : '') + (isMdc && a.mdc ? '&mdc=' + encodeURIComponent(a.mdc) : '') + (s2 ? '&sub=' + encodeURIComponent(s2) : '');
          return { page: 'dashboard', query: q3, canonicalHash: '#dashboard?' + q3 };
        }
      }
      if (a.view === 'azure' && a.tab === 'mdcrecs' && (a.sub || a.category)) {
        // Ignore legacy ALSecuro category/sub params on MDC tab without errors
        var qClean = 'view=azure&tab=mdcrecs' + (a.mdc && a.mdc !== 'All' ? '&mdc=' + encodeURIComponent(a.mdc) : '');
        return { page: 'dashboard', query: qClean, canonicalHash: '#dashboard?' + qClean };
      }
      if (a.view === 'azure' && a.category && !a.sub) {
        var s3 = normalizeAzureCat(a.category);
        var q4 = 'view=azure' + (s3 ? '&sub=' + encodeURIComponent(s3) : '');
        return { page: 'dashboard', query: q4, canonicalHash: '#dashboard?' + q4 };
      }
    }
    return null;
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
  function emptyAzTabFilter(tabKey) {
    if (tabKey === 'mdcrecs') {
      return { mdcClass: 'All', severities: [], subscriptions: [], resourceTypes: [], statuses: [], allFlags: {}, recId: '', q: '' };
    }
    return { categories: [], severities: [], subscriptions: [], resourceTypes: [], allFlags: {}, recId: '', q: '' };
  }
  function sanitizeAzTabFilter(raw, tabKey) {
    var f = (raw && typeof raw === 'object') ? raw : {};
    var af = (f.allFlags && typeof f.allFlags === 'object' && !Array.isArray(f.allFlags)) ? Object.assign({}, f.allFlags) : {};
    if (tabKey === 'mdcrecs') {
      var validMdc = ['All', 'Misconfigurations', 'Vulnerabilities', 'Secrets'];
      var mc = validMdc.indexOf(esc(f.mdcClass)) >= 0 ? esc(f.mdcClass) : 'All';
      delete af.categories;
      return {
        mdcClass: mc,
        severities: Array.isArray(f.severities) ? f.severities.slice() : [],
        subscriptions: Array.isArray(f.subscriptions) ? f.subscriptions.slice() : [],
        resourceTypes: Array.isArray(f.resourceTypes) ? f.resourceTypes.slice() : [],
        statuses: Array.isArray(f.statuses) ? f.statuses.slice() : [],
        allFlags: af,
        recId: esc(f.recId || ''),
        q: esc(f.q || '')
      };
    }
    delete af.statuses;
    return {
      categories: Array.isArray(f.categories) ? f.categories.slice() : [],
      severities: Array.isArray(f.severities) ? f.severities.slice() : [],
      subscriptions: Array.isArray(f.subscriptions) ? f.subscriptions.slice() : [],
      resourceTypes: Array.isArray(f.resourceTypes) ? f.resourceTypes.slice() : [],
      allFlags: af,
      recId: esc(f.recId || ''),
      q: esc(f.q || '')
    };
  }
  function ensureAzFilterStore() {
    var raw = C.S.ui.azFilter;
    if (!raw || typeof raw !== 'object') {
      return { baseline: emptyAzTabFilter('baseline'), mdcrecs: emptyAzTabFilter('mdcrecs') };
    }
    if (raw.baseline || raw.mdcrecs) {
      return {
        baseline: sanitizeAzTabFilter(raw.baseline, 'baseline'),
        mdcrecs: sanitizeAzTabFilter(raw.mdcrecs, 'mdcrecs')
      };
    }
    // Silent migration of legacy flat azFilter into isolated per-tab states (dropping categories from mdcrecs)
    return {
      baseline: sanitizeAzTabFilter(raw, 'baseline'),
      mdcrecs: sanitizeAzTabFilter(raw, 'mdcrecs')
    };
  }
  function azFilterState(tabKey) {
    var key = tabKey === 'mdcrecs' ? 'mdcrecs' : 'baseline';
    return ensureAzFilterStore()[key];
  }
  function saveAzFilter(f, tabKey) {
    var key = tabKey === 'mdcrecs' ? 'mdcrecs' : 'baseline';
    var store = ensureAzFilterStore();
    store[key] = sanitizeAzTabFilter(f, key);
    C.S.ui.azFilter = store;
    C.saveUi({ azFilter: store });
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
    ['incidentsOpen'].forEach(function (id) {
      ['added', 'removed', 'sectionOrder', 'order'].forEach(function (key) {
        Object.keys(L[key] || {}).forEach(function (section) {
          if (Array.isArray(L[key][section])) { L[key][section] = L[key][section].filter(function (value) { return value !== id; }); }
        });
      });
      ['pin', 'hidden', 'shown', 'seen'].forEach(function (key) {
        if (Array.isArray(L[key])) { L[key] = L[key].filter(function (value) { return value !== id; }); }
      });
      L.customCards = L.customCards.filter(function (card) { return card && card.id !== id; });
    });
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
    if (sectionId === 'Overview' && !ord.length) { ord = ['priorityActions']; }
    return list.map(function (c, i) { var idx = ord.indexOf(c.id); return { c: c, o: idx < 0 ? 1e6 + i : idx }; })
      .sort(function (a, b) { return a.o - b.o; }).map(function (x) { return x.c; });
  }

  /* Named Overview views store only card IDs, never customer selections or data. */
  function readOverviewViews() {
    try {
      var raw = localStorage.getItem(OVERVIEW_VIEWS_KEY);
      if (!raw) { return []; }
      var views = JSON.parse(raw);
      var migrated = false;
      if (Array.isArray(views)) {
        views.forEach(function (v) {
          if (!v || !Array.isArray(v.cards)) { return; }
          var cards = v.cards.filter(function (id) { return id !== 'incidentsOpen'; });
          if (v.version !== 2) {
            OVERVIEW_REQUIRED_CARDS.forEach(function (id) { if (cards.indexOf(id) < 0) { cards.push(id); } });
            v.version = 2;
          }
          if (cards.length !== v.cards.length || cards.some(function (id, i) { return id !== v.cards[i]; })) { v.cards = cards; migrated = true; }
          if (v.version !== 2) { v.version = 2; migrated = true; }
        });
      }
      if (!Array.isArray(views) || views.some(function (v, i) {
        return !v || typeof v.name !== 'string' || !v.name.trim() || v.name.length > 60 ||
          views.slice(0, i).some(function (other) { return other && typeof other.name === 'string' && other.name.toLowerCase() === v.name.toLowerCase(); }) ||
          !Array.isArray(v.cards) || v.cards.some(function (id) { return typeof id !== 'string' || !id || id.length > 200; }) ||
          new Set(v.cards).size !== v.cards.length;
      })) { throw new Error('Invalid saved views'); }
      if (migrated) { saveOverviewViews(views); }
      return views;
    } catch (e) {
      C.toast('Saved Overview views could not be read in this browser. Existing views were not changed.', true);
      return null;
    }
  }
  function saveOverviewViews(views) {
    try { localStorage.setItem(OVERVIEW_VIEWS_KEY, JSON.stringify(views)); return true; }
    catch (e) { C.toast('Could not save the Overview view in this browser. Check browser storage and try again.', true); return false; }
  }
  function overviewIds(r, L, catData) { return getSectionCards('Overview', r, L, catData).map(function (c) { return c.id; }); }
  function applyOverviewCards(L, catData, ids) {
    var known = catData.byId, selected = ids.filter(function (id) { return Object.prototype.hasOwnProperty.call(known, id); });
    L.added.Overview = selected.filter(function (id) { var c = known[id]; return !(c.section === 'Overview' && c.defaultVisible); });
    L.removed.Overview = catData.list.filter(function (c) {
      return c.section === 'Overview' && c.defaultVisible && selected.indexOf(c.id) < 0;
    }).map(function (c) { return c.id; });
    L.sectionOrder.Overview = selected.slice();
    C.saveUi({ dashLayout: L });
    if (C.flushUi) { C.flushUi(); }
    return ids.length - selected.length;
  }
  function shouldDeferOverviewRefresh() {
    var v = C && C.getView();
    return !!(v && v.dashRoot && dashViewState().section === 'overview' &&
      (overviewEditing || C.S.dragCard || v.dashRoot.contains(document.activeElement)));
  }
  function flushPendingOverviewRefresh(v) {
    setTimeout(function () {
      if (v.dashRefreshPending && v.dashRoot && document.body.contains(v.dashRoot) &&
          !shouldDeferOverviewRefresh() && !document.querySelector('.catmodal') && !v.dashRoot.querySelector('.facet[open]')) {
        v.dashRefreshPending = false; drawDashboard();
      }
    }, 0);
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

  function computePostureAggregate(rows, domain, r, tids) {
    var prop = domain === 'm365' ? 'm365Posture' : 'azurePosture';
    var th = getThresholds(r);
    // Single source of truth: reuse server-computed multi-customer summary directly when viewing all customers
    var srv = (!tids || !tids.length) && r && r.totals && r.totals[prop];
    if (srv && srv.AlsecuroAvg !== undefined) {
      return {
        domain: domain,
        score: srv.Score === undefined ? null : srv.Score,
        status: srv.Status || scoreCls(srv.Score, th.good, th.warn),
        statusLabel: srv.StatusLabel || (srv.Score === null || srv.Score === undefined ? 'No data' : (srv.Score >= th.good ? 'Good' : 'Needs attention')),
        included: Number(srv.IncludedCount || 0),
        total: Number(srv.TotalCount || rows.length),
        alsecuroAvg: srv.AlsecuroAvg === undefined ? null : srv.AlsecuroAvg,
        alsecuroCount: Number(srv.AlsecuroCount || 0),
        externalAvg: srv.ExternalAvg === undefined ? null : srv.ExternalAvg,
        externalCount: Number(srv.ExternalCount || 0),
        singleOnly: Number(srv.SingleOnlyCount || 0),
        noMdcCount: Number(srv.NoMdcCount || 0)
      };
    }
    // Filtered subset: aggregate server-computed per-customer posture objects (only customers with data)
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
      status: scoreCls(score, th.good, th.warn),
      statusLabel: score === null ? 'No data' : (score >= th.good ? 'Good' : 'Needs attention'),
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
    var th = getThresholds(r);
    if (card.kind === 'posture') {
      var pa = computePostureAggregate(rows, card.domain, r, null);
      return { text: pa.score === null ? 'n/a' : pa.score + '%', cls: pa.status, raw: pa.score };
    }
    if (card.kind === 'priority') {
      var crit = computeSum(rows, 'critical'), high = computeSum(rows, 'high');
      if (crit === null && high === null) { return { text: 'n/a', cls: 'na', raw: null }; }
      var tot = (crit || 0) + (high || 0);
      return { text: tot + ' items', cls: crit ? 'bad' : (high ? 'warn' : 'ok'), raw: tot };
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
      return { text: m.value === null ? 'n/a' : m.value + '%', cls: scoreCls(m.value, th.good, th.warn), raw: m.value, count: m.count, total: m.total };
    }
    var s = computeSum(scope, f);
    return { text: s === null ? 'n/a' : String(s), cls: s === null ? 'na' : (s ? (card.sev || 'warn') : 'ok'), raw: s };
  }

  /* ---------- Config-driven Left Navigation ---------- */
  function buildNav() {
    var nav = $('#nav'); if (!nav) { return; }
    nav.textContent = '';
    var navCfg = getNavConfig();
    var showSubs = !!navCfg.showSubCategories;

    // Silently clean up obsolete saved navTree state when sub-categories are hidden
    if (!showSubs && !navTreeMigrated && C && C.S && C.S.ui && C.S.ui.navTree) {
      navTreeMigrated = true;
      delete C.S.ui.navTree;
      try { C.saveUi({ navTree: null }); } catch (e) { }
    }

    var tree = navTreeState();
    var r = (C.getView && C.getView().dlast) || {};
    var cfg = (r && r.dashboardConfig) || {};
    var m365Pillars = (cfg.m365Pillars && cfg.m365Pillars.length) ? cfg.m365Pillars : M365_PILLARS_FALLBACK;
    var azCatObj = ((r.categories || []).filter(function (x) { return x.id === 'Azure'; })[0]);
    var azSubs = (azCatObj && azCatObj.subs && azCatObj.subs.length) ? azCatObj.subs : AZ_CATS.map(function (x) { return { id: x, title: x }; });

    function makeNavLink(label, iconName, attrs, onClick) {
      var a = el('a', Object.assign({ href: attrs.href || '#dashboard', title: label, 'aria-label': label }, attrs));
      if (iconName) {
        if (C.NAVICON && C.NAVICON[iconName]) {
          a.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true">' + C.NAVICON[iconName] + '</svg>';
        } else {
          var ico = svgIcon(iconName);
          var svg = ico && ico.querySelector('svg');
          if (svg) { a.appendChild(svg); }
        }
      }
      a.appendChild(el('span', { text: label }));
      if (onClick) { a.addEventListener('click', function (e) { e.preventDefault(); onClick(); }); }
      return a;
    }

    function buildBranch(key, title, iconKey, href, children, onHeadClick) {
      var wrap = el('div', { class: 'navbranch' });
      var open = tree[key] !== false;
      var row = el('div', { class: 'navbranch-row' });
      var chev = el('button', { type: 'button', class: 'navchev', 'aria-expanded': open ? 'true' : 'false', 'aria-label': 'Toggle ' + title, text: open ? '▾' : '▸' });
      var head = makeNavLink(title, iconKey, { href: href, 'data-p': 'dashboard', 'data-dv': key, class: 'nav-item navbranch-link' }, onHeadClick);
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

    function renderItem(item) {
      var page = item.page || item.id;
      var href = item.href || ('#' + page);
      if (page === 'dashboard') {
        var dvKey = item.dv || 'overview';
        var onDashClick = function () {
          if (dvKey === 'm365') { setDashView({ section: 'm365', pillar: '', sub: '' }); }
          else if (dvKey === 'azure') { setDashView({ section: 'azure', pillar: '', sub: '' }); }
          else { setDashView({ section: 'overview', pillar: '', sub: '' }); }
        };
        if (showSubs && item.branch === 'm365') {
          var m365Kids = m365Pillars.map(function (p) {
            return makeNavLink(p.title, null, { href: '#dashboard?view=m365&pillar=' + encodeURIComponent(p.id), 'data-p': 'dashboard', 'data-dv': 'm365:' + p.id, class: 'navsub' }, function () {
              setDashView({ section: 'm365', pillar: p.id, sub: '' });
            });
          });
          return buildBranch('m365', item.label, item.icon || 'm365', href, m365Kids, onDashClick);
        }
        if (showSubs && item.branch === 'azure') {
          var azKids = azSubs.map(function (s) {
            return makeNavLink(s.title, null, { href: '#dashboard?view=azure&sub=' + encodeURIComponent(s.id), 'data-p': 'dashboard', 'data-dv': 'azure:' + s.id, class: 'navsub' }, function () {
              setDashView({ section: 'azure', pillar: '', sub: s.id });
            });
          });
          return buildBranch('azure', item.label, item.icon || 'azure', href, azKids, onDashClick);
        }
        return makeNavLink(item.label, item.icon || 'dashboard', { href: href, 'data-p': 'dashboard', 'data-dv': dvKey, class: 'nav-item' }, onDashClick);
      }
      var cls = 'nav-item' + (item.low ? ' navlow' : '');
      return makeNavLink(item.label, item.icon || page, { href: href, 'data-p': page, class: cls });
    }

    (navCfg.groups || DEFAULT_NAV.groups).forEach(function (grp) {
      nav.appendChild(el('div', { class: 'navgrp', 'aria-hidden': 'true', text: grp.title }));
      (grp.items || []).forEach(function (item) {
        nav.appendChild(renderItem(item));
      });
    });

    (navCfg.footer || DEFAULT_NAV.footer).forEach(function (item) {
      nav.appendChild(renderItem(item));
    });

    // Keyboard navigation (ArrowUp / ArrowDown / Home / End) across visible menu links
    if (!nav._kbdWired) {
      nav._kbdWired = true;
      nav.addEventListener('keydown', function (e) {
        if (['ArrowDown', 'ArrowUp', 'Home', 'End'].indexOf(e.key) < 0) { return; }
        var links = Array.prototype.filter.call(nav.querySelectorAll('a'), function (a) { return a.offsetParent !== null; });
        var idx = links.indexOf(document.activeElement);
        if (idx < 0 || !links.length) { return; }
        e.preventDefault();
        var nextIdx = e.key === 'ArrowDown' ? (idx + 1) % links.length
          : e.key === 'ArrowUp' ? (idx - 1 + links.length) % links.length
          : e.key === 'Home' ? 0 : links.length - 1;
        links[nextIdx].focus();
      });
    }

    syncNavActive();
    if (C && C.updateChrome && C.S && C.S.state) { try { C.updateChrome(); } catch (e) { } }
  }

  function syncNavActive() {
    var p = C.S.page;
    var dv = dashViewState();
    var showSubs = !!getNavConfig().showSubCategories;
    var targetDv = dv.section === 'm365' ? (showSubs && dv.pillar ? 'm365:' + dv.pillar : 'm365')
      : dv.section === 'azure' ? (showSubs && dv.sub ? 'azure:' + dv.sub : 'azure') : 'overview';
    Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) {
      var dp = a.getAttribute('data-p');
      var adv = a.getAttribute('data-dv');
      var on = (dp === 'dashboard') ? (p === 'dashboard' && adv === targetDv) : (dp === p);
      a.classList.toggle('on', on);
      if (on) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
  }

  /* ---------- Data Freshness & Fetch Errors helpers ---------- */
  function latestFreshUtc(rows, prop) {
    var best = '';
    (rows || []).forEach(function (c) {
      var u = c && c.freshness && c.freshness[prop];
      if (u && (!best || String(u) > best)) { best = String(u); }
    });
    return best;
  }

  function renderFreshnessBar(r, rows, scope) {
    var parts = [];
    var addSrc = function (label, prop, emptyLabel) {
      var u = latestFreshUtc(rows, prop);
      parts.push(label + ': ' + (u ? C.fmtLocal(u) : (emptyLabel || 'n/a')));
    };
    if (scope === 'overview') {
      addSrc('M365', 'm365Utc', 'not assessed');
      addSrc('Secure Score', 'secureScoreUtc', 'n/a');
      addSrc('Azure', 'azureUtc', 'n/a');
      addSrc('Defender for Cloud', 'mdcUtc', 'n/a');
    } else if (scope === 'm365') {
      addSrc('M365 assessment', 'm365Utc', 'not assessed yet');
      addSrc('Microsoft Secure Score', 'secureScoreUtc', 'n/a');
      addSrc('Alerts', 'alertsUtc', 'n/a');
    } else if (scope === 'azure') {
      addSrc('Azure baseline', 'azureUtc', 'not assessed yet');
      addSrc('Defender for Cloud', 'mdcUtc', 'n/a');
    }
    var staleN = (rows || []).filter(function (c) { return !!c.stale; }).length;
    var bar = el('div', { class: 'fresh-bar muted' });
    bar.appendChild(el('span', { text: 'Last updated — ' + parts.join(' · ') }));
    if (staleN > 0) {
      var hrs = (r && r.staleHours) || ((r && r.refreshHours ? r.refreshHours * 1.5 : 9));
      bar.appendChild(el('span', { class: 'badge b-warn fresh-stale', title: staleN + ' customer(s) have data older than ' + hrs + ' hours', text: 'Stale (' + staleN + ' > ' + hrs + 'h)' }));
    }
    return bar;
  }

  function collectSourceErrors(rows, scope) {
    var list = [];
    (rows || []).forEach(function (c) {
      (c.sourceErrors || []).forEach(function (se) {
        if (!se || !se.message) { return; }
        var isAz = se.id === 'Azure' || se.id === 'AzureBaseline';
        if (scope === 'azure' && !isAz) { return; }
        if (scope === 'm365' && isAz) { return; }
        list.push({ tenant: c.name, source: se.source || se.id || 'Source', message: se.message, utc: se.utc || '', keptPrevious: !!se.keptPrevious });
      });
    });
    return list;
  }

  function renderSourceErrors(rows, scope) {
    var errs = collectSourceErrors(rows, scope);
    if (!errs.length) { return null; }
    var det = el('details', { class: 'card srcerr-bar' });
    det.appendChild(el('summary', { class: 'srcerr-sum' }, [
      el('span', { class: 'badge b-warn', text: errs.length + ' fetch issue' + (errs.length === 1 ? '' : 's') }),
      el('span', { text: 'Some sources could not refresh cleanly (previous good data kept where available; missing data shown as n/a).' })
    ]));
    var ul = el('ul', { class: 'srcerr-list' });
    errs.slice(0, 20).forEach(function (e) {
      ul.appendChild(el('li', {}, [
        el('strong', { text: e.tenant + ' — ' + e.source + ': ' }),
        document.createTextNode(e.message + (e.keptPrevious ? ' (previous good data kept)' : ''))
      ]));
    });
    det.appendChild(ul);
    return det;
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

  function makeInfoButton(infoKey, r, extraLines, refreshedUtc) {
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
      var ts = refreshedUtc || (r && r.generatedUtc);
      if (ts) { pop.appendChild(el('p', { class: 'muted spop-ts', text: 'Last refreshed: ' + C.fmtLocal(ts) })); }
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
  function renderPostureCard(card, r, rows, compact, tids) {
    var pa = computePostureAggregate(rows, card.domain, r, tids);
    var isM365 = card.domain === 'm365';
    var customers = C.customerRows();
    var noAzureSubscriptions = !isM365 && rows.length > 0 && rows.every(function (row) {
      var customer = customers.filter(function (c) { return c.tenantId === row.tenantId; })[0];
      return customer && /no.?subscriptions/i.test(String(customer.azureStatus || customer.azure || ''));
    });
    var infoKey = isM365 ? 'm365Posture' : 'azurePosture';
    var srcUtc = isM365
      ? (latestFreshUtc(rows, 'm365Utc') || latestFreshUtc(rows, 'secureScoreUtc'))
      : (latestFreshUtc(rows, 'azureUtc') || latestFreshUtc(rows, 'mdcUtc'));
    var extra = [
      'Customers included: ' + pa.included + ' of ' + pa.total + ' selected customer(s) have data.',
      isM365
        ? ('Components: ALSecuro Score M365 = ' + (pa.alsecuroAvg === null ? 'n/a' : pa.alsecuroAvg + '%') + ' · Microsoft Secure Score = ' + (pa.externalAvg === null ? 'n/a' : pa.externalAvg + '%'))
        : ('Components: ALSecuro Score Cloud = ' + (pa.alsecuroAvg === null ? 'n/a' : pa.alsecuroAvg + '%') + ' · Defender for Cloud = ' + (pa.externalAvg === null ? 'n/a (not applicable / no data)' : pa.externalAvg + '%'))
    ];
    if (isM365 && pa.singleOnly > 0 && pa.included > 0) {
      extra.push(pa.singleOnly + ' customer(s) had only one M365 score source available and used it at 100% weight.');
    }
    if (!isM365 && pa.noMdcCount > 0 && pa.included > 0) {
      extra.push('Defender for Cloud had no score for ' + pa.noMdcCount + ' customer(s); those use ALSecuro Score Cloud alone (100% weight).');
    }

    var badgeCls = pa.status === 'ok' ? 'b-ok' : (pa.status === 'na' ? '' : (pa.status === 'bad' ? 'b-bad' : 'b-warn'));
    var ring = el('div', { class: 'posture-ring ' + pa.status });
    ring.style.setProperty('--p', pa.score === null ? 0 : Math.max(0, Math.min(100, pa.score)));
    ring.appendChild(el('span', { class: 'posture-val', text: pa.score === null ? 'n/a' : pa.score + '%' }));

    var compLine = el('div', { class: 'posture-comps' });
    function scoreBar(label, value) {
      var bar = el('div', { class: 'posture-score-chip' }, [
        el('div', { class: 'posture-score-label' }, [el('span', { text: label }), el('strong', { text: value === null || value === undefined ? 'n/a' : value + '%' })])
      ]);
      var track = el('div', { class: 'posture-score-track' });
      var fill = el('span');
      fill.style.width = value === null || value === undefined ? '0%' : Math.max(0, Math.min(100, Number(value))) + '%';
      track.appendChild(fill); bar.appendChild(track);
      return bar;
    }
    if (isM365) {
      compLine.appendChild(scoreBar('ALSecuro M365', pa.alsecuroAvg));
      compLine.appendChild(scoreBar('Microsoft Secure Score', pa.externalAvg));
    } else {
      compLine.appendChild(scoreBar('ALSecuro Cloud', pa.alsecuroAvg));
      compLine.appendChild(scoreBar('Defender for Cloud', pa.externalAvg));
    }

    var covText = pa.included === 0
      ? (isM365 ? 'Not assessed yet' : 'No Azure assessment data yet')
      : (pa.total > 1 ? ('Average across ' + pa.included + ' of ' + pa.total + ' customer(s) with data') : '1 customer assessed');
    if (pa.included > 0 && pa.singleOnly === pa.included) {
      covText += isM365
        ? (pa.alsecuroAvg === null ? ' · Secure Score only' : ' · ALSecuro only')
        : (pa.externalAvg === null ? ' · ALSecuro only' : ' · Defender for Cloud only');
    }

    var infoBtn = makeInfoButton(infoKey, r, extra, srcUtc);
    var head = el('div', { class: 'posture-head' }, [
      el('div', { class: 'posture-title' }, [svgIcon(isM365 ? 'm365' : 'azure'), el('span', { text: card.title })]),
      el('div', { class: 'posture-right' }, [
        el('span', { class: 'badge ' + badgeCls, text: pa.statusLabel }),
        infoBtn
      ])
    ]);
    var updated = srcUtc ? 'Last updated ' + C.fmtLocal(srcUtc) : 'Last updated: not collected yet';
    var body = el('div', { class: 'posture-body' });
    if (noAzureSubscriptions) {
      var empty = el('div', { class: 'posture-empty' }, [
        el('strong', { text: 'No Azure subscription connected' }),
        el('span', { class: 'muted', text: 'Connect Azure for GDAP customers to collect Azure posture data.' }),
        btn('Connect Azure', 'sm', function (e) { if (e) { e.stopPropagation(); } location.hash = '#customers?section=onboard'; })
      ]);
      body.appendChild(empty);
    } else {
      body.appendChild(ring);
      body.appendChild(el('div', { class: 'posture-meta' }, [
        el('div', { class: 'posture-cap', text: 'Security posture score' }),
        compLine,
        el('div', { class: 'muted posture-cov', text: covText }),
        el('div', { class: 'muted posture-updated', text: updated })
      ]));
    }
    var viewLink = btn('View ' + (isM365 ? 'Microsoft 365' : 'Azure'), 'sm posture-view', function (e) {
      if (e) { e.stopPropagation(); }
      setDashView({ section: isM365 ? 'm365' : 'azure', pillar: '', sub: '' });
    });
    body.appendChild(viewLink);
    var node = el('div', { class: 'card posture-card' + (compact ? ' compact' : '') + ' dcard-' + (card.size || 'medium'), tabindex: compact ? '-1' : '0', role: compact ? null : 'button' }, [head, body]);
    if (!compact) {
      var go = function () { setDashView({ section: isM365 ? 'm365' : 'azure', pillar: '', sub: '' }); };
      node.onclick = function (e) { if (e.target.closest('.info-btn,.overview-edit-tools,.posture-view,.posture-empty button')) { return; } go(); };
      node.onkeydown = function (e) { if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('.info-btn,.overview-edit-tools,.posture-view,.posture-empty button')) { e.preventDefault(); go(); } };
    }
    return node;
  }

  /* ---------- Priority actions card ---------- */
  function renderPriorityCard(card, r, rows, tids, metrics, alertSummary, vulnSummary) {
    var allCust = C.withStatus(C.customerRows());
    var scopedCust = tids ? allCust.filter(function (c) { return tids.indexOf(c.tenantId) >= 0; }) : allCust;
    var staleN = scopedCust.filter(C.isStaleRow).length;
    var connN = scopedCust.filter(function (c) { return c.statusKey === 'conn'; }).length;
    var jobs = (C.S.state && C.S.state.jobs) || [];
    var since = Date.now() - 864e5;
    var failedJobs = jobs.filter(function (j) { var t = Date.parse(j.finished || j.started || ''); return j.finished && C.jobBad(j) && (isNaN(t) || t >= since); });
    var criticalM365 = overviewMetricSpec('criticalM365', metrics, rows, tids, alertSummary, vulnSummary);
    var criticalAzure = overviewMetricSpec('criticalAzureBaseline', metrics, rows, tids, alertSummary, vulnSummary);
    var criticalAlerts = overviewMetricSpec('criticalAlerts', metrics, rows, tids, alertSummary, vulnSummary);
    var criticalVulns = overviewMetricSpec('criticalVulnerabilities', metrics, rows, tids, alertSummary, vulnSummary);
    function toBadge(spec) {
      if (!spec || spec.value === null) { return ''; }
      return spec.value > 0 ? 'b-bad' : 'b-ok';
    }
    function metricCount(spec) { return !spec || spec.value === null ? 'n/a' : String(spec.value); }
    var items = [
      { label: 'Critical findings M365', sub: 'Critical Microsoft 365 assessment findings', count: metricCount(criticalM365), cls: toBadge(criticalM365), go: criticalM365 && criticalM365.go, icon: 'alert' },
      { label: 'Critical findings Azure', sub: 'Critical ALSO Azure baseline findings; Defender for Cloud recommendations are not included', count: metricCount(criticalAzure), cls: toBadge(criticalAzure), go: criticalAzure && criticalAzure.go, icon: 'azure' },
      { label: 'Critical alerts', sub: 'Open Critical Defender XDR and Defender for Cloud alerts', count: metricCount(criticalAlerts), cls: toBadge(criticalAlerts), go: criticalAlerts && criticalAlerts.go, icon: 'bell' },
      { label: 'Critical vulnerabilities', sub: 'Open Critical vulnerabilities across selected customers', count: metricCount(criticalVulns), cls: toBadge(criticalVulns), go: criticalVulns && criticalVulns.go, icon: 'shield' },
      { label: 'Outdated assessments', sub: 'Never assessed, last refresh failed, or stale data', count: String(staleN), cls: staleN ? 'b-warn' : 'b-ok', go: function () { C.setCustFilter('stale'); }, icon: 'clock' },
      { label: 'Connection issues', sub: 'Sign-in, GDAP or approval needed before data can refresh', count: String(connN), cls: connN ? 'b-bad' : 'b-ok', go: function () { C.setCustFilter('conn'); }, icon: 'user' },
      { label: 'Failed operations (24 h)', sub: failedJobs.length ? failedJobs.slice(0, 2).map(function (j) { return j.name; }).join(', ') : 'No failed jobs in the last 24 hours', count: String(failedJobs.length), cls: failedJobs.length ? 'b-warn' : 'b-ok', go: function () { location.hash = '#activity'; }, icon: 'info' }
    ];

    var list = el('div', { class: 'prio-list' });
    items.forEach(function (it) {
      var row = el('button', { type: 'button', class: 'prio-row' }, [
        el('div', { class: 'prio-main' }, [el('strong', { text: it.label }), el('span', { class: 'muted', text: it.sub })]),
        el('span', { class: 'badge ' + it.cls, text: it.count }),
        el('span', { class: 'prio-arr', 'aria-hidden': 'true', text: '→' })
      ]);
      row.onclick = it.go || function () {};
      var icon = svgIcon(it.icon);
      if (it.cls) { icon.classList.add('prio-icon-' + it.cls); }
      row.insertBefore(icon, row.firstChild);
      row.setAttribute('aria-label', it.label + ': ' + it.count + '. ' + it.sub);
      list.appendChild(row);
    });
    return el('div', { class: 'card priority-card dcard-' + (card.size || 'wide') }, [
      el('div', { class: 'card-head-row' }, [el('h3', {}, [svgIcon('alert'), document.createTextNode(card.title || 'Priority actions')]), el('span', { class: 'muted', text: 'Click any item to inspect' })]),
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
      if (card.id === 'm365ScoreAvg') { setDashView({ section: 'm365', pillar: '', sub: '' }); return; }
      if (card.id === 'cloudScoreAvg' || card.id === 'azureRawScoreAvg' || card.id === 'azureFindings') { setDashView({ section: 'azure', sub: '', azTab: 'baseline' }); return; }
      if (card.id === 'mdcSecureScoreAvg' || card.id === 'mdcRecs') { setDashView({ section: 'azure', sub: '', azTab: 'mdcrecs' }); return; }
      if (card.id === 'alertsOpen') { location.hash = '#alerts'; return; }
      if (card.id === 'mdcAlerts') { openSecurityAlerts('Microsoft Defender for Cloud'); return; }
      var drill = card.drill || ('cat:' + (card.cat || 'M365') + '|' + (card.sub || ''));
      if (/^cat:M365\|/i.test(drill)) {
        var pil = normalizePillarId(drill.split('|')[1] || '');
        setDashView({ section: 'm365', pillar: pil, sub: '' });
        return;
      }
      if (/^cat:Azure\|/i.test(drill)) {
        var azc = normalizeAzureCat(drill.split('|')[1] || '');
        setDashView({ section: 'azure', sub: azc, azTab: 'baseline' });
        return;
      }
      C.dashDetail(card.title || card.label, C.dashAction(drill), tids, 'cat:' + (card.cat || 'M365') + '|' + (card.sub || ''));
    };
    node.onclick = function (e) { if (e.target.closest('.info-btn,.overview-edit-tools')) { return; } go(); };
    node.onkeydown = function (e) { if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('.info-btn,.overview-edit-tools')) { e.preventDefault(); go(); } };
    if (sectionId) { attachDragReorder(node, card.id, sectionId); }
    return node;
  }

  function attachDragReorder(node, cardId, sectionId) {
    node.draggable = sectionId !== 'Overview' || overviewEditing;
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
      if (sectionId === 'Overview') { updateOverviewEditControls(node.parentNode); }
    });
  }

  function updateOverviewEditControls(canvas) {
    var cards = Array.prototype.slice.call(canvas.querySelectorAll('[data-csec="Overview"]'));
    cards.forEach(function (card, i) {
      var up = card.querySelector('.overview-move-up'), down = card.querySelector('.overview-move-down');
      if (up) { up.disabled = i === 0; down.disabled = i === cards.length - 1; }
    });
    var status = canvas.parentNode.querySelector('.overview-view-status');
    if (status && currentOverviewView) { status.textContent = 'Current layout may have unsaved changes.'; }
  }

  function addOverviewMoveControls(node, card) {
    var title = card.title || card.label || card.id;
    function move(delta) {
      var canvas = node.parentNode, cards = Array.prototype.slice.call(canvas.querySelectorAll('[data-csec="Overview"]'));
      var index = cards.indexOf(node), target = cards[index + delta];
      if (!target) { return; }
      var focused = node.contains(document.activeElement) ? document.activeElement : null;
      canvas.insertBefore(node, delta < 0 ? target : target.nextSibling);
      var ids = Array.prototype.map.call(canvas.querySelectorAll('[data-csec="Overview"]'), function (x) { return x.getAttribute('data-cid'); });
      var layout = migrateLayout(); layout.sectionOrder.Overview = ids;
      C.saveUi({ dashLayout: layout }); if (C.flushUi) { C.flushUi(); }
      updateOverviewEditControls(canvas);
      var live = canvas.parentNode.querySelector('.overview-move-status');
      if (live) { live.textContent = title + ' moved to position ' + (index + delta + 1) + ' of ' + cards.length + '.'; }
      // The focused arrow can become disabled at an edge; keep focus on its counterpart.
      if (focused) { (focused.disabled ? node.querySelector(delta < 0 ? '.overview-move-down' : '.overview-move-up') : focused).focus(); }
    }
    var up = btn('Move up', 'sm overview-move-up', function (e) { e.stopPropagation(); move(-1); });
    var down = btn('Move down', 'sm overview-move-down', function (e) { e.stopPropagation(); move(1); });
    up.setAttribute('aria-label', 'Move ' + title + ' up');
    down.setAttribute('aria-label', 'Move ' + title + ' down');
    node.appendChild(el('div', { class: 'overview-edit-tools' }, [el('span', { text: 'Drag to move' }), up, down]));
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

    function closeCat() { document.removeEventListener('keydown', onEsc); ov.remove(); flushPendingOverviewRefresh(C.getView()); }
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
    }, 'All customers', { key: 'dash-customers' });
  }

  function openSecurityAlerts(sourceLabel) {
    if (sourceLabel) {
      var A = C.S.ui.alertFilters || { f: {}, range: '30d', q: '', asset: '', incident: '' };
      A.f = A.f || {}; A.f.source = [sourceLabel];
      C.S.ui.alertFilters = A; C.saveUi({ alertFilters: A });
    }
    location.hash = '#alerts';
  }

  function loadCriticalAlertSummary(r, root) {
    var v = C.getView();
    var key = (r.generatedUtc || '') + '|' + (C.S.alertSeq || 0);
    if (v.alertCriticalSummary && v.alertCriticalSummary.key === key) { return v.alertCriticalSummary; }
    if (v.alertCriticalSummaryLoading === key) { return { loading: true }; }
    if (!C.api) { return { error: true }; }
    v.alertCriticalSummaryLoading = key;
    C.api('GET', 'alerts?filter=all').then(function (a) {
      if (v.alertCriticalSummaryLoading !== key || v.dashRoot !== root) { return; }
      v.alertCriticalSummary = a && a.ok !== false && Array.isArray(a.criticalOpenByTenant)
        ? { key: key, rows: a.criticalOpenByTenant }
        : { key: key, error: true };
      v.alertCriticalSummaryLoading = '';
      drawDashboard();
    }).catch(function () {
      if (v.alertCriticalSummaryLoading !== key || v.dashRoot !== root) { return; }
      v.alertCriticalSummary = { key: key, error: true };
      v.alertCriticalSummaryLoading = '';
      drawDashboard();
    });
    return { loading: true };
  }

  function loadCriticalVulnerabilitySummary(r, tids, root) {
    var v = C.getView();
    var selectedIds = tids ? tids.slice().sort() : [];
    var key = (r.generatedUtc || '') + '|' + selectedIds.join(',');
    if (v.vulnCriticalSummary && v.vulnCriticalSummary.key === key) { return v.vulnCriticalSummary; }
    if (v.vulnCriticalSummaryLoading === key) { return { loading: true }; }
    if (!C.api) { return { error: true }; }
    v.vulnCriticalSummaryLoading = key;
    var query = selectedIds.length ? '?tenantIds=' + encodeURIComponent(selectedIds.join(',')) : '';
    C.api('GET', 'vulns' + query).then(function (result) {
      if (v.vulnCriticalSummaryLoading !== key || v.dashRoot !== root) { return; }
      var customers = result && Array.isArray(result.customers) ? result.customers : [];
      v.vulnCriticalSummary = result && result.ok !== false && result.totals
        ? { key: key, value: result.totals.critical, known: result.totals.withData, total: result.totals.customers, stale: customers.some(function (customer) { return !!customer.stale; }) }
        : { key: key, error: true };
      v.vulnCriticalSummaryLoading = '';
      drawDashboard();
    }).catch(function () {
      if (v.vulnCriticalSummaryLoading !== key || v.dashRoot !== root) { return; }
      v.vulnCriticalSummary = { key: key, error: true };
      v.vulnCriticalSummaryLoading = '';
      drawDashboard();
    });
    return { loading: true };
  }

  function countAcrossRows(rows, field, isAvailable) {
    if (!rows.length) { return { value: null, known: 0, total: 0 }; }
    var known = rows.filter(function (row) {
      var value = row[field];
      return (isAvailable ? isAvailable(row) : true) && value !== null && value !== undefined && value !== '' && !isNaN(Number(value));
    });
    if (known.length !== rows.length) { return { value: null, known: known.length, total: rows.length }; }
    return { value: known.reduce(function (sum, row) { return sum + Number(row[field]); }, 0), known: known.length, total: rows.length };
  }

  function overviewMetricValues(rows, alertSummary, vulnSummary) {
    var alertsByTenant = {};
    (alertSummary && alertSummary.rows || []).forEach(function (row) { alertsByTenant[row.tenantId] = row; });
    var alertRows = rows.map(function (row) { return alertsByTenant[row.tenantId]; });
    var alertKnown = alertRows.filter(function (row) { return !!(row && row.available && row.criticalOpen !== null && row.criticalOpen !== undefined); });
    var azureRows = rows.filter(function (row) {
      return !/no.?subscriptions/i.test(String(row.azure || '')) && !/no.?subscriptions/i.test(String(row.azureStatus || ''));
    });
    var azureCritical = countAcrossRows(azureRows, 'azCritical', function (row) { return !!row.azHasBaseline; });
    if (rows.length && !azureRows.length) { azureCritical = { value: 0, known: 0, total: 0, notApplicable: true }; }
    var alerts = {
      value: alertKnown.length === rows.length && rows.length ? alertKnown.reduce(function (sum, row) { return sum + Number(row.criticalOpen); }, 0) : null,
      known: alertKnown.length,
      total: rows.length
    };
    return {
      selectedCustomers: { value: rows.length, known: rows.length, total: rows.length },
      criticalM365: countAcrossRows(rows, 'm365Critical', function (row) { return !!row.m365HasData; }),
      criticalAzureBaseline: azureCritical,
      criticalAlerts: alerts,
      criticalVulnerabilities: { value: vulnSummary && vulnSummary.value !== undefined ? vulnSummary.value : null, known: vulnSummary && Number(vulnSummary.known) || 0, total: vulnSummary && Number(vulnSummary.total) || rows.length }
    };
  }

  function isOverviewStale(rows) {
    return rows.some(function (row) { return !!(row.stale || row.refreshError || (C.isStaleRow && C.isStaleRow(row))); });
  }

  function overviewMetricSpec(id, values, rows, tids, alertSummary, vulnSummary) {
    if (!values[id]) { return null; }
    var state = values[id] || { value: null, known: 0, total: rows.length };
    var staleAlertData = id === 'criticalAlerts' && (alertSummary.rows || []).some(function (row) { return !!row.stale; });
    var staleVulnerabilityData = id === 'criticalVulnerabilities' && !!(vulnSummary && vulnSummary.stale);
    var stale = isOverviewStale(rows) || staleAlertData || staleVulnerabilityData;
    var caption = state.value === null
      ? ((id === 'criticalAlerts' && alertSummary && alertSummary.loading ? 'Loading alert data...' :
        id === 'criticalAlerts' && alertSummary && alertSummary.error ? 'Alert data unavailable' :
        id === 'criticalVulnerabilities' && vulnSummary && vulnSummary.loading ? 'Loading vulnerability data...' :
        id === 'criticalVulnerabilities' && vulnSummary && vulnSummary.error ? 'Vulnerability data unavailable' :
        state.total > state.known && state.known ? 'Not collected for all selected customers' : 'Not collected yet') + (stale ? ' · stale last good data' : ''))
      : (state.notApplicable ? 'No Azure subscriptions' : (stale ? 'Stale · last good data' : state.value ? 'Needs attention' : 'None'));
    var cls = state.value === null ? 'na' : (state.value > 0 ? 'bad' : 'ok');
    var go = function () {};
    if (id === 'selectedCustomers') {
      caption = tids ? 'Selected customers' : 'All customers';
      cls = 'info';
      go = function () { var t = $('#dash-cust-wrap'); if (t) { t.open = true; t.scrollIntoView({ behavior: 'smooth' }); } };
    } else if (id === 'criticalM365') {
      go = function () { setDashView({ section: 'm365', pillar: '', sub: '', severity: 'Critical', vulnSeverity: '' }); };
    } else if (id === 'criticalAzureBaseline') {
      go = function () {
        var f = azFilterState('baseline'); f.severities = ['Critical']; f.allFlags.severities = false; saveAzFilter(f, 'baseline');
        setDashView({ section: 'azure', azTab: 'baseline', sub: '', severity: 'Critical', vulnSeverity: '' });
      };
    } else if (id === 'criticalAlerts') {
      go = function () {
        var selectedNames = rows.map(function (row) { return row.name; });
        var allNames = C.customerRows().map(function (row) { return row.name; });
        var filters = { status: ['New', 'In progress'], severity: ['Critical'] };
        if (selectedNames.length && selectedNames.length < allNames.length) { filters.tenant = selectedNames; }
        var state0 = { f: filters, range: '30d', q: '', asset: '', incident: '' };
        C.S.ui.alertFilters = state0; C.saveUi({ alertFilters: state0 }); location.hash = '#alerts';
      };
    } else if (id === 'criticalVulnerabilities') {
      go = function () {
        var groups = groupExpandState(); groups['m365-vulns'] = true; C.saveUi({ dashGroups: groups });
        setDashView({ section: 'm365', pillar: '', sub: '', severity: '', vulnSeverity: 'Critical' });
      };
    }
    return {
      value: state.value,
      caption: caption,
      cls: cls,
      icon: id === 'selectedCustomers' ? 'user' : (id === 'criticalAlerts' ? 'bell' : (id === 'criticalVulnerabilities' ? 'shield' : 'alert')),
      go: go
    };
  }

  function renderOverviewMetricCard(card, spec) {
    var valueText = spec.value === null || spec.value === undefined ? 'n/a' : String(spec.value);
    var node = el('button', {
      type: 'button',
      class: 'ov-stat ' + spec.cls,
      title: card.description || card.title,
      'aria-label': card.title + ': ' + (valueText === 'n/a' ? spec.caption : valueText + '. ' + spec.caption)
    }, [
      svgIcon(spec.icon),
      el('span', { class: 'ov-stat-l', text: card.title }),
      el('span', { class: 'ov-stat-v', text: valueText }),
      el('span', { class: 'ov-stat-sub', text: spec.caption })
    ]);
    node.onclick = spec.go;
    return node;
  }

  /* ---------- 1. OVERVIEW PAGE ---------- */
  function renderOverview(root, r, rows, tids, L, catData, D) {
    root.classList.add('overview-layout');
    var allCust = C.withStatus(C.customerRows());
    var scopedCust = tids ? allCust.filter(function (c) { return tids.indexOf(c.tenantId) >= 0; }) : allCust;
    var connIssues = scopedCust.filter(function (c) { return c.statusKey === 'conn'; }).length;
    var cards = getSectionCards('Overview', r, L, catData);
    var alertSummary = loadCriticalAlertSummary(r, root);
    var vulnSummary = loadCriticalVulnerabilitySummary(r, tids, root);
    var metrics = overviewMetricValues(rows, alertSummary, vulnSummary);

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

    var headerCard = el('div', { class: 'card ov-header' }, [
      el('div', { class: 'ov-head-top' }, [
        el('div', {}, [
          el('div', { class: 'ov-title-row' }, [el('h1', { text: 'Security overview' }), connBadge]),
          renderFreshnessBar(r, rows, 'overview')
        ]),
        actions
      ])
    ]);
    root.appendChild(headerCard);

    var errBanner = renderSourceErrors(rows, 'overview');
    if (errBanner) { root.appendChild(errBanner); }

    var views = readOverviewViews();
    var select = el('select', { id: 'overview-view-select', 'aria-label': 'Saved Overview views' });
    select.appendChild(el('option', { value: '', text: 'Current layout' }));
    (views || []).forEach(function (v) { select.appendChild(el('option', { value: v.name, text: v.name })); });
    if (views && views.some(function (v) { return v.name === currentOverviewView; })) { select.value = currentOverviewView; }
    else { currentOverviewView = ''; }
    var status = el('span', { class: 'overview-view-status', role: 'status' });
    function updateViewStatus() {
      var saved = (views || []).filter(function (v) { return v.name === currentOverviewView; })[0];
      status.textContent = saved && JSON.stringify(saved.cards) !== JSON.stringify(overviewIds(r, L, catData)) ? 'Current layout has unsaved changes.' : '';
    }
    updateViewStatus();
    select.disabled = !views;
    function loadSelectedView() {
      var chosen = select.value, saved = (views || []).filter(function (v) { return v.name === chosen; })[0];
      if (!saved) { currentOverviewView = ''; updateViewStatus(); return; }
      if (JSON.stringify(saved.cards) !== JSON.stringify(overviewIds(r, L, catData)) &&
          !window.confirm('Load this saved view? The current card order and visibility will be replaced. Save it first if you want to keep it.')) {
        select.value = currentOverviewView; return;
      }
      var missing = applyOverviewCards(L, catData, saved.cards);
      currentOverviewView = chosen;
      drawDashboard();
      if (missing) { C.toast(missing + ' saved card(s) are no longer available and were not loaded.', true); }
      var next = document.getElementById('overview-view-select'); if (next) { next.focus(); }
    }
    select.onchange = loadSelectedView;
    var restoreButton = btn('Restore view', 'sm', loadSelectedView);
    var nameInput = el('input', { id: 'overview-view-name', type: 'text', maxlength: '60', placeholder: 'Name this view', 'aria-label': 'New view name' });
    var saveButton = btn('Save view', 'sm', function () {
      var name = nameInput.value.trim();
      var latestViews = readOverviewViews();
      if (!latestViews) { return; }
      if (!name) { C.toast('Enter a name for the view.', true); nameInput.focus(); return; }
      if (name.length > 60) { C.toast('View names must be 60 characters or fewer.', true); nameInput.focus(); return; }
      if (latestViews.some(function (v) { return v.name.toLowerCase() === name.toLowerCase(); })) { C.toast('A view with that name already exists. Choose a different name.', true); nameInput.focus(); return; }
      var nextViews = latestViews.concat([{ name: name, version: 2, cards: overviewIds(r, L, catData) }]);
      if (!saveOverviewViews(nextViews)) { return; }
      currentOverviewView = name; drawDashboard(); C.toast('Overview view saved in this browser.');
      var next = document.getElementById('overview-view-select'); if (next) { next.focus(); }
    });
    var resetButton = btn('Reset layout', 'sm', function () {
      if (!window.confirm('Reset Overview card order and visibility to the default? Saved views and other dashboard sections will be kept.')) { return; }
      var defaults = catData.list.filter(function (c) { return c.section === 'Overview' && c.defaultVisible; }).map(function (c) { return c.id; });
      if (defaults.indexOf('priorityActions') >= 0) { defaults.splice(defaults.indexOf('priorityActions'), 1); defaults.unshift('priorityActions'); }
      applyOverviewCards(L, catData, defaults); currentOverviewView = ''; drawDashboard();
      var next = document.getElementById('overview-reset'); if (next) { next.focus(); }
    });
    resetButton.id = 'overview-reset';
    var editButton = btn(overviewEditing ? 'Done editing' : 'Edit layout', 'sm primary', function () {
      overviewEditing = !overviewEditing;
      C.getView().dashRefreshPending = false;
      drawDashboard();
      var next = document.getElementById('overview-edit'); if (next) { next.focus(); }
    });
    editButton.id = 'overview-edit'; editButton.setAttribute('aria-pressed', String(overviewEditing));
    var viewsCard = el('section', { class: 'card overview-views', 'aria-label': 'Overview layout and saved views' }, [
      el('div', { class: 'overview-view-actions' }, [el('label', { for: 'overview-view-select', text: 'Dashboard view' }), select, restoreButton, nameInput, saveButton, resetButton, editButton, status]),
      el('p', { class: 'overview-view-note muted', text: 'Views save in this browser for this app address; they may not survive an app restart.' }),
      overviewEditing ? el('p', { class: 'overview-edit-hint', text: 'Drag cards to rearrange them, or use the move buttons. Save a named view to keep this arrangement.' }) : null,
      el('span', { class: 'sr-only overview-move-status', 'aria-live': 'polite' })
    ]);
    root.appendChild(viewsCard);
    var metricCards = cards.filter(function (card) { return card.kind !== 'posture' && card.kind !== 'priority'; });
    var statsRow = el('div', { class: 'ov-stats', 'aria-label': 'Security overview summary' });
    metricCards.forEach(function (card) {
      var spec = overviewMetricSpec(card.id, metrics, rows, tids, alertSummary, vulnSummary);
      var metricNode = spec ? renderOverviewMetricCard(card, spec) : renderMetricCard(card, r, rows, tids, null);
      attachDragReorder(metricNode, card.id, 'Overview');
      if (overviewEditing) { addOverviewMoveControls(metricNode, card); }
      statsRow.appendChild(metricNode);
    });
    root.appendChild(statsRow);

    if (!rows.length) {
      root.appendChild(note('No customers yet - add customers on the Customers page (GDAP partner sign-in or direct sign-in), or load the demo customers.'));
    }

    root.appendChild(el('div', { class: 'overview-section-heading' }, [
      el('div', {}, [
        el('h2', { text: 'Your overview' }),
        el('p', { class: 'muted', text: 'Priority items and posture across the selected customers' })
      ]),
      el('span', { class: 'muted', text: tids ? 'Selected customers' : 'All customers' })
    ]));

    var postureCards = cards.filter(function (card) { return card.kind === 'posture'; });
    if (postureCards.length) {
      var postureRow = el('div', { class: 'dcanvas overview-posture-row' });
      postureCards.forEach(function (card) {
        var posture = renderPostureCard(card, r, rows, false, tids);
        attachDragReorder(posture, card.id, 'Overview');
        if (overviewEditing) { addOverviewMoveControls(posture, card); }
        postureRow.appendChild(posture);
      });
      root.appendChild(postureRow);
      if (overviewEditing) { updateOverviewEditControls(postureRow); }
    }

    var priorityCard = cards.filter(function (card) { return card.kind === 'priority'; })[0];
    if (priorityCard) {
      var priorityNode = renderPriorityCard(priorityCard, r, rows, tids, metrics, alertSummary, vulnSummary);
      attachDragReorder(priorityNode, priorityCard.id, 'Overview');
      if (overviewEditing) { addOverviewMoveControls(priorityNode, priorityCard); }
      root.appendChild(priorityNode);
    }
    if (overviewEditing) { updateOverviewEditControls(statsRow); updateViewStatus(); }

    // Inline detail area (when clicking Critical/High/etc.)
    var det = el('div', { class: 'card detail' });
    C.getView().ddetail = det;
    root.appendChild(det);

    // Compact collapsible Customer posture matrix
    var custDet = el('details', { class: 'card ov-cust-det', id: 'dash-cust-wrap' });
    custDet.appendChild(el('summary', { text: 'Customers - highest risk first (' + rows.length + ')' }));
    var fmtPct = function (field) { return function (td, row) { var v = row[field]; if (v === null || v === undefined || v === '') { td.appendChild(el('span', { class: 'muted', text: 'n/a' })); } else { td.textContent = v + '%'; } }; };
    var fmtNum = function (field) { return function (td, row) { var v = row[field]; if (v === null || v === undefined || v === '') { td.appendChild(el('span', { class: 'muted', text: 'n/a' })); } else { td.textContent = String(v); } }; };
    var custCols = [
      { k: 'name', l: 'Customer' },
      { k: 'm365PostureScore', l: 'M365 Posture %', num: true, render: fmtPct('m365PostureScore') },
      { k: 'm365Score', l: 'ALSecuro M365 %', num: true, render: fmtPct('m365Score') },
      { k: 'secureScore', l: 'Microsoft Secure Score %', num: true, render: fmtPct('secureScore') },
      { k: 'azurePostureScore', l: 'Azure Posture %', num: true, render: fmtPct('azurePostureScore') },
      { k: 'mdcSecureScore', l: 'Cloud Secure Score %', num: true, render: fmtPct('mdcSecureScore') },
      { k: 'critical', l: 'Critical', num: true, render: fmtNum('critical') },
      { k: 'high', l: 'High', num: true, render: fmtNum('high') },
      { k: 'alertsHigh', l: 'High alerts', num: true, render: fmtNum('alertsHigh') },
      { k: 'ageMinutes', l: 'Updated', f: C.ageText },
      { k: 'tenantId', l: 'Report', render: C.reportCell }
    ];
    var ct = C.makeTable({ key: 'tenantId', columns: custCols, rows: rows, empty: 'No customers yet.' });
    C.getView().dcust = ct;
    custDet.appendChild(ct.el);
    root.appendChild(custDet);
  }

  /* ---------- 2. MICROSOFT 365 SECTION (Interactive 2x2 Pillars + Numbered Collapsible Groups) ---------- */
  function renderM365Section(root, r, rows, tids, L, catData, D, dv) {
    root.classList.add('m365-layout');
    var cfg = (r && r.dashboardConfig) || {};
    var pillars = (cfg.m365Pillars && cfg.m365Pillars.length) ? cfg.m365Pillars : M365_PILLARS_FALLBACK;
    var inScope = function (id) { return !tids || tids.indexOf(id) >= 0; };
    var allM365 = (r.allM365Findings || []).filter(function (f) { return inScope(f.tenantId); });
    var anyM365Data = rows.some(function (c) { return !!c.m365HasData; });
    var critN = countAcrossRows(rows, 'm365Critical', function (customer) { return !!customer.m365HasData; }).value;
    var highN = countAcrossRows(rows, 'm365High', function (customer) { return !!customer.m365HasData; }).value;
    var vulnSection = null;

    // Aggregate pillar & group finding stats + hasData flags from scoped customers
    var pStats = {}, gStats = {};
    pillars.forEach(function (p) {
      var pHas = rows.some(function (c) { return c.m365Pillars && c.m365Pillars[p.id] && c.m365Pillars[p.id].hasData; });
      pStats[p.id] = { total: 0, critical: 0, high: 0, medium: 0, low: 0, hasData: pHas };
      (p.groups || []).forEach(function (g) {
        var gHas = rows.some(function (c) { return c.m365Groups && c.m365Groups[g.id] && c.m365Groups[g.id].hasData; });
        gStats[g.id] = { total: 0, critical: 0, high: 0, medium: 0, low: 0, hasData: gHas };
      });
    });
    allM365.forEach(function (f) {
      var sv = esc(f.severity).toLowerCase();
      if (pStats[f.sub]) { pStats[f.sub].hasData = true; pStats[f.sub].total++; if (sv in pStats[f.sub]) { pStats[f.sub][sv]++; } }
      if (f.groupId && gStats[f.groupId]) { gStats[f.groupId].hasData = true; gStats[f.groupId].total++; if (sv in gStats[f.groupId]) { gStats[f.groupId][sv]++; } }
    });

    var selPillarId = normalizePillarId(dv.pillar || '');
    var selPillarObj = selPillarId ? (pillars.filter(function (x) { return x.id === selPillarId; })[0] || null) : null;

    // Header: always visible with Critical/High/Alerts (n/a when missing), M365 Posture Score card, freshness & errors
    var postureCard = renderPostureCard({ id: 'postureM365', title: 'Microsoft 365', domain: 'm365', size: 'medium' }, r, rows, true, tids);
    var header = el('div', { class: 'card sec-header' }, [
      el('div', { class: 'ov-head-top' }, [
        el('div', {}, [
          el('div', { class: 'ov-title-row' }, [el('h1', { text: 'Microsoft 365 Security' }), el('span', { class: 'badge', text: selPillarObj ? selPillarObj.title : 'All pillars' })]),
          renderFreshnessBar(r, rows, 'm365')
        ]),
        el('div', { class: 'toolbar' }, [
          makeCompactCustPicker(r, D, drawDashboard),
          btn('+ Add card', 'sm primary', function () { openCardCatalogue('M365', r, rows); }),
          btn('Customize', 'sm', function () { openCardCatalogue('M365', r, rows); })
        ])
      ]),
      el('div', { class: 'sec-head-grid' }, [
        el('div', { class: 'ov-stats' }, [
          makeStatBtn('Critical findings', critN, critN ? 'bad' : 'ok', function () { showM365FindingsTable(findingsHost, allM365.filter(function (x) { return esc(x.severity).toLowerCase() === 'critical'; }), 'Critical Microsoft 365 findings'); }, 'Not assessed yet', 'alert'),
          makeStatBtn('High findings', highN, highN ? 'warn' : 'ok', function () { showM365FindingsTable(findingsHost, allM365.filter(function (x) { return esc(x.severity).toLowerCase() === 'high'; }), 'High Microsoft 365 findings'); }, 'Not assessed yet', 'shield')
        ]),
        postureCard
      ])
    ]);
    root.appendChild(header);

    var errBanner = renderSourceErrors(rows, 'm365');
    if (errBanner) { root.appendChild(errBanner); }

    // Security pillars 2x2 interactive selector (always at top of M365 page)
    var pilHead = el('div', { class: 'sec-bar-row' }, [
      el('h2', { class: 'sec-subh', style: 'margin:0', text: 'Security pillars' }),
      selPillarObj
        ? btn('All pillars ×', 'sm', function () { setDashView({ section: 'm365', pillar: '', sub: '' }); })
        : el('span', { class: 'muted', text: 'Click a pillar to filter below (click again to show all)' })
    ]);
    root.appendChild(pilHead);

    var grid = el('div', { class: 'pillar-grid', role: 'group', 'aria-label': 'Microsoft 365 security pillars' });
    pillars.forEach(function (p) {
      var st = pStats[p.id] || { total: 0, critical: 0, high: 0, medium: 0, low: 0, hasData: false };
      var hasD = st.hasData || anyM365Data;
      var needsAttn = hasD && (st.critical > 0 || st.high > 0);
      var badgeText = !hasD ? 'No data' : (needsAttn ? 'Needs attention' : (st.total > 0 ? 'Review' : 'Good'));
      var badgeCls = !hasD ? '' : (needsAttn ? 'b-bad' : (st.total > 0 ? 'b-warn' : 'b-ok'));
      var isSel = selPillarObj && selPillarObj.id === p.id;
      var pCard = el('div', {
        class: 'card pillar-card' + (isSel ? ' selected' : '') + (!hasD ? ' na' : ''),
        tabindex: '0', role: 'button', 'aria-pressed': isSel ? 'true' : 'false', 'data-pillar': p.id
      }, [
        el('div', { class: 'pillar-top' }, [
          el('div', { class: 'pillar-name' }, [svgIcon(p.icon || 'shield'), el('h3', { text: p.title })]),
          el('span', { class: 'badge ' + badgeCls, text: badgeText })
        ]),
        el('div', { class: 'pillar-count-row' }, [
          el('span', { class: 'pillar-num ' + (!hasD ? 'na' : (needsAttn ? 'bad' : st.total ? 'warn' : 'ok')), text: hasD ? String(st.total) : 'n/a' }),
          el('span', { class: 'pillar-lbl', text: 'Security findings' })
        ]),
        el('p', { class: 'muted pillar-desc', text: p.description || '' }),
        el('div', { class: 'pillar-foot' }, [
          el('span', { class: 'muted', text: hasD ? (st.critical + ' critical · ' + st.high + ' high · ' + (st.medium + st.low) + ' med/low') : 'Not assessed yet' }),
          el('span', { class: 'pillar-go', text: isSel ? 'Selected (click to clear)' : 'Filter pillar →' })
        ])
      ]);
      var go = function () { setDashView({ section: 'm365', pillar: isSel ? '' : p.id, sub: '' }); };
      pCard.onclick = go;
      pCard.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
      grid.appendChild(pCard);
    });
    root.appendChild(grid);

    // Sub-category groups section (selected pillar OR all pillars sequentially, collapsible + Expand/Collapse all)
    var gExp = groupExpandState();
    var allDetailsEls = [];
    var findingsHost = el('div', { class: 'm365-findings-host' });

    function buildGroupDetails(pillarObj, g, pFindings) {
      var st = gStats[g.id] || { total: 0, critical: 0, high: 0, medium: 0, low: 0, hasData: false };
      var hasD = st.hasData || (pStats[pillarObj.id] && pStats[pillarObj.id].hasData) || anyM365Data;
      var hasUrgent = hasD && (st.critical > 0 || st.high > 0);
      var isOpen = (g.id in gExp) ? !!gExp[g.id] : hasUrgent;
      var badgeCls = !hasD ? '' : (hasUrgent ? 'b-bad' : (st.total > 0 ? 'b-warn' : 'b-ok'));
      var badgeTxt = !hasD ? 'n/a' : (st.total === 0 ? 'Good' : (st.total + ' finding' + (st.total === 1 ? '' : 's')));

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
      var viewLink = el('button', { type: 'button', class: 'link-btn', text: 'View all ' + g.title + ' checks (' + (hasD ? gFindings.length : 'n/a') + ') →' });
      viewLink.onclick = function () {
        showM365FindingsTable(findingsHost, gFindings, pillarObj.title + ' / ' + g.title + ' findings');
      };
      body.appendChild(el('div', { class: 'm365-grp-foot' }, [viewLink]));
      detEl.appendChild(body);
      allDetailsEls.push({ el: detEl, key: g.id });
      return detEl;
    }

    var ctrlRow = el('div', { class: 'sec-bar-row' }, [
      el('h2', { class: 'sec-subh', style: 'margin:0', text: selPillarObj ? (selPillarObj.title + ' Security checks') : 'All security pillars & checks' }),
      el('div', { class: 'toolbar' }, [
        selPillarObj ? btn('All pillars', 'sm', function () { setDashView({ section: 'm365', pillar: '', sub: '' }); }) : null,
        btn('Expand all', 'sm', function () {
          allDetailsEls.forEach(function (item) { item.el.open = true; var s = item.el.querySelector('summary'); if (s) { s.setAttribute('aria-expanded', 'true'); } gExp[item.key] = true; });
          C.saveUi({ dashGroups: gExp });
        }),
        btn('Collapse all', 'sm', function () {
          allDetailsEls.forEach(function (item) { item.el.open = false; var s = item.el.querySelector('summary'); if (s) { s.setAttribute('aria-expanded', 'false'); } gExp[item.key] = false; });
          C.saveUi({ dashGroups: gExp });
        })
      ])
    ]);
    root.appendChild(ctrlRow);

    var grpContainer = el('div', { class: 'm365-groups' });
    if (selPillarObj) {
      var pFindings = allM365.filter(function (f) { return f.sub === selPillarObj.id; });
      (selPillarObj.groups || []).forEach(function (g) {
        grpContainer.appendChild(buildGroupDetails(selPillarObj, g, pFindings));
      });
      root.appendChild(grpContainer);
      root.appendChild(findingsHost);
      showM365FindingsTable(findingsHost, pFindings, 'All ' + selPillarObj.title + ' findings', true);
    } else {
      pillars.forEach(function (p) {
        var st = pStats[p.id] || { total: 0, critical: 0, high: 0, medium: 0, low: 0, hasData: false };
        var hasD = st.hasData || anyM365Data;
        var hasUrgent = hasD && (st.critical > 0 || st.high > 0);
        var pKey = 'pillar:' + p.id;
        var isOpen = (pKey in gExp) ? !!gExp[pKey] : hasUrgent;
        var badgeCls = !hasD ? '' : (hasUrgent ? 'b-bad' : (st.total > 0 ? 'b-warn' : 'b-ok'));
        var badgeTxt = !hasD ? 'n/a' : (st.total === 0 ? 'Good' : (st.total + ' finding' + (st.total === 1 ? '' : 's')));

        var pSec = el('details', { class: 'card m365-psec', 'data-pid': p.id });
        pSec.open = isOpen;
        var pSum = el('summary', { class: 'm365-psec-sum', 'aria-expanded': isOpen ? 'true' : 'false' }, [
          svgIcon(p.icon || 'shield'),
          el('span', { class: 'm365-grp-title', text: p.title + ' Security' }),
          el('span', { class: 'muted', style: 'font-size:12.5px', text: hasD ? (st.critical + ' critical · ' + st.high + ' high') : 'Not assessed yet' }),
          el('span', { class: 'badge ' + badgeCls, text: badgeTxt })
        ]);
        pSec.appendChild(pSum);
        pSec.addEventListener('toggle', function () {
          pSum.setAttribute('aria-expanded', pSec.open ? 'true' : 'false');
          gExp[pKey] = pSec.open;
          C.saveUi({ dashGroups: gExp });
        });
        var pBody = el('div', { class: 'm365-psec-body' });
        var pfList = allM365.filter(function (f) { return f.sub === p.id; });
        (p.groups || []).forEach(function (g) {
          pBody.appendChild(buildGroupDetails(p, g, pfList));
        });
        pSec.appendChild(pBody);
        grpContainer.appendChild(pSec);
        allDetailsEls.push({ el: pSec, key: pKey });
      });
      root.appendChild(grpContainer);
      root.appendChild(findingsHost);
    }
    if (dv.severity === 'Critical') {
      showM365FindingsTable(findingsHost, allM365.filter(function (x) { return esc(x.severity).toLowerCase() === 'critical'; }), 'Critical Microsoft 365 findings', true);
    }

    // Vulnerabilities (moved here from its own menu page)
    var vGe = groupExpandState(), vOpen = !!dv.vulnSeverity || !!vGe['m365-vulns'], vMounted = false;
    vulnSection = el('details', { class: 'card m365-vulns', id: 'm365-vulns' });
    vulnSection.open = vOpen;
    var vSum = el('summary', { class: 'm365-psec-sum' }, [
      el('strong', { text: 'Vulnerabilities' }),
      el('span', { class: 'muted', style: 'margin-left:10px;font-size:12.5px', text: 'Defender Vulnerability Management data' })
    ]);
    var vBody = el('div', { class: 'm365-psec-body' });
    vulnSection.appendChild(vSum); vulnSection.appendChild(vBody);
    function mountVulns() { if (vMounted || !C.mountVulns) { return; } vMounted = true; C.mountVulns(vBody, { tenantIds: tids || [], severity: dv.vulnSeverity || '' }); }
    vulnSection.addEventListener('toggle', function () { var g = groupExpandState(); g['m365-vulns'] = vulnSection.open; C.saveUi({ dashGroups: g }); if (vulnSection.open) { mountVulns(); } });
    root.appendChild(vulnSection);
    if (vOpen) { mountVulns(); }

    // Any user-added M365 section cards
    var extraM365 = getSectionCards('M365', r, L, catData);
    if (extraM365.length) {
      root.appendChild(el('h2', { class: 'sec-subh', text: 'Pinned Microsoft 365 cards' }));
      var ec = el('div', { class: 'dcanvas' });
      extraM365.forEach(function (c) { ec.appendChild(renderMetricCard(c, r, rows, tids, 'M365')); });
      root.appendChild(ec);
    }

    var det = el('div', { class: 'card detail' }); C.getView().ddetail = det; root.appendChild(det);
  }

  function makeStatBtn(label, val, cls, onClick, reason, icon) {
    var isNa = val === null || val === undefined;
    var b = el('button', { type: 'button', class: 'ov-stat ' + (isNa ? 'na' : (cls || '')), title: isNa ? (reason || 'Not assessed yet') : label }, [
      icon ? svgIcon(icon) : null,
      el('span', { class: 'ov-stat-v', text: isNa ? 'n/a' : String(val) }),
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
    root.classList.add('azure-layout');
    var inScope = function (id) { return !tids || tids.indexOf(id) >= 0; };
    var tab = dv.azTab === 'mdcrecs' ? 'mdcrecs' : 'baseline';
    var baseAll = (r.azureFindings || []).filter(function (x) { return inScope(x.tenantId); });
    var mdcAll = (r.mdcRecs || []).filter(function (x) { return inScope(x.tenantId); });
    var mdcAlertsCount = computeSum(rows, 'mdcAlerts');
    var anyBaseline = rows.some(function (c) { return !!c.azHasBaseline; });
    var anyMdc = rows.some(function (c) { return !!c.azHasMdc; });
    var anyMdcSubCollected = rows.some(function (c) { return !!c.azMdcSubCollected; });
    var azMappings = (r && r.azureMappings) || {};
    var DEFAULT_AZ_TABS = {
      baseline: {
        id: 'baseline', label: 'ALSO Azure baseline findings',
        showMdcStrip: false, showMdcSeverityBar: false, showCategoryChips: true, showSeverityChips: true, showCategoryMatrix: true,
        filters: ['category', 'severity', 'subscription', 'resourceType', 'recId', 'q'],
        severityLabel: 'Severity', idPlaceholder: 'Control ID (e.g. NET-01)...', searchPlaceholder: 'Search findings, resource, state...',
        columns: [
          { key: 'severity', label: 'Severity', type: 'badge' }, { key: 'title', label: 'Finding' }, { key: 'category', label: 'Category' },
          { key: 'subscription', label: 'Subscription' }, { key: 'resource', label: 'Resource' }, { key: 'resourceType', label: 'Resource type' },
          { key: 'current', label: 'Current state' }, { key: 'expected', label: 'Recommendation' }
        ]
      },
      mdcrecs: {
        id: 'mdcrecs', label: 'Microsoft Defender for Cloud recommendations',
        showMdcStrip: true, showMdcSeverityBar: true, showCategoryChips: false, showSeverityChips: true, showCategoryMatrix: false,
        filters: ['severity', 'subscription', 'resourceType', 'status', 'recId', 'q'],
        severityLabel: 'Risk level', idPlaceholder: 'Recommendation / CVE ID...', searchPlaceholder: 'Search by title / resource...',
        columns: [
          { key: 'severity', label: 'Risk level', type: 'badge' }, { key: 'title', label: 'Title', type: 'mdcTitle' }, { key: 'mdcType', label: 'Type', type: 'badge' },
          { key: 'resource', label: 'Resource' }, { key: 'resourceType', label: 'Resource type' }, { key: 'subscription', label: 'Subscription' },
          { key: 'status', label: 'Status', type: 'badge' }, { key: 'recommendationId', label: 'Recommendation ID', type: 'code' }
        ]
      }
    };
    function getTabCfg(tKey) {
      var k = tKey === 'mdcrecs' ? 'mdcrecs' : 'baseline';
      return (azMappings.azureTabs && azMappings.azureTabs[k]) || DEFAULT_AZ_TABS[k];
    }
    var mdcTabDefs = (azMappings.mdcTabs && azMappings.mdcTabs.length) ? azMappings.mdcTabs : [
      { id: 'All', label: 'All', emptyNoMdc: 'Not available for this customer: Microsoft Defender for Cloud is not enabled or has no data yet.', emptyNone: 'No Defender for Cloud recommendations match the current filters.' },
      { id: 'Misconfigurations', label: 'Misconfigurations', emptyNoData: 'No Defender for Cloud misconfiguration recommendations were reported for the selected customer(s).' },
      { id: 'Vulnerabilities', label: 'Vulnerabilities', emptyNotCollected: 'Not collected yet: run a fresh Azure baseline assessment to collect Defender for Cloud vulnerability sub-assessments.', emptyNoData: 'Not available for this customer: vulnerability assessment is not enabled or no vulnerability findings were received yet.' },
      { id: 'Secrets', label: 'Secrets', emptyNotCollected: 'Not collected yet: run a fresh Azure baseline assessment to collect Defender for Cloud secret scanning findings.', emptyNoData: 'Not available for this customer: secret scanning is not enabled or no secret findings were received yet.' }
    ];

    // Sub-category evaluation stats (so areas with 0 resources show N/A in baseline summary)
    var subEval = {};
    AZ_CATS.forEach(function (c) { subEval[c] = 0; });
    rows.forEach(function (c) {
      var ss = c.azSubStats || {};
      Object.keys(ss).forEach(function (k) { subEval[k] = (subEval[k] || 0) + Number((ss[k] && ss[k].evaluated) || 0); });
    });

    // Keep the summary scoped to the currently selected Azure data source.
    var mdcUnhealthyAll = mdcAll.filter(function (x) { return esc(x.rawStatus || x.status).toLowerCase() === 'unhealthy'; });
    var critTotal = tab === 'mdcrecs'
      ? (anyMdc ? mdcUnhealthyAll.filter(function (x) { return esc(x.severity).toLowerCase() === 'critical'; }).length : null)
      : countAcrossRows(rows, 'azCritical', function (customer) { return !!customer.azHasBaseline; }).value;
    var highTotal = tab === 'mdcrecs'
      ? (anyMdc ? mdcUnhealthyAll.filter(function (x) { return esc(x.severity).toLowerCase() === 'high'; }).length : null)
      : countAcrossRows(rows, 'azureHigh', function (customer) { return !!customer.azHasBaseline; }).value;

    // Header card with Azure posture score + info popover + Critical/High + Defender for Cloud Alerts link
    var postureCard = renderPostureCard({ id: 'postureAzure', title: 'Azure', domain: 'azure', size: 'medium' }, r, rows, true, tids);
    var mdcAlertLink = el('button', { type: 'button', class: 'ov-stat ' + (!anyMdc ? 'na' : (mdcAlertsCount ? 'bad' : 'ok')), title: anyMdc ? 'Open Defender for Cloud alerts' : 'Defender for Cloud not enabled or not assessed yet' }, [
      svgIcon('bell'),
      el('span', { class: 'ov-stat-v', text: anyMdc ? String(mdcAlertsCount || 0) : 'n/a' }),
      el('span', { class: 'ov-stat-l', text: 'Defender for Cloud Alerts →' })
    ]);
    mdcAlertLink.onclick = function () { openSecurityAlerts('Microsoft Defender for Cloud'); };

    var header = el('div', { class: 'card sec-header' }, [
      el('div', { class: 'ov-head-top' }, [
        el('div', {}, [
          el('div', { class: 'ov-title-row' }, [el('h1', { text: 'Azure Security' }), el('span', { class: 'badge', text: 'Baseline & Defender for Cloud' })]),
          renderFreshnessBar(r, rows, 'azure')
        ]),
        el('div', { class: 'toolbar' }, [
          makeCompactCustPicker(r, D, drawDashboard),
          btn('+ Add card', 'sm primary', function () { openCardCatalogue('Azure', r, rows); }),
          btn('Customize', 'sm', function () { openCardCatalogue('Azure', r, rows); })
        ])
      ]),
      el('div', { class: 'sec-head-grid' }, [
        el('div', { class: 'ov-stats' }, [
          makeStatBtn(tab === 'mdcrecs' ? 'Critical Defender for Cloud recommendations' : 'Critical ALSO Azure baseline findings', critTotal, critTotal === null ? '' : (critTotal ? 'bad' : 'ok'), function () { var f = azFilterState(tab); f.severities = ['Critical']; f.allFlags.severities = false; saveAzFilter(f, tab); drawAzureBody(); }, 'No Azure assessment data yet', 'alert'),
          makeStatBtn(tab === 'mdcrecs' ? 'High Defender for Cloud recommendations' : 'High ALSO Azure baseline findings', highTotal, highTotal === null ? '' : (highTotal ? 'warn' : 'ok'), function () { var f = azFilterState(tab); f.severities = ['High']; f.allFlags.severities = false; saveAzFilter(f, tab); drawAzureBody(); }, 'No Azure assessment data yet', 'shield'),
          mdcAlertLink
        ]),
        postureCard
      ])
    ]);
    root.appendChild(header);

    var azErrBanner = renderSourceErrors(rows, 'azure');
    if (azErrBanner) { root.appendChild(azErrBanner); }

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

    function syncAzUrlAndState(F, pushHistory) {
      saveAzFilter(F, tab);
      var tCfg = getTabCfg(tab);
      var singleCat = (tCfg.showCategoryChips && !F.allFlags.categories && F.categories && F.categories.length === 1) ? F.categories[0] : '';
      dv.sub = tab === 'mdcrecs' ? '' : singleCat;
      dv.azTab = tab;
      dv.mdcClass = tab === 'mdcrecs' ? (F.mdcClass || 'All') : (dv.mdcClass || 'All');
      C.S.ui.dashView = dv;
      var D0 = C.S.ui.dashFilter || { cat: 'Azure', sub: '', customers: [] };
      D0.cat = 'Azure'; D0.sub = tab === 'mdcrecs' ? '' : singleCat;
      C.S.ui.dashFilter = D0;
      C.saveUi({ dashView: dv, dashFilter: D0 });
      var targetHash = buildDashHash(dv);
      if (location.hash !== targetHash) {
        if (pushHistory) {
          location.hash = targetHash;
          return true;
        }
        try { history.replaceState(null, '', targetHash); } catch (e) { }
      }
      if (C.setAlertTitle) { C.S.pageTitle = pageTitle() + ' - ALSecuro'; C.setAlertTitle(); }
      syncNavActive();
      return false;
    }

    function renderSegTabs() {
      segWrap.textContent = '';
      var t1 = el('button', { type: 'button', role: 'tab', 'aria-selected': tab === 'baseline' ? 'true' : 'false', class: 'ptab' + (tab === 'baseline' ? ' on' : '') }, [
        document.createTextNode((getTabCfg('baseline').label || 'ALSO Azure baseline findings') + ' '),
        el('span', { class: 'tcnt', text: anyBaseline ? String(baseAll.length) : 'n/a' })
      ]);
      t1.onclick = function () { tab = 'baseline'; pageState.page = 0; pageState.sort = 'severity'; pageState.dir = 1; var F = azFilterState('baseline'); if (!syncAzUrlAndState(F, true)) { renderSegTabs(); drawAzureBody(); } };
      var t2 = el('button', { type: 'button', role: 'tab', 'aria-selected': tab === 'mdcrecs' ? 'true' : 'false', class: 'ptab' + (tab === 'mdcrecs' ? ' on' : '') }, [
        document.createTextNode((getTabCfg('mdcrecs').label || 'Microsoft Defender for Cloud recommendations') + ' '),
        el('span', { class: 'tcnt', text: anyMdc ? String(mdcAll.length) : 'n/a' })
      ]);
      t2.onclick = function () { tab = 'mdcrecs'; pageState.page = 0; pageState.sort = 'severity'; pageState.dir = 1; var F = azFilterState('mdcrecs'); if (!syncAzUrlAndState(F, true)) { renderSegTabs(); drawAzureBody(); } };
      segWrap.appendChild(t1); segWrap.appendChild(t2);
    }

    function buildUniverse(list, tCfg) {
      var u = { category: tCfg.showCategoryChips ? AZ_CATS.slice() : [], severity: [], subscription: [], resourceType: [], status: [] };
      var seen = { severity: {}, subscription: {}, resourceType: {}, status: {} };
      list.forEach(function (x) {
        ['severity', 'subscription', 'resourceType', 'status'].forEach(function (k) {
          var v = esc(x[k]); if (v && !seen[k][v]) { seen[k][v] = 1; u[k].push(v); }
        });
      });
      return u;
    }

    function isFacetFiltering(F, prop, univKey, universe) {
      var arr = F[prop] || [];
      if (!arr.length || (F.allFlags && F.allFlags[prop])) { return false; }
      var u = universe && universe[univKey];
      if (u && u.length > 0 && u.every(function (v) { return arr.indexOf(v) >= 0; })) { return false; }
      return true;
    }

    function applyAzFilters(list, F, skipKey, universe, tCfg) {
      var flts = (tCfg && tCfg.filters) || [];
      var hasF = function (k) { return flts.indexOf(k) >= 0; };
      var useMdcClass = !!(tCfg && tCfg.showMdcStrip && skipKey !== 'mdcClass' && F.mdcClass && F.mdcClass !== 'All');
      var useCat = hasF('category') && (skipKey !== 'category') && isFacetFiltering(F, 'categories', 'category', universe);
      var useSev = hasF('severity') && (skipKey !== 'severity') && isFacetFiltering(F, 'severities', 'severity', universe);
      var useSub = hasF('subscription') && (skipKey !== 'subscription') && isFacetFiltering(F, 'subscriptions', 'subscription', universe);
      var useRt  = hasF('resourceType') && (skipKey !== 'resourceType') && isFacetFiltering(F, 'resourceTypes', 'resourceType', universe);
      var useSt  = hasF('status') && (skipKey !== 'status') && isFacetFiltering(F, 'statuses', 'status', universe);
      var sevLow = useSev ? F.severities.map(function (s) { return s.toLowerCase(); }) : null;
      var stLow  = useSt ? F.statuses.map(function (s) { return s.toLowerCase(); }) : null;
      return list.filter(function (x) {
        if (useMdcClass && esc(x.mdcClass || 'Misconfigurations') !== F.mdcClass) { return false; }
        if (useCat && F.categories.indexOf(x.category) < 0) { return false; }
        if (useSev && sevLow.indexOf(esc(x.severity).toLowerCase()) < 0) { return false; }
        if (useSub && F.subscriptions.indexOf(x.subscription) < 0) { return false; }
        if (useRt && F.resourceTypes.indexOf(x.resourceType) < 0) { return false; }
        if (useSt && stLow.indexOf(esc(x.status).toLowerCase()) < 0) { return false; }
        if (F.recId) {
          var rq = F.recId.toLowerCase();
          var idStr = esc(x.recommendationId || x.controlId);
          var cves = Array.isArray(x.cveIds) ? x.cveIds.join(' ') : esc(x.cveIds);
          if ((idStr + ' ' + esc(x.title) + ' ' + cves).toLowerCase().indexOf(rq) < 0) { return false; }
        }
        if (F.q) {
          var qq = F.q.toLowerCase();
          var idStr2 = esc(x.recommendationId || x.controlId);
          var cves2 = Array.isArray(x.cveIds) ? x.cveIds.join(' ') : esc(x.cveIds);
          var catPart = hasF('category') ? esc(x.category) : '';
          var hay = (esc(x.tenant) + ' ' + esc(x.severity) + ' ' + esc(x.title) + ' ' + idStr2 + ' ' + catPart + ' ' + esc(x.mdcType) + ' ' + esc(x.mdcClass) + ' ' + esc(x.status) + ' ' + esc(x.subscription) + ' ' + esc(x.resource) + ' ' + esc(x.resourceType) + ' ' + esc(x.resourceId) + ' ' + esc(x.current) + ' ' + esc(x.expected) + ' ' + esc(x.product) + ' ' + cves2 + ' ' + esc(x.secretType) + ' ' + esc(x.secretLocation)).toLowerCase();
          if (hay.indexOf(qq) < 0) { return false; }
        }
        return true;
      });
    }

    function downloadExport(fmt, F, universe, tCfg) {
      var flts = (tCfg && tCfg.filters) || [];
      var activeArr = function (prop, uKey) { return (flts.indexOf(uKey) >= 0 && isFacetFiltering(F, prop, uKey, universe)) ? F[prop] : []; };
      var payload = {
        format: fmt,
        source: tab === 'mdcrecs' ? 'mdcrec' : 'baseline',
        filters: {
          tenants: tids || [],
          categories: activeArr('categories', 'category'),
          severities: activeArr('severities', 'severity'),
          subscriptions: activeArr('subscriptions', 'subscription'),
          resourceTypes: activeArr('resourceTypes', 'resourceType'),
          mdcClasses: (tCfg.showMdcStrip && F.mdcClass && F.mdcClass !== 'All') ? [F.mdcClass] : [],
          statuses: activeArr('statuses', 'status'),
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
      var openFacetSt = C.captureFacetOpen ? C.captureFacetOpen(bodyHost) : null;
      bodyHost.textContent = '';
      var tCfg = getTabCfg(tab);
      var flts = tCfg.filters || [];
      var hasF = function (k) { return flts.indexOf(k) >= 0; };
      var srcRows = tab === 'mdcrecs' ? mdcAll : baseAll;
      var hasSource = tab === 'mdcrecs' ? anyMdc : anyBaseline;
      var F = azFilterState(tab);
      var universe = buildUniverse(srcRows, tCfg);

      // Synchronized slices driven by config-defined tab filters
      var baseForMdcStrip = tCfg.showMdcStrip ? applyAzFilters(srcRows, F, 'mdcClass', universe, tCfg) : srcRows;
      var baseForCats = tCfg.showCategoryChips ? applyAzFilters(srcRows, F, 'category', universe, tCfg) : srcRows;
      var baseForSev = applyAzFilters(srcRows, F, 'severity', universe, tCfg);
      var baseForMat = tCfg.showCategoryMatrix ? applyAzFilters(srcRows, Object.assign({}, F, { categories: [], severities: [], allFlags: Object.assign({}, F.allFlags, { categories: false, severities: false }) }), null, universe, tCfg) : [];

      // 0. MDC secondary tab strip (All / Misconfigurations / Vulnerabilities / Secrets) + portal severity summary bar (MDC tab only)
      var curMdcTabDef = mdcTabDefs.filter(function (t) { return t.id === (F.mdcClass || 'All'); })[0] || mdcTabDefs[0];
      if (tCfg.showMdcStrip) {
        var mdcCounts = { All: baseForMdcStrip.length, Misconfigurations: 0, Vulnerabilities: 0, Secrets: 0 };
        var mdcRawCounts = { All: srcRows.length, Misconfigurations: 0, Vulnerabilities: 0, Secrets: 0 };
        baseForMdcStrip.forEach(function (x) {
          var k = esc(x.mdcClass || 'Misconfigurations');
          if (k in mdcCounts) { mdcCounts[k]++; }
        });
        srcRows.forEach(function (x) {
          var k = esc(x.mdcClass || 'Misconfigurations');
          if (k in mdcRawCounts) { mdcRawCounts[k]++; }
        });

        var mdcStrip = el('div', { class: 'ptabs mdc-subtabs', role: 'tablist', 'aria-label': 'Defender for Cloud categories' });
        mdcTabDefs.forEach(function (td) {
          var on = (F.mdcClass || 'All') === td.id;
          var cnt = mdcCounts[td.id] || 0;
          var btnTab = el('button', {
            type: 'button', role: 'tab', 'aria-selected': on ? 'true' : 'false',
            class: 'ptab' + (on ? ' on' : '') + (!hasSource || (cnt === 0 && td.id !== 'All') ? ' mdc-empty-tab' : ''),
            'data-mdctab': td.id
          }, [
            document.createTextNode(td.label + ' '),
            el('span', { class: 'tcnt', text: hasSource ? String(cnt) : '0' })
          ]);
          btnTab.onclick = function () {
            F.mdcClass = td.id;
            pageState.page = 0;
            if (!syncAzUrlAndState(F, true)) { drawAzureBody(); }
          };
          mdcStrip.appendChild(btnTab);
        });
        bodyHost.appendChild(mdcStrip);

        // Portal-style Critical count + High/Medium/Low severity summary bar for active MDC strip
        if (tCfg.showMdcSeverityBar && hasSource) {
          var sCrit = 0, sHigh = 0, sMed = 0, sLow = 0;
          baseForSev.forEach(function (x) {
            var sv = esc(x.severity).toLowerCase();
            if (sv === 'critical') { sCrit++; }
            else if (sv === 'high') { sHigh++; }
            else if (sv === 'medium') { sMed++; }
            else if (sv === 'low') { sLow++; }
          });
          var barTot = Math.max(1, sHigh + sMed + sLow);
          var sevBarVisual = el('div', { class: 'mdc-sev-bar', 'aria-hidden': 'true' }, [
            sHigh ? el('span', { class: 'mdc-sb-high', style: 'width:' + Math.round(100 * sHigh / barTot) + '%' }) : null,
            sMed ? el('span', { class: 'mdc-sb-med', style: 'width:' + Math.round(100 * sMed / barTot) + '%' }) : null,
            sLow ? el('span', { class: 'mdc-sb-low', style: 'width:' + Math.round(100 * sLow / barTot) + '%' }) : null
          ]);
          var critBox = el('button', { type: 'button', class: 'mdc-crit-box' + (sCrit ? ' has-crit' : ''), title: 'Click to filter Critical risk level' }, [
            el('span', { class: 'mdc-crit-lbl', text: 'Critical' }),
            el('strong', { class: 'mdc-crit-val', text: String(sCrit) })
          ]);
          critBox.onclick = function () { F.severities = (F.severities.length === 1 && F.severities[0] === 'Critical') ? [] : ['Critical']; F.allFlags.severities = false; pageState.page = 0; saveAzFilter(F, tab); drawAzureBody(); };
          var sevSummaryCard = el('div', { class: 'card mdc-sev-summary' }, [
            critBox,
            el('div', { class: 'mdc-sev-right' }, [
              el('div', { class: 'mdc-sev-counts' }, [
                el('span', { class: 'mdc-sc-item' }, [el('span', { class: 'mdc-dot high' }), el('b', { text: String(sHigh) }), document.createTextNode(' High')]),
                el('span', { class: 'mdc-sc-item' }, [el('span', { class: 'mdc-dot med' }), el('b', { text: String(sMed) }), document.createTextNode(' Medium')]),
                el('span', { class: 'mdc-sc-item' }, [el('span', { class: 'mdc-dot low' }), el('b', { text: String(sLow) }), document.createTextNode(' Low')])
              ]),
              sevBarVisual
            ])
          ]);
          bodyHost.appendChild(sevSummaryCard);
        }

        // Honest explanation when MDC is disabled OR active secondary tab has zero collected/available findings
        var activeTabRaw = mdcRawCounts[F.mdcClass || 'All'] || 0;
        if (!hasSource) {
          bodyHost.appendChild(note(curMdcTabDef.emptyNoMdc || 'Not available for this customer: Microsoft Defender for Cloud is not enabled or has no data yet.', 'warn'));
        } else if (activeTabRaw === 0 && F.mdcClass && F.mdcClass !== 'All') {
          var expMsg = (!anyMdcSubCollected && (F.mdcClass === 'Vulnerabilities' || F.mdcClass === 'Secrets'))
            ? (curMdcTabDef.emptyNotCollected || ('Not collected yet for ' + F.mdcClass + '.'))
            : (curMdcTabDef.emptyNoData || ('Not available for this customer: no ' + F.mdcClass.toLowerCase() + ' data received yet.'));
          bodyHost.appendChild(note(expMsg, ''));
        }
      }

      // 1. ALSecuro category bar (baseline tab only; omitted on MDC tab per config)
      var catFiltering = hasF('category') && isFacetFiltering(F, 'categories', 'category', universe);
      if (tCfg.showCategoryChips) {
        var catCounts = {};
        AZ_CATS.forEach(function (c) { catCounts[c] = 0; });
        baseForCats.forEach(function (x) { if (x.category in catCounts) { catCounts[x.category]++; } });
        var catBar = el('div', { class: 'chipbar az-catbar', role: 'toolbar', 'aria-label': 'Filter by Azure category' });
        var mkCatChip = function (label, key, n) {
          var on = key ? (catFiltering && F.categories.indexOf(key) >= 0) : (!catFiltering);
          var zeroMuted = hasSource && n === 0 && !!key;
          var b = el('button', {
            type: 'button',
            class: 'fchip' + (on ? ' on' : '') + (zeroMuted ? ' zero-chip' : '') + (!hasSource ? ' zero-chip' : ''),
            'aria-pressed': on ? 'true' : 'false',
            'data-azcat': key || 'All',
            title: !hasSource ? 'No data available for this tab yet' : (label + ': ' + n + ' finding(s)')
          }, [el('span', { text: label }), el('b', { text: hasSource ? String(n) : 'n/a' })]);
          b.onclick = function () {
            F.allFlags.categories = false;
            F.categories = key ? ((catFiltering && F.categories.length === 1 && F.categories[0] === key) ? [] : [key]) : [];
            pageState.page = 0;
            if (!syncAzUrlAndState(F, true)) { drawAzureBody(); }
          };
          catBar.appendChild(b);
        };
        mkCatChip('All', '', baseForCats.length);
        AZ_CATS.forEach(function (catName) { mkCatChip(catName, catName, catCounts[catName] || 0); });
        bodyHost.appendChild(catBar);
      }

      // 2. Severity / Risk level chips (native severity/risk level on both tabs)
      var sevFiltering = isFacetFiltering(F, 'severities', 'severity', universe);
      if (tCfg.showSeverityChips !== false) {
        var sevCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
        baseForSev.forEach(function (x) {
          var k = esc(x.severity);
          if (k in sevCounts) { sevCounts[k]++; }
        });
        var sevBar = el('div', { class: 'chipbar', role: 'toolbar', 'aria-label': 'Filter by ' + (tCfg.severityLabel || 'severity').toLowerCase() });
        var mkSevChip = function (label, key, n, cls) {
          var on = key ? (sevFiltering && F.severities.length === 1 && F.severities[0] === key) : (!sevFiltering);
          var b = el('button', { type: 'button', class: 'fchip' + (on ? ' on' : '') + (cls ? ' ' + cls : '') + (!hasSource ? ' zero-chip' : ''), 'aria-pressed': on ? 'true' : 'false' }, [el('span', { text: label }), el('b', { text: hasSource ? String(n) : 'n/a' })]);
          b.onclick = function () { F.allFlags.severities = false; F.severities = key ? (on ? [] : [key]) : []; pageState.page = 0; saveAzFilter(F, tab); drawAzureBody(); };
          sevBar.appendChild(b);
        };
        mkSevChip('All findings', '', baseForSev.length, '');
        mkSevChip('Critical', 'Critical', sevCounts.Critical, 'fc-crit');
        mkSevChip('High', 'High', sevCounts.High, 'fc-attn');
        mkSevChip('Medium', 'Medium', sevCounts.Medium, '');
        mkSevChip('Low', 'Low', sevCounts.Low, 'fc-ok');
        bodyHost.appendChild(sevBar);
      }

      // 3. Category-by-severity summary table (baseline tab only; removed from MDC tab per config)
      if (tCfg.showCategoryMatrix) {
        var matCard = el('div', { class: 'card az-mat-card' });
        matCard.appendChild(el('div', { class: 'card-head-row' }, [
          el('h3', { text: 'Findings by category & severity' }),
          el('span', { class: 'muted', text: 'Click a row to filter by category, or a cell for category + severity' })
        ]));
        var mt = el('table', { class: 'az-matrix' });
        mt.appendChild(el('thead', {}, [el('tr', {}, ['Category', 'Critical', 'High', 'Medium', 'Low', 'Total'].map(function (h, i) { return el('th', { class: i > 0 ? 'num' : '', text: h }); }))]));
        var mtb = el('tbody');
        AZ_CATS.forEach(function (catName) {
          var inCat = baseForMat.filter(function (x) { return x.category === catName; });
          var cC = inCat.filter(function (x) { return x.severity === 'Critical'; }).length;
          var cH = inCat.filter(function (x) { return x.severity === 'High'; }).length;
          var cM = inCat.filter(function (x) { return x.severity === 'Medium'; }).length;
          var cL = inCat.filter(function (x) { return x.severity === 'Low'; }).length;
          var isNa = !hasSource || (tab === 'baseline' && anyBaseline && (subEval[catName] || 0) === 0 && inCat.length === 0);
          var isSelRow = catFiltering && F.categories.indexOf(catName) >= 0;
          var tr = el('tr', { class: (isSelRow ? 'sel' : (catFiltering ? 'dimmed' : '')) + (inCat.length === 0 ? ' zero-row' : ''), 'data-mcat': catName });
          var catTd = el('td', { class: 'clickcell' }, [el('strong', { text: catName }), isNa ? el('span', { class: 'badge', style: 'margin-left:8px', text: 'N/A' }) : null]);
          catTd.onclick = function () {
            F.allFlags.categories = false; F.allFlags.severities = false;
            F.categories = (catFiltering && F.categories.length === 1 && F.categories[0] === catName) ? [] : [catName];
            F.severities = [];
            pageState.page = 0;
            if (!syncAzUrlAndState(F, true)) { drawAzureBody(); }
          };
          tr.appendChild(catTd);
          [[cC, 'Critical', 'hotc'], [cH, 'High', 'hoth'], [cM, 'Medium', ''], [cL, 'Low', ''], [inCat.length, '', '']].forEach(function (cell) {
            var td = el('td', { class: 'num clickcell' + (cell[1] && sevFiltering && F.severities.indexOf(cell[1]) >= 0 && (!catFiltering || isSelRow) ? ' sel-cell' : '') });
            if (!hasSource || (isNa && !cell[1])) { td.appendChild(el('span', { class: 'muted', text: !hasSource ? 'n/a' : 'N/A' })); }
            else { td.appendChild(el('span', { class: cell[0] > 0 && cell[2] ? cell[2] : (cell[0] === 0 ? 'zero' : ''), text: String(cell[0]) })); }
            td.onclick = function () {
              F.allFlags.categories = false; F.allFlags.severities = false;
              F.categories = [catName];
              F.severities = cell[1] ? [cell[1]] : [];
              pageState.page = 0;
              if (!syncAzUrlAndState(F, true)) { drawAzureBody(); }
            };
            tr.appendChild(td);
          });
          mtb.appendChild(tr);
        });
        mt.appendChild(mtb);
        matCard.appendChild(el('div', { class: 'tw', style: 'min-height:0;max-height:none' }, [mt]));
        bodyHost.appendChild(matCard);
      }

      // 4. Multi-facet AND filter bar driven by config/azure-mappings.json (azureTabs.<tab>.filters)
      var facetVals = function (key) {
        var m = {};
        if (key === 'category') { AZ_CATS.forEach(function (c) { m[c] = 0; }); }
        var slice = applyAzFilters(srcRows, F, key, universe, tCfg);
        slice.forEach(function (x) { var v = esc(x[key]); if (v) { m[v] = (m[v] || 0) + 1; } });
        return m;
      };
      var fBar = el('div', { class: 'card afbar' });
      var line1 = el('div', { class: 'facets' });
      if (hasF('category')) {
        line1.appendChild(C.facetPicker('Category', facetVals('category'), F.categories, function (v, meta) {
          F.categories = v; F.allFlags.categories = !!(meta && meta.allSelected); pageState.page = 0;
          if (!syncAzUrlAndState(F, true)) { drawAzureBody(); }
        }, null, { key: 'az-category', allSelected: !!F.allFlags.categories, showSearch: true }));
      }
      if (hasF('severity')) {
        line1.appendChild(C.facetPicker(tCfg.severityLabel || 'Severity', facetVals('severity'), F.severities, function (v, meta) {
          F.severities = v; F.allFlags.severities = !!(meta && meta.allSelected); pageState.page = 0; saveAzFilter(F, tab); drawAzureBody();
        }, null, { key: 'az-severity', allSelected: !!F.allFlags.severities, showSearch: true }));
      }
      if (hasF('subscription')) {
        line1.appendChild(C.facetPicker('Subscription', facetVals('subscription'), F.subscriptions, function (v, meta) {
          F.subscriptions = v; F.allFlags.subscriptions = !!(meta && meta.allSelected); pageState.page = 0; saveAzFilter(F, tab); drawAzureBody();
        }, null, { key: 'az-subscription', allSelected: !!F.allFlags.subscriptions, showSearch: true }));
      }
      if (hasF('resourceType')) {
        line1.appendChild(C.facetPicker('Resource type', facetVals('resourceType'), F.resourceTypes, function (v, meta) {
          F.resourceTypes = v; F.allFlags.resourceTypes = !!(meta && meta.allSelected); pageState.page = 0; saveAzFilter(F, tab); drawAzureBody();
        }, null, { key: 'az-resourceType', allSelected: !!F.allFlags.resourceTypes, showSearch: true }));
      }
      if (hasF('status')) {
        line1.appendChild(C.facetPicker('Status', facetVals('status'), F.statuses, function (v, meta) {
          F.statuses = v; F.allFlags.statuses = !!(meta && meta.allSelected); pageState.page = 0; saveAzFilter(F, tab); drawAzureBody();
        }, null, { key: 'az-status', allSelected: !!F.allFlags.statuses }));
      }
      if (hasF('recId')) {
        var recInp = el('input', { type: 'text', placeholder: tCfg.idPlaceholder || 'ID...', value: F.recId, style: 'min-width:170px' });
        recInp.onchange = function () { F.recId = recInp.value.trim(); pageState.page = 0; saveAzFilter(F, tab); drawAzureBody(); };
        line1.appendChild(recInp);
      }
      if (hasF('q')) {
        var qInp = el('input', { type: 'text', placeholder: tCfg.searchPlaceholder || 'Search...', value: F.q, style: 'min-width:210px;flex:1' });
        qInp.onchange = function () { F.q = qInp.value.trim(); pageState.page = 0; saveAzFilter(F, tab); drawAzureBody(); };
        line1.appendChild(qInp);
      }
      fBar.appendChild(line1);

      // Removable active filter chips (never create one chip per item when everything is selected)
      var chips = el('div', { class: 'chips' }); var anyF = false;
      var chipSpecs = [];
      if (hasF('category')) { chipSpecs.push(['Category', 'categories', 'category']); }
      if (hasF('severity')) { chipSpecs.push([tCfg.severityLabel || 'Severity', 'severities', 'severity']); }
      if (hasF('subscription')) { chipSpecs.push(['Subscription', 'subscriptions', 'subscription']); }
      if (hasF('resourceType')) { chipSpecs.push(['Resource type', 'resourceTypes', 'resourceType']); }
      if (hasF('status')) { chipSpecs.push(['Status', 'statuses', 'status']); }
      chipSpecs.forEach(function (spec) {
        if (!isFacetFiltering(F, spec[1], spec[2], universe)) { return; }
        (F[spec[1]] || []).forEach(function (val) {
          anyF = true;
          chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode(spec[0] + ': ' + val + ' '), el('b', { text: '×', onclick: function () {
            F[spec[1]] = F[spec[1]].filter(function (x) { return x !== val; });
            F.allFlags[spec[1]] = false;
            pageState.page = 0;
            if (spec[1] === 'categories') { if (!syncAzUrlAndState(F, true)) { drawAzureBody(); } }
            else { saveAzFilter(F, tab); drawAzureBody(); }
          } })]));
        });
      });
      if (tCfg.showMdcStrip && F.mdcClass && F.mdcClass !== 'All') {
        anyF = true;
        chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode('Type: ' + F.mdcClass + ' '), el('b', { text: '×', onclick: function () { F.mdcClass = 'All'; pageState.page = 0; if (!syncAzUrlAndState(F, true)) { drawAzureBody(); } } })]));
      }
      if (F.recId) { anyF = true; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode('ID: ' + F.recId + ' '), el('b', { text: '×', onclick: function () { F.recId = ''; pageState.page = 0; saveAzFilter(F, tab); drawAzureBody(); } })])); }
      if (F.q) { anyF = true; chips.appendChild(el('span', { class: 'chip' }, [document.createTextNode('Search: ' + F.q + ' '), el('b', { text: '×', onclick: function () { F.q = ''; pageState.page = 0; saveAzFilter(F, tab); drawAzureBody(); } })])); }
      if (anyF) {
        chips.appendChild(btn('Clear filters', 'sm', function () {
          var emptyF = emptyAzTabFilter(tab);
          pageState.page = 0;
          if (!syncAzUrlAndState(emptyF, true)) { drawAzureBody(); }
        }));
        fBar.appendChild(chips);
      }
      bodyHost.appendChild(fBar);

      // Filtered & sorted rows (same applyAzFilters function!)
      var filtered = applyAzFilters(srcRows, F, null, universe, tCfg);
      filtered.sort(function (a, b) {
        var k = pageState.sort, d = pageState.dir;
        if (k === 'severity') { var sr = sevRank(a.severity) - sevRank(b.severity); if (sr !== 0) { return sr * d; } }
        var x = a[k], y = b[k];
        if (x === y) { return 0; }
        if (x === null || x === undefined || x === '') { return 1; }
        if (y === null || y === undefined || y === '') { return -1; }
        return esc(x).localeCompare(esc(y)) * d;
      });

      // Column visibility picker driven by config/azure-mappings.json (azureTabs.<tab>.columns)
      var multiCust = rows.length > 1;
      var colStoreKey = tab === 'mdcrecs' ? 'azureMdc' : 'azure';
      var cfgCols = (tCfg.columns || []).map(function (c) { return { k: c.key, l: c.label, t: c.type || '' }; });
      var allCols = (multiCust ? [{ k: 'tenant', l: 'Customer', t: '' }] : []).concat(cfgCols);
      var colStore = tableColsState();
      var validColKeys = allCols.map(function (c) { return c.k; });
      var hiddenCols = (Array.isArray(colStore[colStoreKey]) ? colStore[colStoreKey] : []).filter(function (k) { return validColKeys.indexOf(k) >= 0; });
      var visCols = allCols.filter(function (c) { return hiddenCols.indexOf(c.k) < 0; });
      if (!visCols.length) { visCols = allCols.slice(); hiddenCols = []; }

      // Table card with Export CSV / Export Excel / Columns picker + Paging
      var tblCard = el('div', { class: 'card flush az-ftbl' });
      var colDet = el('details', { class: 'facet', 'data-fkey': 'az-columns' });
      colDet.appendChild(el('summary', { text: 'Columns (' + visCols.length + '/' + allCols.length + ')' }));
      var colList = el('div', { class: 'facetlist' });
      allCols.forEach(function (c) {
        var cb = el('input', { type: 'checkbox' }); cb.checked = hiddenCols.indexOf(c.k) < 0;
        cb.onchange = function () {
          var next = hiddenCols.slice();
          var ix = next.indexOf(c.k);
          if (cb.checked && ix >= 0) { next.splice(ix, 1); }
          else if (!cb.checked && ix < 0 && visCols.length > 1) { next.push(c.k); }
          colStore[colStoreKey] = next; C.S.ui.tableCols = colStore; C.saveUi({ tableCols: colStore });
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
        btn('Export CSV', 'sm', function () { downloadExport('csv', F, universe, tCfg); }),
        btn('Export Excel (.xlsx)', 'sm', function () { downloadExport('xlsx', F, universe, tCfg); })
      ]);
      tblCard.appendChild(topBar);

      if (!filtered.length) {
        var emptyTxt = !hasSource
          ? (tab === 'mdcrecs' ? (curMdcTabDef.emptyNoMdc || 'Not available for this customer: Defender for Cloud is not enabled.') : 'No resources to evaluate - N/A.')
          : (tCfg.showMdcStrip && F.mdcClass && F.mdcClass !== 'All' && srcRows.filter(function (x) { return esc(x.mdcClass || 'Misconfigurations') === F.mdcClass; }).length === 0
              ? (!anyMdcSubCollected && (F.mdcClass === 'Vulnerabilities' || F.mdcClass === 'Secrets') ? (curMdcTabDef.emptyNotCollected || 'Not collected yet.') : (curMdcTabDef.emptyNoData || 'No data available for this category.'))
              : 'No findings match the current filters.');
        tblCard.appendChild(el('div', { class: 'empty', text: emptyTxt }));
      } else {
        var tw = el('div', { class: 'tw az-tw' });
        var table = el('table', { class: 'az-table' + (tab === 'mdcrecs' ? ' az-table-mdc' : '') });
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
            else if (c.t === 'code') { td.appendChild(v ? el('code', { class: 'fp-id az-rec-id', text: v }) : el('span', { class: 'muted', text: '-' })); }
            else if (c.t === 'mdcTitle') {
              var box = el('div', { class: 'mdc-title-cell' }, [el('span', { class: 'trunc', text: v })]);
              if (row.mdcClass === 'Vulnerabilities') {
                var metaBits = [];
                if (row.product) { metaBits.push(row.product + (row.installedVersion ? ' ' + row.installedVersion : '')); }
                var rowCves = Array.isArray(row.cveIds) ? row.cveIds : (row.cveIds ? [row.cveIds] : []);
                if (rowCves.length) { metaBits.push(rowCves.slice(0, 2).join(', ')); }
                var subRow = el('div', { class: 'mdc-title-meta' });
                if (row.fixedVersion) { subRow.appendChild(el('span', { class: 'badge mdc-newver', text: 'New version: ' + row.fixedVersion })); }
                if (metaBits.length) { subRow.appendChild(el('span', { class: 'muted', text: metaBits.join(' · ') })); }
                if (subRow.childNodes.length) { box.appendChild(subRow); }
              } else if (row.mdcClass === 'Secrets' && row.secretType) {
                box.appendChild(el('div', { class: 'mdc-title-meta' }, [
                  el('span', { class: 'muted', text: row.secretType + (row.secretLocation ? ' · ' + row.secretLocation : '') })
                ]));
              }
              td.appendChild(box);
            }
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
      if (C.restoreFacetOpen && openFacetSt) { C.restoreFacetOpen(bodyHost, openFacetSt); }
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

      // Section 1: Title, severity/risk level, type (MDC), ID, customer, subscription/tenant, status
      var dispId = f.recommendationId || f.controlId || '';
      var meta = el('div', { class: 'fp-sec fp-top' }, [
        el('div', { class: 'fp-badges' }, [
          f.severity ? el('span', { class: C.badgeClass(f.severity), text: f.severity }) : null,
          f.mdcType ? el('span', { class: 'badge', text: f.mdcType }) : null,
          dispId ? el('code', { class: 'fp-id', text: dispId }) : null,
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

      // Section 2b: Vulnerability metadata (CVEs, product, installed/fixed version, CVSS)
      var toArr = function (v) { return Array.isArray(v) ? v : (v ? [v] : []); };
      var vm = f.vulnMeta;
      var vmCves = vm ? toArr(vm.cveIds) : [];
      if (vm && (vm.product || vm.fixedVersion || vm.installedVersion || vmCves.length || (vm.cvss !== null && vm.cvss !== undefined))) {
        var vs = el('section', { class: 'fp-sec' }, [el('h4', { text: 'Vulnerability details' })]);
        if (vmCves.length) {
          var cveRow = el('div', { class: 'fp-badges' });
          vmCves.forEach(function (cv) { cveRow.appendChild(el('code', { class: 'fp-id', text: String(cv) })); });
          vs.appendChild(cveRow);
        }
        if (vm.product) { vs.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Product / software: ' }), document.createTextNode(vm.product)])); }
        if (vm.installedVersion) { vs.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Installed version: ' }), document.createTextNode(vm.installedVersion)])); }
        if (vm.fixedVersion) {
          vs.appendChild(el('div', { class: 'fp-line' }, [
            el('b', { text: 'Fixed version: ' }),
            el('span', { class: 'badge mdc-newver', text: 'New version: ' + vm.fixedVersion })
          ]));
        }
        if (vm.cvss !== null && vm.cvss !== undefined) { vs.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'CVSS score: ' }), document.createTextNode(String(vm.cvss))])); }
        body.appendChild(vs);
      }

      // Section 2c: Secret scanning metadata (type & location only; NEVER secret values)
      var sm = f.secretMeta;
      if (sm && (sm.secretType || sm.location)) {
        var ss = el('section', { class: 'fp-sec' }, [el('h4', { text: 'Secret finding details' })]);
        if (sm.secretType) { ss.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Secret type: ' }), document.createTextNode(sm.secretType)])); }
        if (sm.location) { ss.appendChild(el('div', { class: 'fp-line' }, [el('b', { text: 'Location: ' }), el('code', { class: 'fp-id', text: sm.location })])); }
        ss.appendChild(el('p', { class: 'muted', style: 'margin-top:6px;font-size:12px', text: 'Secret values are never collected, stored, or displayed by ALSecuro.' }));
        body.appendChild(ss);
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
        var aff = toArr(res.affected);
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

      // Section 3b: MDC resource compliance counts (native Defender for Cloud assessment counts)
      var mc = f.mdcCompliance;
      if (mc && (mc.unhealthy !== undefined || mc.healthy !== undefined)) {
        body.appendChild(el('section', { class: 'fp-sec' }, [
          el('h4', { text: 'Resource status (Defender for Cloud)' }),
          el('div', { class: 'fp-badges' }, [
            el('span', { class: 'badge ' + (mc.unhealthy > 0 ? 'b-bad' : 'b-ok'), text: 'Unhealthy: ' + (mc.unhealthy || 0) }),
            el('span', { class: 'badge b-ok', text: 'Healthy: ' + (mc.healthy || 0) }),
            mc.notApplicable ? el('span', { class: 'badge', text: 'Not applicable: ' + mc.notApplicable }) : null
          ])
        ]));
      }

      // Section 4: Current vs expected configuration (two columns — baseline & M365)
      var cfg = f.config || {};
      if (cfg && (cfg.current || cfg.expected)) {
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
      var remSteps = toArr(rem.steps);
      var remLinks = toArr(rem.portalLinks);
      var hasRem = rem.instructions || remSteps.length || rem.alsecuroFixHash || remLinks.length;
      if (hasRem) {
        var remSec = el('section', { class: 'fp-sec' }, [el('h4', { text: 'Remediation instructions' })]);
        if (rem.autoRemediable) {
          remSec.appendChild(el('div', { class: 'note' }, [
            el('strong', { text: 'ALSecuro approval-based remediation available' }),
            rem.impactLevel ? el('span', { class: 'badge', style: 'margin-left:8px', text: 'Impact: ' + rem.impactLevel }) : null
          ]));
        }
        if (remSteps.length) {
          var ol = el('ol', { class: 'fp-steps' });
          remSteps.forEach(function (st) { ol.appendChild(el('li', { text: String(st) })); });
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
        remLinks.forEach(function (pl) {
          if (pl && /^https:\/\/(entra|intune|security|admin|portal)\.(microsoft|azure)\.com\//.test(pl.url)) {
            actRow.appendChild(el('a', { class: 'btn sm', href: pl.url, target: '_blank', rel: 'noopener noreferrer', text: pl.label + ' ↗' }));
          }
        });
        if (actRow.childNodes.length) { remSec.appendChild(actRow); }
        body.appendChild(remSec);
      }

      // Section 7: Microsoft documentation links (Microsoft HTTPS only)
      var docs = toArr(f.docs).filter(function (d) { return d && /^https:\/\/(learn|docs)\.microsoft\.com\//.test(d.url); });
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
    var reqId = item.recommendationId || item.controlId || '';
    var qs = 'source=' + encodeURIComponent(item.source || 'baseline')
      + '&tenantId=' + encodeURIComponent(item.tenantId || '')
      + (reqId ? '&controlId=' + encodeURIComponent(reqId) : '')
      + (item.recommendationId ? '&recommendationId=' + encodeURIComponent(item.recommendationId) : '')
      + (item.resultId ? '&resultId=' + encodeURIComponent(item.resultId) : '')
      + (item.title ? '&title=' + encodeURIComponent(item.title) : '')
      + (item.resourceId ? '&resourceId=' + encodeURIComponent(item.resourceId) : '')
      + (item.resource ? '&resource=' + encodeURIComponent(item.resource) : '')
      + (item.subscription ? '&subscription=' + encodeURIComponent(item.subscription) : '');

    C.api('GET', 'finding?' + qs).then(function (res) {
      if (PANEL.activeKey !== (item.id || null)) { return; }
      if (res && res.ok !== false && res.finding) { renderDetail(res.finding); }
      else {
        // Fallback cleanly to the row's own known data (never invent values, never display secret values)
        var isMdcItem = item.source === 'mdcrec' || item.source === 'mdcsub';
        renderDetail({
          source: item.source, mdcClass: item.mdcClass || '', mdcType: item.mdcType || '', title: item.title, severity: item.severity,
          recommendationId: item.recommendationId || '', controlId: item.controlId || '',
          customer: item.tenant, subscription: item.subscription, status: item.status || 'Active',
          description: item.description || '',
          resource: { name: item.resource || '', resourceId: item.resourceId || '', resourceType: item.resourceType || '', resourceGroup: item.resourceGroup || '', affected: item.affectedResources || [] },
          mdcCompliance: item.source === 'mdcrec' ? { unhealthy: item.unhealthy || 0, healthy: item.healthy || 0, notApplicable: item.notApplicable || 0 } : null,
          vulnMeta: item.mdcClass === 'Vulnerabilities' ? { cveIds: item.cveIds || [], product: item.product || '', installedVersion: item.installedVersion || '', fixedVersion: item.fixedVersion || '', cvss: item.cvss } : null,
          secretMeta: item.mdcClass === 'Secrets' ? { secretType: item.secretType || '', location: item.secretLocation || '', valueNeverStored: true } : null,
          config: isMdcItem ? null : { current: item.current || '', expected: item.expected || '' },
          why: '', remediation: { instructions: item.remediation || item.hint || '', steps: [], portalLinks: [] }, docs: []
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
    v.dashRoot.addEventListener('focusout', function () {
      flushPendingOverviewRefresh(v);
    });
    v.dashRoot.appendChild(el('p', { class: 'muted', text: 'Loading dashboard...' }));
  }

  function drawDashboard() {
    var v = C.getView();
    var r = v.dlast; if (!r || !v.dashRoot) { return; }
    try {
      var D = v.DF = C.S.ui.dashFilter || { cat: '', sub: '', customers: [] };
      var allCustIds = (r.customers || []).map(function (c) { return c.tenantId; });
      D.customers = (D.customers || []).filter(function (id) { return allCustIds.indexOf(id) >= 0; });
      var allCustSelected = allCustIds.length > 0 && D.customers.length >= allCustIds.length;
      var rows = allCustSelected ? (r.customers || []) : computeCustomerScope(r, D);
      var tids = (D.customers.length && !allCustSelected) ? D.customers : null;
      var L = migrateLayout();
      var catData = buildCardCatalogue(r, L);
      if (!L.seen) { L.seen = catData.list.map(function (c) { return c.id; }); C.saveUi({ dashLayout: L }); catData.list.forEach(function (c) { c.isNew = false; }); }
      var dv = dashViewState();
      syncNavActive();
      v.dashRefreshPending = false;
      v.dashRoot.classList.remove('overview-layout');
      v.dashRoot.classList.remove('m365-layout');
      v.dashRoot.classList.remove('azure-layout');
      if (dv.section !== 'overview') { overviewEditing = false; }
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
    shouldDeferOverviewRefresh: shouldDeferOverviewRefresh,
    openCardCatalogue: openCardCatalogue,
    openFindingPanel: openFindingPanel,
    closeFindingPanel: closeFindingPanel,
    enhanceReportsPage: enhanceReportsPage,
    resolveDeepLink: resolveDeepLink,
    pageTitle: pageTitle,
    handleHashParams: function (p, q) {
      if (p !== 'dashboard') { return; }
      if (!q) {
        // Bare #dashboard keeps the saved view state
        return;
      }
      var a = {};
      q.split('&').forEach(function (kv) { var i = kv.indexOf('='); if (i > 0) { a[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1)); } });
      if (a.vulns === '1') { var ge = groupExpandState(); ge['m365-vulns'] = true; C.saveUi({ dashGroups: ge }); }
       if (a.view) {
        var pil = a.pillar ? (normalizePillarId(a.pillar) || a.pillar) : '';
        var azTab = a.tab === 'mdcrecs' ? 'mdcrecs' : 'baseline';
        var azSub = azTab === 'mdcrecs' ? '' : (a.sub ? (normalizeAzureCat(a.sub) || a.sub) : (a.category ? (normalizeAzureCat(a.category) || a.category) : ''));
        var mdcCls = ['All', 'Misconfigurations', 'Vulnerabilities', 'Secrets'].indexOf(a.mdc || '') >= 0 ? a.mdc : 'All';
        if (a.view === 'azure' && azTab === 'mdcrecs') {
          var afm = azFilterState('mdcrecs'); afm.mdcClass = mdcCls; saveAzFilter(afm, 'mdcrecs');
        }
        var severity = ['Critical', 'High'].indexOf(a.severity || '') >= 0 ? a.severity : '';
        var vulnSeverity = a.vulnSeverity === 'Critical' ? a.vulnSeverity : '';
        if (a.view === 'azure' && a.severity === 'Critical' && azTab === 'baseline') {
          var afc = azFilterState('baseline'); afc.severities = ['Critical']; afc.allFlags.severities = false; saveAzFilter(afc, 'baseline');
        }
        setDashView({ section: a.view, pillar: pil, sub: azSub, azTab: azTab, mdcClass: mdcCls, severity: severity, vulnSeverity: vulnSeverity }, false);
      }
    }
  };
})();
