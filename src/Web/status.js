(function () {
  'use strict';
  var C, active = null;
  var EXPANDED_KEY = 'aso-status-categories-v1';
  var CATEGORY_ICONS = { 'Identity & access': 'ID', 'Devices & Intune': 'DV', 'Policies & compliance': 'PC', 'Apps & tenant hygiene': 'AP' };
  var LABEL = { available: 'Available', partial: 'Partial coverage', unavailable: 'Not available', unknown: 'Unknown', notApplicable: 'Not applicable', notConfigured: 'Not configured' };
  function categoryFor(check) {
    if (check.group === 'Identity' || check.group === 'Access continuity') { return 'Identity & access'; }
    if (['noncompliant-devices', 'devices-in-grace', 'devices-no-compliance-policy'].indexOf(check.id) >= 0) { return 'Policies & compliance'; }
    if (check.group === 'Devices') { return 'Devices & Intune'; }
    return 'Apps & tenant hygiene';
  }
  function summary(rows, id) {
    var counts = { count: null, level: 'unknown', available: 0, partial: 0, unavailable: 0, notApplicable: 0, notConfigured: 0 };
    var rank = { unknown: 0, green: 1, amber: 2, red: 3 };
    rows.forEach(function (row) {
      var c = (row.checks || []).filter(function (x) { return x.id === id; })[0];
      if (!c) { counts.unavailable++; return; }
      if (c.availability === 'available' || c.availability === 'partial') {
        counts[c.availability]++;
        if (typeof c.count === 'number') { counts.count = (counts.count === null ? 0 : counts.count) + c.count; }
        if (c.level !== 'green' || c.availability === 'available') { if (rank[c.level] > rank[counts.level]) { counts.level = c.level; } }
      } else if (counts[c.availability] !== undefined) { counts[c.availability]++; } else { counts.unavailable++; }
    });
    if (counts.level === 'green' && (counts.partial || counts.unavailable || counts.notConfigured)) { counts.level = 'unknown'; }
    return counts;
  }
  function filtered(rows, q, id, mode) {
    return rows.filter(function (r) {
      if ((r.name || '').toLowerCase().indexOf(q.toLowerCase()) < 0) { return false; }
      if (!id) { return true; }
      var c = (r.checks || []).filter(function (x) { return x.id === id; })[0];
      return c && (mode === 'all' || (mode === 'findings' ? c.count > 0 : c.availability !== 'available' && c.availability !== 'notApplicable'));
    });
  }
  function categorySummary(rows, checks) {
    var counts = { customers: 0, checks: 0, partial: 0, unavailable: 0, notConfigured: 0, notApplicable: 0, oldest: '', missingTime: 0, level: 'unknown' };
    var affected = {}, hasData = false, red = false, amber = false;
    rows.forEach(function (row) {
      var customerAffected = false;
      checks.forEach(function (definition) {
        var c = (row.checks || []).filter(function (x) { return x.id === definition.id; })[0];
        if (!c) { counts.unavailable++; return; }
        if (c.availability === 'partial') { counts.partial++; }
        else if (c.availability === 'notConfigured') { counts.notConfigured++; }
        else if (c.availability === 'notApplicable') { counts.notApplicable++; }
        else if (c.availability !== 'available' || typeof c.count !== 'number' || c.level === 'unknown') { counts.unavailable++; }
        if (c.availability === 'available' || c.availability === 'partial') {
          hasData = true;
          var time = c.observedUtc && Date.parse(c.observedUtc);
          if (!Number.isFinite(time)) { counts.missingTime++; }
          else if (!counts.oldest || time < Date.parse(counts.oldest)) { counts.oldest = c.observedUtc; }
          if (typeof c.count === 'number' && c.count > 0) {
            customerAffected = true; affected[definition.id] = true;
            if (c.level === 'red') { red = true; }
            else if (c.level === 'amber') { amber = true; }
          }
        }
      });
      if (customerAffected) { counts.customers++; }
    });
    counts.checks = Object.keys(affected).length;
    counts.level = red ? 'red' : amber ? 'amber' : counts.checks ? 'unknown' :
      (hasData && !counts.partial && !counts.unavailable && !counts.notConfigured && !counts.missingTime ? 'green' : 'unknown');
    return counts;
  }
  function pill(text, level) { return C.el('span', { class: 'status-pill status-' + (level || 'unknown'), text: text }); }
  function button(text, fn) { return C.el('button', { type: 'button', class: 'btn', text: text, onclick: fn }); }
  function checkResult(row, id) { return row.checks.filter(function (x) { return x.id === id; })[0]; }
  function date(value) { return value ? new Date(value).toLocaleString() : 'Not collected'; }
  function assertResponse(r) { if (!r || r.ok === false) { throw new Error((r && r.error) || 'The local Status service did not respond.'); } return r; }
  function mount(main) {
    destroy();
    var el = C.el, st = { root: main, disposed: false, q: '', check: '', category: '', expanded: {}, mode: 'findings', data: null, timer: null, signature: '', detailSeq: 0, storageError: '' };
    try {
      var saved = JSON.parse(localStorage.getItem(EXPANDED_KEY) || '{}') || {};
      Object.keys(CATEGORY_ICONS).forEach(function (key) { if (typeof saved[key] === 'boolean') { st.expanded[key] = saved[key]; } });
    } catch (e) { st.storageError = 'Category layout could not be restored on this browser.'; }
    active = st;
    var root = el('div', { class: 'status-page' }); main.appendChild(root);
    root.appendChild(el('div', { class: 'eyebrow', text: 'Workspace / read-only operations' }));
    root.appendChild(el('h1', { text: 'Status' }));
    root.appendChild(el('p', { class: 'sub', text: 'Your customers at a glance. First daily visit refreshes this PC\'s cache. No tenant settings are changed.' }));
    var message = el('p', { class: 'status-message', role: 'status', 'aria-live': 'polite', text: 'Loading local snapshots...' });
    var refresh = button('Refresh now - all customers', function () { requestRefresh(true); });
    var cancel = button('Stop refresh', function () { C.api('POST', 'status/cancel', {}).then(assertResponse).then(function (r) { message.textContent = r.message; }).catch(fail); });
    var tools = el('div', { class: 'status-tools' }, [refresh, cancel, el('a', { class: 'btn', href: '#settings', text: 'Status settings' })]);
    var search = el('input', { type: 'search', placeholder: 'Find a customer', 'aria-label': 'Find a Status customer' });
    var mode = el('select', { 'aria-label': 'Selected check customer coverage' }, [
      el('option', { value: 'findings', text: 'Customers with findings' }),
      el('option', { value: 'unknown', text: 'Unknown / unavailable coverage' }),
      el('option', { value: 'all', text: 'All customers' })
    ]);
    var clear = button('Clear check filter', function () { st.check = ''; render(); });
    var filter = el('div', { class: 'status-tools' }, [search, mode, clear]);
    var tiles = el('div', { class: 'status-groups' }), table = el('div', { class: 'status-table-wrap' }), detail = el('section', { class: 'status-detail', 'aria-label': 'Status affected objects', hidden: true });
    var selection = el('p', { class: 'muted' });
    root.appendChild(el('section', { class: 'status-panel' }, [tools, message, tiles]));
    root.appendChild(el('section', { class: 'status-panel' }, [el('h2', { text: 'Customers' }), filter, selection, table]));
    root.appendChild(detail);
    search.oninput = function () { st.q = search.value; drawTable(); };
    mode.onchange = function () { st.mode = mode.value; drawTable(); };
    function live() { return active === st && !st.disposed; }
    function saveExpanded() {
      try { localStorage.setItem(EXPANDED_KEY, JSON.stringify(st.expanded)); st.storageError = ''; }
      catch (e) { st.storageError = 'Category layout could not be saved on this browser.'; message.textContent = st.storageError; message.classList.add('status-error'); }
    }
    function fail(e) { if (live()) { message.textContent = 'Status could not be loaded: ' + e.message; message.classList.add('status-error'); refresh.disabled = !!(st.data && st.data.running); } }
    function drawTable() {
      table.textContent = '';
      var shown = filtered(st.data.rows, st.q, st.check, st.mode), registry = st.data.registry;
      selection.textContent = (st.check ? registry.filter(function (c) { return c.id === st.check; })[0].title + ' / ' : '') + shown.length + ' customer(s). Counts cover confirmed evidence only; checks can overlap.';
      refresh.textContent = 'Refresh now - ' + shown.length + ' shown customer(s)'; refresh.disabled = st.data.running || !shown.length;
      var t = el('table'), head = ['Customer', st.check ? 'Findings' : 'Checks needing attention', 'Coverage', 'Last collection', 'Open'];
      t.appendChild(el('thead', {}, [el('tr', {}, head.map(function (s) { return el('th', { scope: 'col', text: s }); }))]));
      var body = el('tbody');
      shown.forEach(function (row) {
        var c = st.check && checkResult(row, st.check), issues = row.checks.filter(function (x) { return x.count > 0; }).length;
        var unknown = row.checks.filter(function (x) { return ['available', 'notApplicable'].indexOf(x.availability) < 0; }).length;
        var overall = row.checks.some(function (x) { return x.count > 0 && x.level === 'red'; }) ? 'red' : (issues ? 'amber' : (unknown ? 'unknown' : 'green'));
        var open = button('View evidence', function () { openCustomer(row); });
        body.appendChild(el('tr', {}, [
          el('td', {}, [el('button', { type: 'button', class: 'status-customer', text: row.name, onclick: function () { openCustomer(row); } }), row.demo ? pill('Synthetic demo') : null, row.error ? el('p', { class: 'status-error', text: row.error }) : null]),
          el('td', {}, [pill(c ? (c.count === null ? 'Unknown' : String(c.count)) : String(issues), c ? c.level : overall)]),
          el('td', { text: c ? LABEL[c.availability] + (c.reason ? ': ' + c.reason : '') : unknown + ' checks with limited/unconfigured coverage' }),
          el('td', {}, [el('span', { class: 'status-date', text: row.state === 'running' ? 'Refreshing...' : date(c ? c.observedUtc : row.checkedUtc) }), el('div', { class: 'muted', text: 'Attempt: ' + date(row.triedUtc) }), row.historicalUtc ? el('div', { class: 'muted', text: 'History stored: ' + date(row.historicalUtc) }) : null]),
          el('td', {}, [open])
        ]));
      });
      if (!shown.length) { body.appendChild(el('tr', {}, [el('td', { colspan: 5, text: st.data.rows.length ? 'No customers match. Change the coverage filter to inspect unknown results.' : 'Add customers on the Customers page, or load synthetic demo customers.' })])); }
      t.appendChild(body); table.appendChild(t);
    }
    function render() {
      if (!live() || !st.data) { return; }
      tiles.textContent = ''; var groups = {}, order = Object.keys(CATEGORY_ICONS);
      order.forEach(function (group) { groups[group] = []; });
      st.data.registry.forEach(function (r) {
        groups[categoryFor(r)].push(r);
      });
      order = order.filter(function (group) { return groups[group].length; });
      var heading = el('div', { class: 'status-section-head' }, [
        el('h2', { text: 'Status categories' }),
        st.category ? button('All categories', function () { st.category = ''; render(); }) : el('span', { class: 'muted', text: 'Select a category to filter checks below.' })
      ]);
      var grid = el('div', { class: 'status-category-grid', role: 'group', 'aria-label': 'Status categories' });
      order.forEach(function (group) {
        var v = categorySummary(st.data.rows, groups[group]), selected = st.category === group;
        var label = { red: 'Needs attention', amber: 'Review', green: 'Clear', unknown: 'Coverage unknown' }[v.level];
        var card = el('button', { type: 'button', class: 'status-category status-' + v.level, 'aria-pressed': selected ? 'true' : 'false', 'data-category': group, onclick: function () {
          st.category = selected ? '' : group;
          if (st.category) {
            st.expanded[group] = true; saveExpanded();
            if (st.check && !groups[group].some(function (r) { return r.id === st.check; })) { st.check = ''; }
          }
          render();
          var next = Array.from(tiles.querySelectorAll('.status-category')).filter(function (x) { return x.getAttribute('data-category') === group; })[0];
          if (next) { next.focus(); }
          if (st.category) { var target = accordion.querySelector('details'); if (target) { target.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); } }
        } }, [
          el('span', { class: 'status-category-top' }, [el('span', { class: 'status-category-name' }, [el('span', { class: 'status-category-icon', 'aria-hidden': 'true', text: CATEGORY_ICONS[group] }), el('strong', { text: group })]), pill(label, v.level)]),
          el('span', { class: 'status-category-count', text: v.customers + ' affected customer(s) / ' + v.checks + ' check(s)' }),
          el('span', { class: 'status-category-meta', text: v.partial + ' partial / ' + v.unavailable + ' unavailable or unknown / ' + v.notConfigured + ' not configured / ' + v.notApplicable + ' not applicable' }),
          el('span', { class: 'status-category-meta', text: 'Coverage counts are customer-check pairs. Oldest source: ' + date(v.oldest) + (v.missingTime ? ' / ' + v.missingTime + ' missing timestamp(s)' : '') }),
          el('span', { class: 'status-category-action', text: selected ? 'Selected - click to clear' : 'Filter category' })
        ]);
        grid.appendChild(card);
      });
      var visible = order.filter(function (group) { return !st.category || group === st.category; });
      var accordion = el('div', { class: 'status-accordions' });
      var controls = el('div', { class: 'status-section-head status-checks-head' }, [
        el('h2', { text: st.category ? st.category + ' checks' : 'All status checks' }),
        el('div', { class: 'status-tools' }, [
          st.category ? button('All categories', function () { st.category = ''; render(); }) : null,
          button('Expand all', function () { visible.forEach(function (group) { st.expanded[group] = true; }); saveExpanded(); render(); tiles.querySelector('.status-expand-all').focus(); }),
          button('Collapse all', function () { visible.forEach(function (group) { st.expanded[group] = false; }); saveExpanded(); render(); tiles.querySelector('.status-collapse-all').focus(); })
        ])
      ]);
      controls.querySelectorAll('button').forEach(function (b) { if (b.textContent === 'Expand all') { b.classList.add('status-expand-all'); } if (b.textContent === 'Collapse all') { b.classList.add('status-collapse-all'); } });
      visible.forEach(function (group) {
        var v = categorySummary(st.data.rows, groups[group]);
        var section = el('details', { class: 'status-group', 'data-group': group });
        section.open = typeof st.expanded[group] === 'boolean' ? st.expanded[group] : v.checks > 0;
        var lastOpen = section.open;
        var groupSummary = el('summary', { class: 'status-group-summary', 'aria-expanded': section.open ? 'true' : 'false' }, [
          el('span', { class: 'status-category-icon', 'aria-hidden': 'true', text: CATEGORY_ICONS[group] }), el('strong', { text: group }),
          el('span', { class: 'muted', text: groups[group].length + ' checks / ' + v.customers + ' affected customer(s)' }),
          pill(v.checks + ' check(s) with findings', v.level)
        ]);
        section.appendChild(groupSummary);
        section.addEventListener('toggle', function () {
          if (section.isConnected) {
            groupSummary.setAttribute('aria-expanded', section.open ? 'true' : 'false');
            if (section.open !== lastOpen) { lastOpen = section.open; st.expanded[group] = section.open; saveExpanded(); }
          }
        });
        var groupTiles = el('div', { class: 'status-tiles' });
        groups[group].forEach(function (r) {
          var check = summary(st.data.rows, r.id);
          var severityLabel = st.data.rows.length && check.notApplicable === st.data.rows.length ? 'Not applicable' : (st.data.rows.length && check.notConfigured === st.data.rows.length ? 'Not configured' : { red: 'Problem', amber: 'Review', green: 'Clear', unknown: 'Coverage unknown' }[check.level]);
          groupTiles.appendChild(el('button', { type: 'button', class: 'status-tile status-' + check.level, 'data-check': r.id, 'aria-pressed': st.check === r.id ? 'true' : 'false', onclick: function () {
            st.check = st.check === r.id ? '' : r.id; st.mode = 'findings'; mode.value = st.mode; st.expanded[group] = true; render();
            var next = Array.from(tiles.querySelectorAll('.status-tile')).filter(function (x) { return x.getAttribute('data-check') === r.id; })[0];
            if (next) { next.focus(); }
          } }, [
            el('span', { class: 'status-tile-title', text: r.title }), el('strong', { class: 'status-value', text: check.count === null ? '--' : String(check.count) }),
            el('span', { class: 'status-tile-meta', text: check.available + ' available / ' + check.partial + ' partial / ' + check.unavailable + ' unknown' }),
            el('span', { class: 'status-tile-meta', text: r.unit + (check.notConfigured ? ' / Not configured: ' + check.notConfigured : '') + (check.notApplicable ? ' / Not applicable: ' + check.notApplicable : '') }),
            pill(severityLabel, check.level), r.beta ? pill('Graph beta') : null
          ]));
        });
        section.appendChild(groupTiles); accordion.appendChild(section);
      });
      tiles.appendChild(heading); tiles.appendChild(grid); tiles.appendChild(controls); tiles.appendChild(accordion);
      refresh.disabled = !!st.data.running; cancel.hidden = !st.data.running;
      message.textContent = (st.data.running ? 'Reading customer sources. Completed snapshots appear here; leaving this page does not start another refresh.' : 'Local snapshots. Unavailable/licence-restricted checks are never counted as problems or healthy zeroes. Select a check to filter customers.') + (st.storageError ? ' ' + st.storageError : '');
      message.classList.remove('status-error'); drawTable();
    }
    function openCustomer(row) {
      var opener = document.activeElement;
      detail.hidden = false; detail.textContent = ''; st.detailSeq++;
      var close = button('Close evidence', function () { detail.hidden = true; st.detailSeq++; if (opener && document.body.contains(opener)) { opener.focus(); } });
      detail.onkeydown = function (e) { if (e.key === 'Escape') { e.preventDefault(); close.click(); } };
      var choices = el('select', { 'aria-label': 'Status check for customer' });
      st.data.registry.forEach(function (r) { var c = checkResult(row, r.id); choices.appendChild(el('option', { value: r.id, text: r.title + ' / ' + (c.count === null ? LABEL[c.availability] : c.count) })); });
      choices.value = st.check || st.data.registry.filter(function (r) { return checkResult(row, r.id).count > 0; }).map(function (r) { return r.id; })[0] || st.data.registry[0].id;
      var evidenceMode = el('select', { 'aria-label': 'Evidence type' }, [el('option', { value: 'findings', text: 'Confirmed findings' }), el('option', { value: 'unknown', text: 'Unknown objects' }), el('option', { value: 'historical', text: 'Last usable evidence (historical, not current)' })]);
      var q = el('input', { type: 'search', maxlength: 200, placeholder: 'Find object name, UPN or ID', 'aria-label': 'Search cached evidence' }), info = el('p', { role: 'status' }), list = el('div', { class: 'status-table-wrap' });
      var sort = el('select', { 'aria-label': 'Sort evidence' }, [
        el('option', { value: 'name:asc', text: 'Name A-Z' }), el('option', { value: 'name:desc', text: 'Name Z-A' }),
        el('option', { value: 'principal:asc', text: 'UPN / ID A-Z' }), el('option', { value: 'level:desc', text: 'Severity highest first' })
      ]);
      var page = 1, total = 0;
      var prev = button('Previous', function () { page--; load(); }), next = button('Next', function () { page++; load(); });
      detail.appendChild(el('h2', { tabindex: '-1', text: row.name + ' / evidence' }));
      detail.appendChild(el('div', { class: 'status-tools' }, [choices, evidenceMode, close]));
      detail.appendChild(el('div', { class: 'status-tools' }, [q, button('Search', function () { page = 1; load(); }), sort]));
      detail.appendChild(info); detail.appendChild(list); detail.appendChild(el('div', { class: 'status-tools' }, [prev, next]));
      choices.onchange = evidenceMode.onchange = sort.onchange = function () { page = 1; load(); };
      q.onkeydown = function (e) { if (e.key === 'Enter') { page = 1; load(); } };
      function load() {
        var seq = ++st.detailSeq;
        var sorting = sort.value.split(':');
        C.api('GET', 'status/details?tenant=' + encodeURIComponent(row.tenantId) + '&check=' + encodeURIComponent(choices.value) + '&view=' + evidenceMode.value + '&page=' + page + '&q=' + encodeURIComponent(q.value) + '&sort=' + sorting[0] + '&order=' + sorting[1])
          .then(assertResponse).then(function (r) {
            if (!live() || seq !== st.detailSeq) { return; }
            total = r.total; info.textContent = (LABEL[r.availability] || 'Unknown') + ': ' + (r.reason || 'Reported findings') + ' / Source observed: ' + date(r.observedUtc) + ' / ' + total + ' objects' + (typeof r.affectedApplications === 'number' ? ' in ' + r.affectedApplications + ' affected application(s)' : '') + ', showing ' + (r.rows.length ? (page - 1) * r.pageSize + 1 : 0) + '-' + (r.rows.length ? (page - 1) * r.pageSize + r.rows.length : 0) + ', page ' + page;
            list.textContent = ''; var t = el('table'), body = el('tbody');
            t.appendChild(el('thead', {}, [el('tr', {}, ['Object', 'UPN / ID', 'Finding / uncertainty', 'Evidence'].map(function (x) { return el('th', { scope: 'col', text: x }); }))]));
            r.rows.forEach(function (x) {
              var more = el('details', {}, [el('summary', { text: 'Source metadata' }), el('pre', { text: JSON.stringify(x.evidence, null, 2) })]);
              body.appendChild(el('tr', {}, [el('td', { text: x.name }), el('td', { text: x.principal || x.id }), el('td', {}, [pill(x.level, x.level), el('p', { text: x.reason })]), el('td', {}, [more])]));
            });
            if (!r.rows.length) { body.appendChild(el('tr', {}, [el('td', { colspan: 4, text: 'No matching evidence in this view. Unknown/unavailable coverage is not an all-clear.' })])); }
            t.appendChild(body); list.appendChild(t); prev.disabled = page <= 1; next.disabled = page * r.pageSize >= total;
          }).catch(function (e) { if (live() && seq === st.detailSeq) { info.textContent = e.message; } });
      }
      detail.querySelector('h2').focus(); detail.scrollIntoView({ block: 'start', behavior: 'smooth' }); load();
    }
    function read() {
      return C.api('GET', 'status').then(assertResponse).then(function (r) {
        if (!live()) { return; }
        st.data = r; var sig = JSON.stringify([r.rows, r.running]);
        if (st.signature !== sig) { st.signature = sig; render(); }
        refresh.disabled = r.running || !filtered(r.rows, st.q, st.check, st.mode).length; cancel.hidden = !r.running;
        clearTimeout(st.timer); if (r.running) { st.timer = setTimeout(function () { read().catch(fail); }, 2000); }
      });
    }
    function requestRefresh(force) {
      var ids = force && st.data ? filtered(st.data.rows, st.q, st.check, st.mode).map(function (r) { return r.tenantId; }) : null;
      refresh.disabled = true;
      C.api('POST', 'status/refresh', { force: force, tenantIds: ids }).then(assertResponse).then(function () { if (live()) { return read(); } }).catch(fail);
    }
    read().then(function () { if (live()) { requestRefresh(false); } }).catch(fail);
  }
  function destroy() { if (active) { active.disposed = true; active.detailSeq++; clearTimeout(active.timer); active = null; } }
  function settings(parent, values) {
    var el = C.el, form = el('form', { class: 'status-settings' }), fields = {}, inputs = [
      ['userDays', 'Stale users (days)'], ['guestDays', 'Inactive guests (days)'], ['entraDeviceDays', 'Stale Entra devices (days)'], ['intuneDeviceDays', 'Stale Intune devices (days)'],
      ['credentialWarnDays', 'Credential / Apple expiry window (days)'], ['pendingGuestInviteDays', 'Pending invitations (days)'], ['directorySyncWarnHours', 'Directory sync age (hours)'], ['autopilotSyncWarnHours', 'Autopilot sync age (hours)']
    ];
    form.appendChild(el('h3', { text: 'Status settings - this PC only' }));
    form.appendChild(el('p', { class: 'muted', text: 'Independent of assessment thresholds. Saving reevaluates the cache, never fetches Graph. No recurring refresh timer. Windows minimums must include the numeric OS build, not the Windows 10/11 marketing name.' }));
    var grid = el('div', { class: 'status-settings-grid' });
    inputs.forEach(function (f) { fields[f[0]] = el('input', { type: 'number', min: 1, max: /Hours$/.test(f[0]) ? 8760 : 3650, step: 1, required: true, value: values[f[0]] }); grid.appendChild(el('label', {}, [el('span', { text: f[1] }), fields[f[0]]])); });
    var os = {};
    ['Windows', 'macOS', 'iOS', 'Android'].forEach(function (platform) { os[platform] = el('input', { type: 'text', value: (values.osMinimumVersions || {})[platform] || '', placeholder: 'Not configured', pattern: '\\d{1,9}(\\.\\d{1,9}){0,3}' }); grid.appendChild(el('label', {}, [el('span', { text: platform + ' minimum version' }), os[platform]])); });
    var msg = el('p', { role: 'status' }), save = el('button', { class: 'btn primary', type: 'submit', text: 'Save Status settings' });
    form.appendChild(grid); form.appendChild(save); form.appendChild(msg);
    form.onsubmit = function (e) {
      e.preventDefault(); if (!form.reportValidity()) { return; }
      var data = { osMinimumVersions: {} }; Object.keys(fields).forEach(function (k) { data[k] = Number(fields[k].value); }); Object.keys(os).forEach(function (k) { data.osMinimumVersions[k] = os[k].value; });
      save.disabled = true; C.api('POST', 'status/settings', data).then(assertResponse).then(function (r) { msg.textContent = r.message; }).catch(function (e) { msg.textContent = e.message; }).finally(function () { save.disabled = false; });
    };
    parent.appendChild(form);
  }
  window.AsoStatus = { init: function (context) { C = context; }, mount: mount, destroy: destroy, settings: settings, summary: summary, categorySummary: categorySummary, filtered: filtered };
}());
