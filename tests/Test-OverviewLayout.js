const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

function element(tag, attrs, children) {
  const node = {
    tagName: tag.toUpperCase(), attrs: attrs || {}, childNodes: [], parentNode: null,
    setAttribute(name, value) { this.attrs[name] = String(value); },
    appendChild(child) { this.childNodes.push(child); child.parentNode = this; return child; },
    addEventListener(name, handler) { this['on' + name] = handler; },
    scrollIntoView() {},
    querySelector(selector) {
      for (const child of this.childNodes) {
        if (matches(child, selector)) return child;
        const nested = child.querySelector(selector);
        if (nested) return nested;
      }
      return null;
    },
    querySelectorAll(selector) {
      return this.childNodes.flatMap(child => [
        ...(matches(child, selector) ? [child] : []),
        ...child.querySelectorAll(selector)
      ]);
    },
    classList: {
      add(name) { node.attrs.class = ((node.attrs.class || '') + ' ' + name).trim(); },
      remove(name) { node.attrs.class = (node.attrs.class || '').split(/\s+/).filter(item => item !== name).join(' '); },
      contains(name) { return (node.attrs.class || '').split(/\s+/).includes(name); }
    }
  };
  Object.defineProperty(node, 'textContent', {
    get() { return this.childNodes.map(child => child.textContent || '').join(''); },
    set(value) { this.childNodes = []; this._text = String(value); }
  });
  Object.defineProperty(node, 'id', {
    get() { return this.attrs.id || ''; },
    set(value) { this.attrs.id = String(value); }
  });
  (children || []).filter(Boolean).forEach(child => node.appendChild(child));
  return node;
}

function matches(node, selector) {
  if (!node || !node.attrs) return false;
  if (selector[0] === '#') return node.attrs.id === selector.slice(1);
  if (selector[0] === '.') return (node.attrs.class || '').split(/\s+/).includes(selector.slice(1));
  return node.tagName.toLowerCase() === selector.toLowerCase();
}

const config = JSON.parse(fs.readFileSync('config\\dashboard-cards.json', 'utf8'));
const defaults = Object.fromEntries(config.overviewCards.map(card => [card.id, card]));
assert.strictEqual(defaults.priorityActions.size, 'medium');
assert.strictEqual(defaults.postureM365.size, 'medium');
assert.strictEqual(defaults.postureAzure.size, 'medium');

const css = fs.readFileSync('src\\Web\\app.css', 'utf8');
assert(css.includes('.overview-layout .dcanvas{grid-template-columns:repeat(3,minmax(0,1fr))'));
assert(css.includes('.overview-layout .dcanvas>.dcard-small{grid-column:span 1}'));
assert(css.includes('.overview-layout .dcanvas>.dcard-medium{grid-column:span 2}'));
assert(css.includes('.overview-layout .dcanvas>.dcard-wide{grid-column:span 3}'));
assert(css.includes('border:1px solid var(--line);border-radius:8px;background:var(--panel)'));
assert(css.includes('box-shadow:var(--overview-shadow)'));
assert(css.includes('text-transform:uppercase'));
assert(css.includes('transform:translateY(-2px)'));
assert(css.includes('[data-theme=dark] .overview-layout{--overview-shadow'));
assert(css.includes('.overview-layout>.ov-header,.overview-layout>.overview-views,.overview-layout>.ov-cust-det,.overview-layout>.detail,.overview-layout>.dcanvas>.card,.overview-layout>.priority-card{border-radius:10px;box-shadow:var(--overview-shadow)'));
assert(css.includes('.overview-layout .overview-posture-row{grid-template-columns:repeat(2,minmax(0,1fr))'));
assert(css.indexOf('.overview-layout .overview-posture-row>.dcard-medium{grid-column:span 1}') > css.indexOf('.overview-layout .dcanvas>.dcard-medium{grid-column:span 2}'), 'Overview posture cards must override the generic medium-card column span.');
assert(css.includes('.overview-layout .ov-stat{position:relative;min-width:0'));
assert(css.includes('@media(max-width:1180px){.overview-layout .dcanvas{grid-template-columns:repeat(2,minmax(0,1fr))'));
assert(css.includes('@media(max-width:720px){.overview-layout .dcanvas{grid-template-columns:minmax(0,1fr)}'));

const source = fs.readFileSync('src\\Web\\dashboard.js', 'utf8');
const start = source.indexOf('  function renderOverview(');
const end = source.indexOf('  /* ---------- 2. MICROSOFT 365 SECTION', start);
assert(start >= 0 && end > start, 'The Overview renderer must be found.');
const cards = config.overviewCards.filter(card => card.section === 'Overview' && card.defaultVisible);
const view = {};
const C = {
  S: { ui: {}, state: {} },
  withStatus: rows => rows,
  customerRows: () => [{ tenantId: 'demo-id', name: 'Demo customer' }],
  getView: () => view,
  makeTable: () => ({ el: element('table') }),
  ageText: () => '',
  reportCell: () => {},
  saveUi: () => {},
  toast: () => {},
  flushUi: () => {},
  setCustFilter: () => {}
};
const document = { createTextNode: text => ({ textContent: String(text) }) };
const metricValues = {
  selectedCustomers: { value: 1 },
  criticalM365: { value: 2 },
  criticalAzureBaseline: { value: 3 },
  criticalAlerts: { value: 4 },
  criticalVulnerabilities: { value: 5 }
};
const context = {
  C, document, window: { confirm: () => true }, location: { hash: '' },
  overviewEditing: false, currentOverviewView: '',
  el: element,
  btn: (label, cls, onclick) => element('button', { type: 'button', text: label, class: 'btn ' + cls, onclick }),
  note: text => element('p', { class: 'note', text }),
  svgIcon: () => element('span', { class: 'dash-ico' }),
  renderFreshnessBar: () => element('div', { class: 'fresh-bar' }),
  renderSourceErrors: () => null,
  makeCompactCustPicker: () => element('button', { text: 'Customers' }),
  getSectionCards: () => cards,
  readOverviewViews: () => [],
  overviewIds: () => cards.map(card => card.id),
  loadCriticalAlertSummary: () => ({ rows: [] }),
  loadCriticalVulnerabilitySummary: () => ({}),
  overviewMetricValues: () => metricValues,
  overviewMetricSpec: id => ({ value: metricValues[id].value, caption: 'Needs attention', cls: 'bad', icon: 'alert', go: () => {} }),
  countAcrossRows: (rows, field, available) => ({
    value: rows.length && rows.every(row => (!available || available(row)) && row[field] !== undefined) ? rows.reduce((sum, row) => sum + Number(row[field]), 0) : null,
    known: rows.length,
    total: rows.length
  }),
  renderOverviewMetricCard: (card, spec) => element('button', { class: 'ov-stat ' + spec.cls, 'aria-label': card.title, onclick: spec.go }, [
    element('span', { class: 'dash-ico' }),
    element('span', { text: card.title }),
    element('span', { text: String(spec.value) }),
    element('span', { text: spec.caption })
  ]),
  renderPriorityCard: card => element('div', { class: 'card priority-card dcard-' + card.size }),
  renderPostureCard: card => element('div', { class: 'card posture-card dcard-' + card.size }),
  renderMetricCard: card => element('div', { class: 'card mcard dcard-' + card.size }),
  attachDragReorder: (node, id) => node.setAttribute('data-cid', id),
  addOverviewMoveControls: () => {},
  openPriorityFindings: () => {},
  openSecurityAlerts: () => {},
  drawDashboard: () => {},
  applyOverviewCards: () => 0
};
vm.runInNewContext(source.slice(start, end), context);
const root = element('main');
context.renderOverview(root, {
  customers: [{ tenantId: 'demo-id', name: 'Demo customer' }],
  dashboardConfig: { overviewCards: [] },
  attention: [], tiles: []
}, [{ tenantId: 'demo-id', name: 'Demo customer' }], null, {}, { list: [], byId: {} }, { customers: [] });

const directClasses = root.childNodes.map(child => child.attrs.class);
assert(directClasses[0].includes('ov-header'), 'The page header remains separate.');
assert(directClasses[1].includes('overview-views'), 'The saved-view toolbar is a separate panel.');
assert(directClasses[2].includes('ov-stats'), 'Summary metrics are outside the header.');
assert(directClasses[3].includes('overview-section-heading'));
assert(directClasses[4].includes('overview-posture-row'), 'Posture cards share their own row.');
assert(directClasses[5].includes('priority-card'), 'Priority actions follow posture cards.');
assert.strictEqual(root.childNodes[0].querySelector('.ov-stats'), null);
assert.strictEqual(root.childNodes[2].childNodes.length, 5);
const stats = root.childNodes[2].childNodes;
assert.deepStrictEqual(stats.map(stat => stat.childNodes[1].attrs.text), [
  'Customers', 'Critical findings M365', 'Critical findings Azure', 'Critical alerts', 'Critical vulnerabilities'
]);
assert.deepStrictEqual(stats.map(stat => stat.childNodes[2].attrs.text), [
  '1', '2', '3', '4', '5'
]);
assert(stats.every(stat => stat.attrs['aria-label']));
assert(root.childNodes[1].querySelector('#overview-view-select'));
assert(root.childNodes[1].querySelector('#overview-reset'));
assert(root.childNodes[1].querySelector('#overview-edit'));
assert.deepStrictEqual(root.childNodes[4].childNodes.map(card => card.attrs['data-cid']), [
  'postureM365', 'postureAzure'
]);
assert(root.childNodes[5].classList.contains('priority-card'));
assert(root.childNodes[5].classList.contains('dcard-medium'));
console.log('Overview layout tests passed.');

// M365 styling must preserve the renderer's controls and clear when navigating away.
const groups = {};
let nextView, tableOptions;
Object.assign(context, {
  M365_PILLARS_FALLBACK: [],
  normalizePillarId: value => value,
  esc: value => value == null ? '' : String(value),
  normalizeAttentionItem: value => value,
  groupExpandState: () => groups,
  setDashView: value => { nextView = value; },
  getSectionCards: () => [{ id: 'pinned', title: 'Pinned metric', size: 'small' }],
  openCardCatalogue: () => {},
  openFindingPanel: () => {}
});
C.makeTable = options => { tableOptions = options; return { el: element('table') }; };
vm.runInNewContext(source.slice(end, source.indexOf('  /* ---------- 3. AZURE SECTION', end)), context);
const sample = [
  { tenantId: 'demo-id', sub: 'Identity', groupId: 'authentication', severity: 'Critical', title: 'Synthetic MFA finding' },
  { tenantId: 'demo-id', sub: 'Identity', groupId: 'priv-access', severity: 'High', title: 'Synthetic roles finding' },
  { tenantId: 'excluded', sub: 'Identity', groupId: 'authentication', severity: 'Critical', title: 'Out of scope' }
];
const data = { dashboardConfig: config, customers: [{ tenantId: 'demo-id', m365HasData: true }], allM365Findings: sample };
const layout = { shown: [], hidden: [], removed: {} };
const catalogue = { byId: Object.fromEntries(config.m365Pillars.flatMap(pillar => pillar.groups.flatMap(group => group.metrics || [])).map(id => [id, { id }])) };
const m365 = element('div');
context.renderM365Section(m365, data, data.customers, ['demo-id'], layout, catalogue, { customers: [] }, {});
assert(m365.classList.contains('m365-layout'));
assert.strictEqual(m365.querySelectorAll('.pillar-card').length, 4);
assert.strictEqual(m365.querySelectorAll('.m365-grp').length, config.m365Pillars.reduce((sum, pillar) => sum + pillar.groups.length, 0));
assert.strictEqual(m365.querySelectorAll('.ov-stat').length, 2);
assert(m365.querySelectorAll('.ov-stat').every(stat => stat.querySelector('.dash-ico')));
const statsM365 = m365.querySelectorAll('.ov-stat');
statsM365[0].onclick();
assert.deepStrictEqual(Array.from(tableOptions.rows, row => row.title), ['Synthetic MFA finding']);
statsM365[1].onclick();
assert.deepStrictEqual(Array.from(tableOptions.rows, row => row.title), ['Synthetic roles finding']);
m365.querySelector('.pillar-card').onkeydown({ key: 'Enter', preventDefault() {} });
assert.strictEqual(nextView.pillar, 'Identity');
const allDetails = [...m365.querySelectorAll('.m365-grp'), ...m365.querySelectorAll('.m365-psec')];
m365.querySelectorAll('button').find(button => button.attrs.text === 'Expand all').attrs.onclick();
assert(allDetails.every(detail => detail.open));
m365.querySelectorAll('button').find(button => button.attrs.text === 'Collapse all').attrs.onclick();
assert(allDetails.every(detail => !detail.open));
assert(m365.querySelector('.detail') === view.ddetail);
const filtered = element('div');
context.renderM365Section(filtered, data, data.customers, ['demo-id'], layout, catalogue, {}, { pillar: 'Identity' });
assert.strictEqual(filtered.querySelectorAll('.m365-grp').length, config.m365Pillars[0].groups.length);
assert.strictEqual(tableOptions.rows.length, 2);
assert.strictEqual(filtered.querySelectorAll('.m365-psec').length, 0);
const statWithoutIcon = context.makeStatBtn('Azure critical', 0, 'ok', () => {}, 'No data');
assert.strictEqual(statWithoutIcon.querySelector('.dash-ico'), null);
view.dashRoot = m365;
view.dlast = data;
Object.assign(context, {
  computeCustomerScope: r => r.customers,
  migrateLayout: () => ({ seen: [] }),
  buildCardCatalogue: () => ({ list: [] }),
  dashViewState: () => ({ section: 'azure' }),
  syncNavActive: () => {},
  renderAzureSection: () => {}
});
const drawStart = source.indexOf('  function drawDashboard()');
vm.runInNewContext(source.slice(drawStart, source.indexOf('  /* ---------- 6.', drawStart)), context);
context.drawDashboard();
assert(!m365.classList.contains('m365-layout'), 'M365 styles must not leak into Azure or Overview.');
view.dashRoot.classList.add('azure-layout');
context.dashViewState = () => ({ section: 'overview' });
context.renderOverview = () => {};
context.drawDashboard();
assert(!m365.classList.contains('azure-layout'), 'Azure styles must not leak into other dashboard sections.');
console.log('Microsoft 365 layout and interaction tests passed.');
