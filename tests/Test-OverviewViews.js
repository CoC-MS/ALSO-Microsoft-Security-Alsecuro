const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const source = fs.readFileSync('src\\Web\\dashboard.js', 'utf8');
const code = source.slice(source.indexOf('  function getSectionCards('), source.indexOf('  /* ----------', source.indexOf('  function shouldDeferOverviewRefresh(')));
let stored = null;
const messages = [];
const C = {
  toast: (message, error) => messages.push({ message, error }),
  saveUi: patch => { C.saved = patch; },
  flushUi: () => { C.flushed = true; }
};
const localStorage = { getItem: () => stored, setItem: (key, value) => { stored = value; } };
const ctx = {
  C, localStorage, OVERVIEW_VIEWS_KEY: 'views', OVERVIEW_REQUIRED_CARDS: [
    'selectedCustomers', 'criticalM365', 'criticalAzureBaseline', 'criticalAlerts', 'criticalVulnerabilities'
  ], Set, document: {}, overviewEditing: false
};
vm.runInNewContext(code, ctx);
const cards = [
  { id: 'priorityActions', section: 'Overview', defaultVisible: true },
  { id: 'postureM365', section: 'Overview', defaultVisible: true },
  { id: 'optional', section: 'M365', defaultVisible: true },
  { id: 'custom-1', section: 'Overview', defaultVisible: true, isCustom: true }
];
const cat = { list: cards, byId: Object.fromEntries(cards.map(card => [card.id, card])) };
const layout = { added: { M365: ['elsewhere'] }, removed: { Azure: ['other'] }, sectionOrder: { M365: ['elsewhere'] }, sizes: { optional: 'wide' }, customCards: [{ id: 'custom-1', tenantIds: ['private'] }] };
assert.strictEqual(ctx.applyOverviewCards(layout, cat, ['optional', 'priorityActions', 'missing']), 1);
assert.deepStrictEqual(Array.from(layout.sectionOrder.Overview), ['optional', 'priorityActions']);
assert.deepStrictEqual(Array.from(layout.added.Overview), ['optional']);
assert.deepStrictEqual(Array.from(layout.removed.Overview), ['postureM365', 'custom-1']);
assert.deepStrictEqual(layout.sectionOrder.M365, ['elsewhere']);
assert.deepStrictEqual(layout.removed.Azure, ['other']);
assert.deepStrictEqual(layout.customCards, [{ id: 'custom-1', tenantIds: ['private'] }]);
assert.strictEqual(layout.sizes.optional, 'wide');
assert(C.flushed, 'Applying a view persists the existing dashboard layout.');
assert.strictEqual(ctx.saveOverviewViews([{ name: 'Morning', cards: ['optional', 'priorityActions'] }]), true);
assert(!stored.includes('private'), 'Saved browser views must not contain customer data.');
assert.strictEqual(ctx.readOverviewViews()[0].name, 'Morning');
stored = JSON.stringify([{ name: 'Legacy', version: 1, cards: ['incidentsOpen', 'priorityActions'] }]);
const migrated = ctx.readOverviewViews();
assert.deepStrictEqual(Array.from(migrated[0].cards), [
  'priorityActions', 'selectedCustomers', 'criticalM365', 'criticalAzureBaseline', 'criticalAlerts', 'criticalVulnerabilities'
]);
assert.strictEqual(migrated[0].version, 2);
assert.strictEqual(JSON.parse(stored)[0].cards.includes('incidentsOpen'), false, 'Legacy incident cards are silently removed.');
assert.strictEqual(ctx.readOverviewViews()[0].cards.length, 6, 'The layout migration is idempotent.');
stored = '{broken';
assert.strictEqual(ctx.readOverviewViews(), null);
assert(messages.pop().error, 'Corrupt storage must be reported.');
stored = JSON.stringify([{ name: 'One', cards: ['a'] }, { name: 'one', cards: ['b'] }]);
assert.strictEqual(ctx.readOverviewViews(), null, 'Ambiguous saved names are rejected.');
localStorage.setItem = () => { throw new Error('denied'); };
assert.strictEqual(ctx.saveOverviewViews([]), false);
assert(messages.pop().error, 'Storage write failures must be reported.');

async function testRefresh() {
  const app = fs.readFileSync('src\\Web\\app.js', 'utf8');
  const refresh = app.slice(app.indexOf('  dashboard: function () {', app.indexOf('var pageRefresh = {')), app.indexOf('  packages: function ()', app.indexOf('var pageRefresh = {')));
  const view = { dtiles: {}, dlast: { generatedUtc: 'old' }, dsections: { childNodes: [{}] }, dashRoot: { querySelector: () => null, contains: () => false } };
  let response = { generatedUtc: 'old' }, deferred = true, draws = 0;
  const context = {
    view, document: { querySelector: () => null, activeElement: null },
    window: { AsoDash: { shouldDeferOverviewRefresh: () => deferred } },
    drawOpsStrip: () => {}, api: () => Promise.resolve(response), drawDashboard: () => { draws++; }
  };
  vm.runInNewContext('var pageRefresh = {\n' + refresh + '};', context);
  context.pageRefresh.dashboard(); await Promise.resolve();
  assert.strictEqual(view.dashRefreshPending, undefined, 'Unchanged data must not queue a redraw.');
  response = { generatedUtc: 'new' };
  context.pageRefresh.dashboard(); await Promise.resolve();
  assert.strictEqual(view.dashRefreshPending, true, 'Changed data must be deferred while editing.');
  assert.strictEqual(draws, 0);
  deferred = false;
  context.pageRefresh.dashboard(); await Promise.resolve();
  assert.strictEqual(draws, 1, 'A pending refresh must bypass the unchanged-data guard.');
  assert.strictEqual(view.dashRefreshPending, false);
}
testRefresh().then(() => console.log('Overview view tests passed.')).catch(error => { console.error(error); process.exitCode = 1; });
