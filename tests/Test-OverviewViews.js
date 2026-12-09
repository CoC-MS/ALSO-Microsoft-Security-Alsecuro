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
const ctx = { C, localStorage, OVERVIEW_VIEWS_KEY: 'views', Set, document: {}, overviewEditing: false };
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
stored = '{broken';
assert.strictEqual(ctx.readOverviewViews(), null);
assert(messages.pop().error, 'Corrupt storage must be reported.');
stored = JSON.stringify([{ name: 'One', cards: ['a'] }, { name: 'one', cards: ['b'] }]);
assert.strictEqual(ctx.readOverviewViews(), null, 'Ambiguous saved names are rejected.');
localStorage.setItem = () => { throw new Error('denied'); };
assert.strictEqual(ctx.saveOverviewViews([]), false);
assert(messages.pop().error, 'Storage write failures must be reported.');
console.log('Overview view tests passed.');
