const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const app = fs.readFileSync('src\\Web\\app.js', 'utf8');
const code = app.slice(app.indexOf('function changeLogCard()'), app.indexOf('function baselineItems('));
const tables = [];
function element(tag, attrs, children) {
  const e = { tag, attrs: attrs || {}, children: [], value: '', handlers: {}, textContent: '',
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(name, fn) { this.handlers[name] = fn; } };
  if (attrs && attrs.text) e.textContent = attrs.text;
  (children || []).forEach(c => e.appendChild(c));
  return e;
}
const entries = [
  { seq: 3, runId: 'run', utc: '2026-01-03T12:00:00Z', kind: 'Deploy', customer: 'Two', account: 'tech', counts: { Failed: 1 }, items: [{ type: 'Group', outcome: 'Failed' }] },
  { seq: 2, runId: 'run', utc: '2026-01-03T12:00:00Z', kind: 'Deploy', customer: 'One', account: 'tech', counts: { Created: 2 } },
  { seq: 1, utc: '2026-01-01T12:00:00Z', kind: 'Delete', customer: 'Old', counts: { Deleted: 1 } }
];
const context = { el: element, card: children => element('card', {}, children), note: text => element('note', { text }),
  btn: (text, cls, click, opts) => element('button', { text, click, opts }),
  api: () => Promise.resolve({ ok: true, rows: entries }), act: () => Promise.resolve({}), window: {},
  makeTable: opts => { const t = { opts, el: element('table'), set(rows) { this.rows = rows; } }; tables.push(t); return t; },
  Date, Object, String, Number, isNaN };
vm.runInNewContext(code, context);
(async () => {
  const box = context.changeLogCard();
  await new Promise(resolve => setImmediate(resolve));
  const table = tables[0];
  assert.strictEqual(table.rows.length, 2);
  assert.strictEqual(table.rows[0].customer, '2 customers');
  assert.strictEqual(table.rows[0].total, 3);
  assert.strictEqual(table.rows[0].initiator, 'Unknown');
  assert.strictEqual(table.rows[1].account, 'Not recorded');
  const toolbar = box.children.find(x => x.tag === 'div' && x.children.some(c => c.attrs && c.attrs['aria-label'] === 'Filter by customer'));
  const customer = toolbar.children[1];
  customer.value = 'Two'; customer.handlers.input();
  assert.strictEqual(table.rows.length, 1);
  assert.strictEqual(table.rows[0].total, 1);
  const outcome = toolbar.children[5];
  outcome.value = 'Created'; outcome.handlers.change();
  assert.strictEqual(table.rows.length, 0);
  customer.value = ''; customer.handlers.input();
  assert.strictEqual(table.rows[0].customer, 'One');
  outcome.value = ''; outcome.handlers.change();
  const user = toolbar.children[0];
  user.value = 'tech'; user.handlers.input();
  assert.strictEqual(table.rows.length, 1);
  user.value = ''; user.handlers.input();
  const from = toolbar.children[2].children[1];
  from.value = '2026-01-02'; from.handlers.change();
  assert.strictEqual(table.rows.length, 1);
  const detail = element('td');
  table.opts.columns[7].render(detail, table.rows[0]);
  assert.strictEqual(detail.children[0].tag, 'details');
  assert(detail.children[0].children.some(c => c.tag === 'ul'));
  const nav = JSON.parse(fs.readFileSync('config\\dashboard-cards.json', 'utf8')).nav;
  assert(nav.groups.some(g => g.items.some(i => i.id === 'activity' && i.href === '#activity')));
  console.log('Activity log UI tests passed.');
})().catch(err => { console.error(err); process.exitCode = 1; });
