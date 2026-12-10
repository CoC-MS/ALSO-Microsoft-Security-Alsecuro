const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const context = { window: {} };
vm.runInNewContext(fs.readFileSync('src\\Web\\status.js', 'utf8'), context);
const status = context.window.AsoStatus;
const row = (name, count, availability, level) => ({ name, checks: [{ id: 'unmanaged', count, availability, level }] });
const rows = [row('Synthetic A', 3, 'available', 'amber'), row('Synthetic B', null, 'unavailable', 'unknown'), row('Synthetic C', 0, 'available', 'green')];
assert.equal(status.summary(rows, 'unmanaged').count, 3, 'Unavailable is never a finding.');
assert.equal(status.summary([rows[1]], 'unmanaged').count, null, 'All unavailable is not healthy zero.');
assert.equal(status.summary([rows[1], rows[2]], 'unmanaged').level, 'unknown', 'Unknown coverage blocks all-clear.');
assert.equal(status.summary([row('A', 0, 'partial', 'unknown')], 'unmanaged').level, 'unknown');
assert.equal(status.filtered(rows, '', 'unmanaged', 'findings').length, 1, 'Tiles filter by their check only.');
assert.equal(status.filtered(rows, 'b', 'unmanaged', 'unknown').length, 1);
assert.equal(status.filtered(rows, '', 'unmanaged', 'all').length, 3);
assert.equal(status.filtered(rows, 'c', '', 'all').length, 3, 'Search matches full names case-insensitively.');
const registry = [{ id: 'one' }, { id: 'two' }, { id: 'three' }];
const groupRows = [
  { checks: [{ id: 'one', count: 15, level: 'amber', availability: 'available', observedUtc: '2026-01-03T00:00:00Z' }, { id: 'two', count: 2, level: 'red', availability: 'partial', observedUtc: '2026-01-01T00:00:00Z' }, { id: 'three', count: null, level: 'unknown', availability: 'notConfigured' }] },
  { checks: [{ id: 'one', count: 8, level: 'amber', availability: 'available', observedUtc: '2026-01-02T00:00:00Z' }, { id: 'two', count: null, level: 'unknown', availability: 'unavailable' }, { id: 'three', count: null, level: 'unknown', availability: 'notApplicable' }] }
];
const group = status.categorySummary(groupRows, registry);
assert.equal(group.customers, 2, 'Affected customers are counted once, not as objects.');
assert.equal(group.checks, 2, 'Affected checks are counted once across customers and units.');
assert.equal(group.level, 'red', 'Worst finding severity wins even with partial coverage.');
assert.equal(group.partial, 1); assert.equal(group.unavailable, 1); assert.equal(group.notConfigured, 1); assert.equal(group.notApplicable, 1);
assert.equal(group.oldest, '2026-01-01T00:00:00Z', 'Freshness shows the oldest usable source.');
assert.equal(status.categorySummary([{ checks: [{ id: 'one', count: 0, level: 'green', availability: 'available', observedUtc: '2026-01-01T00:00:00Z' }, { id: 'two', count: null, level: 'unknown', availability: 'unavailable' }] }], registry.slice(0, 2)).level, 'unknown', 'Unknown coverage blocks category all-clear.');
assert.equal(status.categorySummary([], registry).level, 'unknown', 'No customers is not a healthy category.');
assert.equal(status.categorySummary([{ checks: [{ id: 'one', count: 0, level: 'green', availability: 'available' }] }], registry.slice(0, 1)).level, 'unknown', 'Missing source timestamp is not presented as fully healthy.');
assert.equal(status.categorySummary([{ checks: [{ id: 'one', count: null, level: 'unknown', availability: 'available', observedUtc: '2026-01-01T00:00:00Z' }] }], registry.slice(0, 1)).level, 'unknown', 'Unknown results cannot become a clear category.');
console.log('Status aggregation/filter tests passed.');
