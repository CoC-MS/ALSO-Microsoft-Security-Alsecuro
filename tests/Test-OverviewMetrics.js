const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const source = fs.readFileSync('src\\Web\\dashboard.js', 'utf8');
const metricStart = source.indexOf('  function countAcrossRows(');
const metricEnd = source.indexOf('  function renderOverviewMetricCard(', metricStart);
const postureStart = source.indexOf('  function computePostureAggregate(');
const postureEnd = source.indexOf('  function computeCardPreview(', postureStart);
assert(metricStart >= 0 && metricEnd > metricStart);
assert(postureStart >= 0 && postureEnd > postureStart);

let targetView, alertFilters, savedUi;
const context = {
  C: {
    S: { ui: {} },
    isStaleRow: row => !!row.stale,
    customerRows: () => [{ tenantId: 'a', name: 'Alpha' }, { tenantId: 'b', name: 'Beta' }],
    saveUi: patch => { savedUi = patch; }
  },
  location: { hash: '' },
  setDashView: view => { targetView = view; },
  azFilterState: () => ({ severities: [], allFlags: { severities: true } }),
  saveAzFilter: (filter, tab) => { context.savedAzureFilter = { filter, tab }; },
  groupExpandState: () => ({}),
  getThresholds: () => ({ good: 70, warn: 50 }),
  scoreCls: (value, good, warn) => value >= good ? 'ok' : value >= warn ? 'warn' : 'bad'
};
vm.runInNewContext(source.slice(metricStart, metricEnd), context);
vm.runInNewContext(source.slice(postureStart, postureEnd), context);

const rows = [
  { tenantId: 'a', name: 'Alpha', m365HasData: true, m365Critical: 2, m365High: 8, azHasBaseline: true, azCritical: 1, mdcCritical: 9 },
  { tenantId: 'b', name: 'Beta', m365HasData: true, m365Critical: 3, m365High: 4, azHasBaseline: true, azCritical: 4, mdcCritical: 6 }
];
const alerts = { rows: [
  { tenantId: 'a', available: true, criticalOpen: 2 },
  { tenantId: 'b', available: true, criticalOpen: 1 }
] };
const vulnerabilities = { value: 3, known: 2, total: 2 };
const values = context.overviewMetricValues(rows, alerts, vulnerabilities);
assert.strictEqual(values.criticalM365.value, 5, 'Critical findings do not include High findings.');
assert.strictEqual(values.criticalAzureBaseline.value, 5, 'Azure totals include baseline findings, not Defender for Cloud recommendations.');
assert.strictEqual(values.criticalAlerts.value, 3);
assert.strictEqual(values.criticalVulnerabilities.value, 3);
const noAzureSubscriptions = context.overviewMetricValues([
  { tenantId: 'n', name: 'No Azure', azure: 'no subscriptions', azHasBaseline: false, azCritical: null }
], alerts, vulnerabilities);
assert.strictEqual(noAzureSubscriptions.criticalAzureBaseline.value, 0);
assert.strictEqual(context.overviewMetricSpec('criticalAzureBaseline', noAzureSubscriptions, [], ['n'], alerts, vulnerabilities).caption, 'No Azure subscriptions');
const applicableAzureOnly = context.overviewMetricValues([
  { tenantId: 'a', azHasBaseline: true, azCritical: 2 },
  { tenantId: 'n', azureStatus: 'NoSubscriptions', azHasBaseline: false, azCritical: null }
], alerts, vulnerabilities);
assert.strictEqual(applicableAzureOnly.criticalAzureBaseline.value, 2, 'Customers without Azure subscriptions are excluded from baseline completeness.');

context.overviewMetricSpec('criticalM365', values, rows, ['a', 'b'], alerts, vulnerabilities).go();
assert.deepStrictEqual(JSON.parse(JSON.stringify(targetView)), {
  section: 'm365', pillar: '', sub: '', severity: 'Critical', vulnSeverity: ''
});
context.overviewMetricSpec('criticalAzureBaseline', values, rows, ['a', 'b'], alerts, vulnerabilities).go();
assert.strictEqual(context.savedAzureFilter.tab, 'baseline');
assert.deepStrictEqual(Array.from(context.savedAzureFilter.filter.severities), ['Critical']);
context.overviewMetricSpec('criticalAlerts', values, rows, ['a', 'b'], alerts, vulnerabilities).go();
assert.strictEqual(context.location.hash, '#alerts');
assert.deepStrictEqual(Array.from(context.C.S.ui.alertFilters.f.severity), ['Critical']);
context.overviewMetricSpec('criticalVulnerabilities', values, rows, ['a', 'b'], alerts, vulnerabilities).go();
assert.strictEqual(targetView.vulnSeverity, 'Critical');
assert.strictEqual(savedUi.dashGroups['m365-vulns'], true);

const incomplete = context.overviewMetricValues([
  rows[0],
  { tenantId: 'b', name: 'Beta', m365HasData: false, azHasBaseline: false }
], alerts, { value: null, known: 1, total: 2 });
assert.strictEqual(incomplete.criticalM365.value, null);
assert.strictEqual(incomplete.criticalAzureBaseline.value, null);
assert.strictEqual(incomplete.criticalVulnerabilities.value, null);
assert.match(context.overviewMetricSpec('criticalM365', incomplete, rows, ['a', 'b'], alerts, {}).caption, /Not collected for all selected customers/);
const staleValues = context.overviewMetricValues([{ ...rows[0], stale: true }], alerts, vulnerabilities);
assert.match(context.overviewMetricSpec('criticalM365', staleValues, [{ ...rows[0], stale: true }], ['a'], alerts, vulnerabilities).caption, /Stale.*last good data/);
const staleAlertValues = context.overviewMetricValues(rows, { rows: alerts.rows.map(row => ({ ...row, stale: true })) }, vulnerabilities);
assert.match(context.overviewMetricSpec('criticalAlerts', staleAlertValues, rows, ['a', 'b'], { rows: alerts.rows.map(row => ({ ...row, stale: true })) }, vulnerabilities).caption, /Stale.*last good data/);

const postureRows = [
  {
    m365Posture: { Score: 70, Components: [{ Available: true, Value: 60 }, { Available: true, Value: 80 }] },
    azurePosture: { Score: 80, Components: [{ Available: true, Value: 70 }, { Available: true, Value: 90 }] }
  },
  {
    m365Posture: { Score: 90, Components: [{ Available: true, Value: 80 }, { Available: true, Value: 100 }] },
    azurePosture: { Score: 60, Components: [{ Available: true, Value: 50 }, { Available: false, Value: null }] }
  }
];
const m365Posture = context.computePostureAggregate(postureRows, 'm365', {}, ['a', 'b']);
assert.strictEqual(m365Posture.score, 80);
assert.strictEqual(m365Posture.alsecuroAvg, 70);
assert.strictEqual(m365Posture.externalAvg, 90);
const azurePosture = context.computePostureAggregate(postureRows, 'azure', {}, ['a', 'b']);
assert.strictEqual(azurePosture.score, 70);
assert.strictEqual(azurePosture.alsecuroAvg, 60);
assert.strictEqual(azurePosture.externalAvg, 90);
assert.strictEqual(azurePosture.noMdcCount, 1);

console.log('Overview metric and posture tests passed.');
