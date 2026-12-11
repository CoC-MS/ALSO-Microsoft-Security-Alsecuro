const fs = require('fs');
const assert = require('assert');

const config = JSON.parse(fs.readFileSync('config\\dashboard-cards.json', 'utf8'));
const permissions = JSON.parse(fs.readFileSync('config\\graph-permissions.json', 'utf8'));
const app = fs.readFileSync('src\\Web\\app.js', 'utf8');
const dashboard = fs.readFileSync('src\\Web\\dashboard.js', 'utf8');
const alerts = fs.readFileSync('src\\Assessments\\08-SecurityAlerts.ps1', 'utf8');
const api = fs.readFileSync('src\\Server\\Api.ps1', 'utf8');
const auth = fs.readFileSync('src\\Core\\Auth.ps1', 'utf8');
const store = fs.readFileSync('src\\Core\\Store.ps1', 'utf8');

assert.deepStrictEqual(config.nav.groups.map(group => group.title), ['Workspace', 'Reports', 'Monitoring', 'Changes']);
assert.deepStrictEqual(config.nav.groups[2].items.map(item => item.label), ['Security Alerts']);
assert.ok(!config.overviewCards.some(card => card.id === 'incidentsOpen'));
assert.ok(!permissions.graph['SecurityIncident.Read.All']);
assert.ok(!permissions.assessment.includes('SecurityIncident.Read.All'));
assert.ok(!auth.includes('SecurityIncident.Read.All'));
assert.ok(/p === 'incidents'\) \{ p = 'alerts'/.test(app), 'The legacy incidents route redirects to Security Alerts.');
assert.ok(!app.includes("api('GET', 'incidents')"));
assert.ok(!app.includes('"incidents":'), 'The removed Incidents icon is not retained in the client.');
assert.ok(!api.includes("'GET incidents'"));
assert.ok(!api.includes('function Api-Incidents'));
assert.ok(!alerts.includes('/security/incidents'));
assert.ok(!alerts.includes('incidentsActive'));
assert.ok(store.includes("$_.Id -ne 'incidents'"), 'Legacy cached incident rows are removed when Security Alerts results are read.');
assert.ok(dashboard.includes("value !== id"));
assert.ok(dashboard.includes("id !== 'incidentsOpen'"), 'Saved Overview views silently drop the removed card.');

const requiredCards = [
  ['selectedCustomers', 'Customers'],
  ['criticalM365', 'Critical findings M365'],
  ['criticalAzureBaseline', 'Critical findings Azure'],
  ['criticalAlerts', 'Critical alerts'],
  ['criticalVulnerabilities', 'Critical vulnerabilities']
];
const overviewCards = config.overviewCards.filter(card => card.section === 'Overview' && card.defaultVisible);
assert.deepStrictEqual(overviewCards.slice(0, 5).map(card => [card.id, card.title]), requiredCards);
assert.strictEqual(overviewCards.filter(card => card.kind === 'metric').length, 5);
assert.strictEqual(config.overviewCards.find(card => card.id === 'alertsOpen').title, 'Security alerts');
assert.strictEqual(config.overviewCards.find(card => card.id === 'alertsOpen').defaultVisible, false);
assert.match(config.overviewCards.find(card => card.id === 'criticalAzureBaseline').description, /ALSO Azure baseline.*Defender for Cloud/i);
assert.match(config.overviewCards.find(card => card.id === 'criticalAlerts').description, /Security Alerts page data and status rules/i);

const customerBuilder = app.slice(app.indexOf('  customers: function (m) {'), app.indexOf('  dashboard: function (m) {'));
const assessmentStart = app.indexOf('  assessment: function (m) {');
const assessmentBuilder = app.slice(assessmentStart, app.indexOf('  assessment: function () {', assessmentStart));
assert(customerBuilder.indexOf('customers-onboard') < customerBuilder.indexOf('customers-assess'));
assert(customerBuilder.includes("pageBuilders.assessment(assessPanel)"));
assert.strictEqual((assessmentBuilder.match(/Assess selected customers/g) || []).length, 1);
assert.strictEqual((assessmentBuilder.match(/Assess all customers/g) || []).length, 1);
assert.strictEqual((customerBuilder.match(/Assess selected customers/g) || []).length, 0);
assert.strictEqual((customerBuilder.match(/Assess all customers/g) || []).length, 0);
const actionRowStart = assessmentBuilder.indexOf("btn('Assess selected customers'");
const actionRowEnd = assessmentBuilder.indexOf('      ]),\n      choices', actionRowStart);
const actionRow = assessmentBuilder.slice(actionRowStart, actionRowEnd);
assert(actionRow.indexOf("btn('Assess selected customers'") < actionRow.indexOf("btn('Assess all customers'"));
assert(actionRow.indexOf("btn('Assess all customers'") < actionRow.indexOf('chooseBtn'));
assert(actionRow.indexOf('chooseBtn') < actionRow.indexOf("btn('Open dashboard'"));
assert(assessmentBuilder.includes("var chooseBtn = btn('Choose what to assess'"));
assert(assessmentBuilder.includes("btn('Select all'"));
assert(assessmentBuilder.includes("btn('Clear'"));
assert(assessmentBuilder.includes("saveUi({ assess: o })"), 'Assessment choices persist when navigating between pages.');
assert(!app.includes('lastCustomerTab'));
assert(/(?:tab=assess|section=assess)/.test(app), 'Legacy assessment hashes and the current panel anchor are supported.');
assert(app.includes("history.replaceState(null, '', '#customers?section=assess')"));
assert(app.includes("assessment-actions"));

assert(api.includes('function Api-Vulns($Query)'));
assert(api.includes("$Query['tenantIds']"), 'Vulnerability counts can be scoped to selected customers.');
assert(api.includes('criticalOpenByTenant'), 'Critical alert totals are derived from the Security Alerts endpoint.');
assert(dashboard.includes("C.api('GET', 'alerts?filter=all')"));
assert(dashboard.includes("C.api('GET', 'vulns' + query)"));
assert(dashboard.includes("countAcrossRows(rows, 'm365Critical'"));
assert(dashboard.includes("countAcrossRows(rows, 'azCritical'"));
assert(dashboard.includes("setDashView({ section: 'm365', pillar: '', sub: '', severity: 'Critical'"));
assert(dashboard.includes("f.severities = ['Critical']"));
assert(dashboard.includes("vulnSeverity: 'Critical'"));
assert(dashboard.includes('Stale · last good data'));
assert(dashboard.includes('No Azure subscription connected'));
assert(dashboard.includes("label: 'Critical findings M365'"));
assert(dashboard.includes("label: 'Failed operations (24 h)'"));

console.log('Test-MonitoringCustomersOverview OK');
