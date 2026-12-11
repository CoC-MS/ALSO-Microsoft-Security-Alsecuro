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
assert.ok(!api.includes("'GET incidents'"));
assert.ok(!api.includes('function Api-Incidents'));
assert.ok(!alerts.includes('/security/incidents'));
assert.ok(!alerts.includes('incidentsActive'));
assert.ok(store.includes("$_.Id -ne 'incidents'"), 'Legacy cached incident rows are removed when Security Alerts results are read.');
assert.ok(dashboard.includes("value !== id"));
assert.ok(dashboard.includes("id !== 'incidentsOpen'"), 'Saved Overview views silently drop the removed card.');

console.log('Test-MonitoringCustomersOverview OK');
